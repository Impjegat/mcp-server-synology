# src/private_auth/logbuffer.py - The broker's recent log, in memory only.
#
# The private interface shows the owner what happened lately, so the broker can run
# without a terminal window. Nothing is written to a file: the entries live in this
# process and go when it does. There are two kinds:
#
#   - what somebody did (`activity.py`) and every problem, in plain words;
#   - technical lines: what the parts the broker is built from say about themselves. The
#     page leaves them out unless asked, and gives each one a plain sentence, with the
#     original under it.
#
# Each kind has its own room, so that the many technical lines cannot push the others out.
# The handler is given the same redacting filter as every other handler (see `attach`), and
# puts what is attached to a record through it too, so a session id or a password that
# found its way into a message is masked here as well.

import copy
import logging
import re
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass
from typing import Any, Deque, Dict, List, Tuple

from activity import BROKER, Activity

# Requests a page or the desktop app makes by itself, every few seconds. They
# would push everything worth reading out of the buffer.
_ROUTINE_PATHS = frozenset({"/api/log", "/api/state", "/attention", "/healthz", "/readyz"})
_ROUTINE_PREFIXES = ("/static/",)

# A whole uvicorn access line: client address, method, request target, HTTP version and
# status. The rendered text is read, not the record's args: the redacting filter of a
# handler that ran earlier (the terminal's) has already turned the record into finished
# text and cleared its args.
_ACCESS_LINE = re.compile(
    r'(?P<client>[^"]*) - "\S+ (?P<target>\S+) HTTP/[\d.]+" (?P<status>\d{3})'
)


def _is_routine(request_target: str) -> bool:
    """Whether a request target (a path, with or without a query string) is one of
    the routine ones. Only the path counts: a query string, or text elsewhere in the
    log line, that merely contains one of these names does not make a request routine."""
    path = request_target.split("?", 1)[0]
    return path in _ROUTINE_PATHS or path.startswith(_ROUTINE_PREFIXES)


# `/login/<request id>` is the address of one waiting sign-in. The owner already has it,
# and opening it needs the owner's session as well, but a capability-shaped value has no
# business in a log that people read and paste, so the buffer keeps the path without it.
_LOGIN_ID = re.compile(r'( - "\S+ /login/)[^/?#\s"]+')


def _masked(record: logging.LogRecord) -> logging.LogRecord:
    """`record`, or a copy of it with a sign-in request's id masked in an access line.
    A copy, so the other handlers (the terminal's, say) are not affected."""
    if record.name != "uvicorn.access":
        return record
    message = record.getMessage()
    masked = _LOGIN_ID.sub(r"\1***", message, count=1)
    if masked == message:
        return record
    clean = copy.copy(record)
    clean.msg, clean.args = masked, ()
    return clean


class _SkipRoutineRequests(logging.Filter):
    """Leaves out routine requests that succeeded. One that failed is kept, and so is a
    line in any other shape: a log meant for diagnosing problems should err towards
    showing too much."""

    def filter(self, record: logging.LogRecord) -> bool:
        if record.name != "uvicorn.access":
            return True
        try:
            line = _ACCESS_LINE.fullmatch(record.getMessage())
        except Exception:
            return True
        return line is None or int(line["status"]) >= 400 or not _is_routine(line["target"])


TECHNICAL = "Technical"

# What a technical line means, by how it starts. The first that fits is used.
_MEANINGS: Tuple[Tuple[str, str, str], ...] = (
    ("uvicorn.error", "Started server process", "A web server inside the broker started"),
    ("uvicorn.error", "Waiting for application startup", "A web server is getting ready"),
    ("uvicorn.error", "Application startup complete", "A web server is ready"),
    ("uvicorn.error", "Uvicorn running on", "A web server is waiting for connections"),
    ("uvicorn.error", "Shutting down", "A web server is stopping"),
    ("uvicorn.error", "Waiting for", "A web server is finishing what it was doing"),
    ("uvicorn.error", "Application shutdown complete", "A web server has stopped"),
    ("uvicorn.error", "Finished server process", "A web server has stopped"),
    (
        "mcp.server.streamable_http_manager",
        "StreamableHTTP session manager started",
        "The part that talks to the AI clients started",
    ),
    (
        "mcp.server.streamable_http_manager",
        "StreamableHTTP session manager shutting down",
        "The part that talks to the AI clients is stopping",
    ),
    (
        "mcp.server.streamable_http",
        "Terminating session",
        "The broker finished answering an AI client",
    ),
    ("mcp.server", "Processing request of type", "The broker is working on a client's request"),
    ("mcp_server", "Manual authentication mode", "Nobody is signed in to a device yet"),
    ("mcp_server", "Tool ", "More about the line next to this one"),
    ("mcp_server", "Error executing", "More about the line next to this one"),
    ("synology-broker", "Starting the broker", "The broker is starting"),
    ("synology-broker", "The private login is on", "The pages of this app are ready"),
)
# The same, for what is a problem though the broker's own parts did not say it.
_PROBLEMS: Tuple[Tuple[str, str], ...] = (
    ("Invalid HTTP request received", "Something sent the broker a request it could not read"),
    ("Invalid Host header", "Something reached the broker under a name that is not allowed"),
    ("Invalid Origin header", "A web page that is not allowed tried to reach the broker"),
    ("[Errno 98]", "The broker's port is in use by another program"),
    ("[Errno 10048]", "The broker's port is in use by another program"),
)
_UNKNOWN = "Other technical message"

# A client that closed its connection first. Windows makes an error of it in asyncio.
_CLOSED_EARLY = re.compile(r"ConnectionResetError|WinError 10054")

# The parts of the broker itself. What they warn about is written for the owner to read.
_OWN = ("synology-", "broker.", "private_auth.", "auth.", "utils.", "filestation.", "config")
_TOKEN_REFUSED = (
    "An AI client was refused, because its access token is wrong or its access has ended"
)
# The same refusal again within this time is a technical line: a client that goes on trying
# would push everything else out.
_REPEAT_SECONDS = 600


def _access_meaning(line: "re.Match[str]") -> str:
    """What a web request was, for the owner."""
    client, path = line["client"], line["target"].split("?", 1)[0]
    here = client.startswith(("127.", "[::1]", "::1"))
    failed = int(line["status"]) >= 400
    if path == "/mcp":
        who = "An AI client on this PC" if here else "An AI client on another computer"
        end = "it was refused" if failed else "it answered"
        return f"{who} contacted the broker, and {end}"
    if path in ("/healthz", "/readyz"):
        return "The app asked if the broker is running" + (", and it is not ready" * failed)
    return "This app asked the broker for a page" + (", and it was refused" * failed)


@dataclass(frozen=True)
class Entry:
    """A row of the log page. `detail` is folded away until the row is opened."""

    id: int
    day: str
    time: str
    who: str
    text: str
    detail: str = ""
    problem: bool = False
    technical: bool = False


class RingLogHandler(logging.Handler):
    """Keeps the last `capacity` entries of each kind."""

    def __init__(self, capacity: int = 400):
        super().__init__()
        self._activity: Deque[Entry] = deque(maxlen=capacity)
        self._technical: Deque[Entry] = deque(maxlen=capacity)
        self._last_id = 0
        self._token_refused_at = float("-inf")
        self._entries_lock = threading.Lock()
        self._routine = _SkipRoutineRequests()
        self.addFilter(self._routine)

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self._keep(record)
        except Exception:
            self.handleError(record)

    def _clean(self, text: str) -> str:
        """`text` through the filters that this handler took over from the others."""
        record = logging.LogRecord("", logging.INFO, "", 0, text, None, None)
        for one in self.filters:
            if one is not self._routine:
                one.filter(record)  # type: ignore[union-attr]
        return record.getMessage()

    def _keep(self, record: logging.LogRecord) -> None:
        note = getattr(record, "activity", None)
        if isinstance(note, Activity):
            text = self._clean(getattr(record, "activity_text", ""))
            row = {
                "who": note.who,
                "text": text,
                "detail": self._clean(note.detail),
                "problem": record.levelno >= logging.WARNING,
            }
        else:
            row = self._of_line(record)
        moment = time.localtime(record.created)
        with self._entries_lock:
            self._last_id += 1
            entry = Entry(
                id=self._last_id,
                day=time.strftime("%Y-%m-%d", moment),
                time=time.strftime("%H:%M:%S", moment),
                **row,
            )
            (self._technical if entry.technical else self._activity).append(entry)

    def _of_line(self, record: logging.LogRecord) -> Dict[str, Any]:
        """The row for an ordinary log line."""
        message = _masked(record).getMessage().strip()
        # The filters have rendered and redacted a traceback, if there is one.
        original = f"{record.name}: {message}"
        if record.exc_info or record.exc_text:
            trace = record.exc_text or logging.Formatter().formatException(record.exc_info)  # type: ignore[arg-type]
            original = f"{original}\n{self._clean(trace)}"

        technical = {"who": TECHNICAL, "detail": original, "technical": True}
        if record.name == "uvicorn.access":
            line = _ACCESS_LINE.fullmatch(message)
            if line is None:
                return {**technical, "text": _UNKNOWN}
            if line["status"] == "401" and line["target"].split("?", 1)[0] == "/mcp":
                if record.created - self._token_refused_at >= _REPEAT_SECONDS:
                    self._token_refused_at = record.created
                    return self._problem(_TOKEN_REFUSED, original)
            return {**technical, "text": _access_meaning(line)}

        if record.levelno >= logging.WARNING and record.name != "mcp_server":
            if _CLOSED_EARLY.search(original):
                text = "A program closed its connection first, which does no harm"
                return {**technical, "text": text}
            if record.name.startswith(_OWN):
                return self._problem(message, original)
            known = (text for start, text in _PROBLEMS if message.startswith(start))
            return self._problem(next(known, "Something went wrong inside the broker"), original)
        for name, start, text in _MEANINGS:
            if record.name.startswith(name) and message.startswith(start):
                return {**technical, "text": text}
        if record.name == "mcp_server" and record.levelno >= logging.WARNING:
            return self._problem(message, original)
        return {**technical, "text": _UNKNOWN}

    @staticmethod
    def _problem(text: str, original: str) -> Dict[str, Any]:
        first = text.splitlines()[0] if text else ""
        return {"who": BROKER, "text": f"Problem: {first}", "detail": original, "problem": True}

    def entries(self, after: int = 0) -> List[Dict[str, Any]]:
        """The entries newer than the one with the id `after`, oldest first."""
        with self._entries_lock:
            kept = [e for e in (*self._activity, *self._technical) if e.id > after]
        return [asdict(entry) for entry in sorted(kept, key=lambda entry: entry.id)]


def attach(capacity: int = 400) -> RingLogHandler:
    """Add a ring buffer to the root logger, redacted exactly as the handlers already
    there. Call it after logging has been set up."""
    root = logging.getLogger()
    handler = RingLogHandler(capacity)
    for existing in root.handlers:
        for log_filter in existing.filters:
            if log_filter not in handler.filters:
                handler.addFilter(log_filter)
    root.addHandler(handler)
    return handler
