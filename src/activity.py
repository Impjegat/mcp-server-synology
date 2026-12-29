# src/activity.py - What the owner's log says: who did what, in plain words.
#
# An entry is an ordinary log record with an `Activity` attached. The terminal's handler
# prints its sentence like any other line; the page's log buffer (private_auth/logbuffer.py)
# shows it as a row, with `detail` folded away under it. `detail` is the command an AI
# client gave, or the list of what the owner changed. It is only on the attachment, so it
# is never printed or written to a file: it lives in the broker's memory and goes with it.
#
# Nothing here decides anything. A credential is never part of an entry: an argument whose
# name says it is one, the text of a file, and the parts of an address that can carry a
# token are replaced by a note, and the buffer redacts what is left like any other line.

import json
import logging
import re
from dataclasses import dataclass
from typing import Any, List, Mapping, Tuple
from urllib.parse import urlsplit

from broker.errors import AUTHENTICATION_REQUIRED, AUTHORIZATION_DENIED
from tool_catalog import DONE, title_for
from utils.redact import redact

# The owner, and the broker itself. An AI client goes by its name in the policy.
OWNER = "You"
BROKER = "Broker"

logger = logging.getLogger("synology-activity")
# The owner's log is there whatever level the terminal was asked to show.
logger.setLevel(logging.INFO)

_LONGEST_VALUE = 300
_LONGEST_REASON = 300
_NOT_SHOWN = "(not shown)"
# An argument with one of these in its name is a credential. Wider than what any tool has
# today, because it costs nothing to leave a value out.
_CREDENTIAL_NAME = re.compile(
    r"pass(word|wd|phrase|code)|pwd|otp|token|secret|credential|cookie|device_?id|(api|private)_?key",
    re.IGNORECASE,
)
# Arguments that carry the text of a file.
_CONTENT = frozenset({"content"})
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:\S+")


@dataclass(frozen=True)
class Activity:
    who: str
    detail: str = ""


def record(who: str, text: str, *, detail: str = "", problem: bool = False) -> None:
    """Add an entry: `who` did `text`. A problem is shown in red and says so."""
    if problem:
        text = f"Problem: {text}"
    logger.log(
        logging.WARNING if problem else logging.INFO,
        "%s: %s",
        who,
        text,
        extra={"activity": Activity(who, detail), "activity_text": text},
    )


# -- the command an AI client gave ------------------------------------------------


def _is_credential(name: str) -> bool:
    return _CREDENTIAL_NAME.search(name) is not None


def _printable(text: str) -> str:
    """`text` with every character that prints as nothing, or changes how the rest reads,
    written as its code. Line breaks are kept."""
    return "".join(
        c if c.isprintable() or c == "\n" else c.encode("unicode_escape").decode("ascii")
        for c in text
    )


def _without_secrets(url: str) -> str:
    """An address without the parts that can carry a password or a token."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return _NOT_SHOWN
    place = parts.netloc.rpartition("@")[2]
    shown = f"{parts.scheme}:" + (f"//{place}" if place else "") + parts.path
    return shown + (f"?{_NOT_SHOWN}" if parts.query or parts.fragment else "")


def _shown(name: str, value: Any) -> Any:
    """What may be shown of the argument `name`: the value with anything secret or long
    replaced."""
    if _is_credential(name):
        return _NOT_SHOWN
    if name in _CONTENT:
        return f"({len(value) if isinstance(value, str) else 0:,} characters, not shown)"
    if isinstance(value, Mapping):
        return {str(key): _shown(str(key), item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_shown("", item) for item in value]
    if isinstance(value, str):
        text = _without_secrets(value) if _URL.fullmatch(value) else value
        return text if len(text) <= _LONGEST_VALUE else text[:_LONGEST_VALUE] + "..."
    return value


def _credentials(value: Any, secret: bool = False) -> List[str]:
    """Every text given as a credential, so that it is masked elsewhere in the command."""
    if isinstance(value, Mapping):
        return [
            found
            for key, item in value.items()
            for found in _credentials(item, secret or _is_credential(str(key)))
        ]
    if isinstance(value, (list, tuple)):
        return [found for item in value for found in _credentials(item, secret)]
    return [value] if secret and isinstance(value, str) and len(value) >= 4 else []


def command(name: str, arguments: Mapping[str, Any]) -> str:
    """The call as one line: the tool's name and what it was given."""
    parts = []
    for key, value in arguments.items():
        shown, label = _shown(key, value), str(key)[:60]
        if _is_credential(key):
            # Not `password=...`: the log's own redaction rewrites that form.
            parts.append(f"{label} {_NOT_SHOWN}")
        elif key in _CONTENT:
            parts.append(f"{label}={shown}")  # a note, so not in quotes
        else:
            parts.append(f"{label}={json.dumps(shown, ensure_ascii=False, default=str)}")
    line = "  ".join([name[:80], " ".join(parts)]).rstrip()
    return _printable(redact(line, live_secrets=_credentials(arguments)) or "")


# -- what became of it -------------------------------------------------------------

_ABOUT_NO_DEVICE = frozenset({"synology_status", "synology_list_nas"})
_REFUSALS: Tuple[Tuple[str, str], ...] = (
    ("may not delete anything in that folder", "because Delete is not allowed in this folder"),
    ("may not change anything in that folder", "because Write is not allowed in this folder"),
    ("outside the folders this client may use", "because this client may not use this folder"),
    ("only a configured NAS may be targeted", "because that is not one of your devices"),
    ("is not permitted for this client", "because this client may not do that"),
)


# The client is told how to say it, and its next try usually does.
_WHICH_DEVICE = ("No nas_name or base_url provided", "More than one NAS is connected")


def _reason(name: str, message: str) -> str:
    """A tool's error message, short and on one line."""
    text = message.strip()
    for start in (f"{AUTHORIZATION_DENIED}:", f"Error executing {name}:"):
        text = text.removeprefix(start).strip()
    text = _printable(" ".join(text.split()))
    return text if len(text) <= _LONGEST_REASON else text[:_LONGEST_REASON] + "..."


def outcome(name: str, device: str, failed: bool, message: str) -> Tuple[str, bool]:
    """The sentence for a finished call and whether it is a problem. `device` is what the
    NAS is called, or "" if the call was for none; `message` is what a failed call said."""
    where = f" on {device}" if device else ""
    if name in _ABOUT_NO_DEVICE:
        where = ""
    if not failed:
        return DONE.get(name, f'Used "{title_for(name) or name}"') + where, False
    if message.startswith(AUTHENTICATION_REQUIRED):
        return f"Asked to sign in to {device or 'a device'}", False
    title = f'"{title_for(name) or name}"'
    if message.startswith(AUTHORIZATION_DENIED):
        for said, why in _REFUSALS:
            if said in message:
                return f"{title} was refused{where}, {why}", True
        return f"{title} was refused{where}: {_reason(name, message)}", True
    if any(said in message for said in _WHICH_DEVICE):
        return f"{title} did not work, because the client did not say which device it meant", True
    if message.startswith(f"Tool '{name}' is not available"):
        return f"{title} was refused, because the broker is in restricted mode", True
    return f"{title} did not work{where}: {_reason(name, message)}", True
