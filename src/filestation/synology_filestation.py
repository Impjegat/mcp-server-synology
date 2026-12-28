# src/synology_filestation.py - Synology FileStation API utilities

import contextvars
import json
import logging
import os
import posixpath
import re
import tempfile
import threading
import time
import unicodedata
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode

import requests

from broker.errors import AuthenticationRequired, AuthorizationDenied, RedirectRefused
from broker.file_policy import DELETE, READ, WRITE, FolderGuard
from utils import nas_tls
from utils.redact import redact
from utils.synology_api import (
    raise_if_authentication_required,
    raise_unless_read_only,
    recover_session,
    refuse_redirect,
)

logger = logging.getLogger(__name__)

# Paths no path-taking method below may touch, read or write. See
# _check_critical_path.
#
# Volume roots and /homes are blocked only as exact matches: they're raw
# volume mounts and the aggregate home-directories share, not places real
# files live directly — but /volume2/photo or /homes/alice are ordinary
# user shares/subfolders and must stay reachable, so these are NOT
# prefix-matched. Synology NAS units commonly expose more than one storage
# volume (/volume1, /volume2, ...), so this is a pattern, not a fixed name.
_VOLUME_ROOT_RE = re.compile(r"/volume\d+")
_CRITICAL_PATHS_EXACT = ("/homes",)
# True OS-level directories have no legitimate DSM share overlap at all, so
# every path under them is blocked too (e.g. /etc/passwd, not just /etc).
_CRITICAL_PATHS_PREFIX = ("/var", "/etc", "/usr", "/bin", "/sbin")

# Time limits for the operations that start a DSM task and poll it (search,
# delete, move). Each limit is one wall-clock budget that covers the request
# that starts the task and the polling that follows; every request made inside
# it is cut off at whatever time is left (see _make_request's `deadline`).
# Fetching a finished search's results, and stopping the task during cleanup,
# are not inside that budget: each gets its own short allowance below, which
# is why the worst case is a little more than the stated limit —
#   search_files  _SEARCH_LIMIT + _RESULTS_TIMEOUT + _CLEANUP_TIMEOUT = 140 s
#   delete        _DELETE_LIMIT + _CLEANUP_TIMEOUT                    = 125 s
#   move_file     _MOVE_LIMIT + _CLEANUP_TIMEOUT                      =  65 s
_SEARCH_LIMIT = 120
_DELETE_LIMIT = 120
_MOVE_LIMIT = 60
_REQUEST_TIMEOUT = 15  # a single request, when no deadline is bounding it
_RESULTS_TIMEOUT = 15  # fetching a finished search's results
_CLEANUP_TIMEOUT = 5  # stopping a task that is abandoned or failed
_POLL_INTERVAL = 0.5
# DSM sometimes drops a search it has just started. The original project measured
# about 60% of them on DSM 7.3.2, up to nine in a row, so start again generously.
_SEARCH_ATTEMPTS = 20
_SEARCH_RETRY_DELAY = 0.2
_SEARCH_PAGE_SIZE = 1000


class _DeadlineError(Exception):
    """A time budget ran out. Raised by `_make_request` and `_wait_for_task`;
    each operation turns it into its own "timed out after N seconds" error."""


class _MoveOutcomeUnknown(Exception):  # noqa: N818 - it says what is not known, not an error
    """Time ran out with a move under way: the item may be in either folder."""


def _decode_downloaded_text(content: bytes, declared_encoding: Optional[str]) -> str:
    """Decode a downloaded file's bytes the way `requests.Response.text`
    would: use the declared encoding if the server sent one, otherwise
    auto-detect (mirroring `Response.apparent_encoding`) instead of
    assuming UTF-8. DSM's download endpoint doesn't send a charset, so the
    auto-detect path is the common case here, not an edge case.

    This can't just call `response.apparent_encoding` — that reads
    `response.content`, which raises once the body has already been
    consumed via `iter_content()` (needed here to enforce the size cap
    against the actual bytes read, not just pre-download metadata).
    """
    if declared_encoding:
        return content.decode(declared_encoding, errors="replace")
    try:
        import charset_normalizer

        detected = charset_normalizer.detect(content)["encoding"]
    except Exception:
        detected = None
    return content.decode(detected or "utf-8", errors="replace")


def _dsm_download_error_code(body: bytes) -> Optional[str]:
    """If `body` is a DSM error envelope, return its error code (or
    "unknown"); return None if it is anything else.

    DSM's download endpoint reports failures as a small JSON body,
    `{"success": false, "error": {"code": N}}`, served with a JSON
    Content-Type — but a real `.json` file downloads with that same
    Content-Type. So a JSON Content-Type alone can't tell the two apart; the
    body has to look like the error envelope: an object whose `success` is
    `false` and that carries an `error` key. Anything else — a list, a
    scalar, invalid JSON, an object without those two keys — is the file's
    own content.
    """
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        # ValueError covers both malformed JSON and a body that isn't valid
        # text in any JSON encoding; RecursionError is a deeply nested
        # (but size-capped) file blowing the parser's stack.
        return None
    if not isinstance(data, dict) or data.get("success") is not False or "error" not in data:
        return None
    error = data["error"]
    return str(error.get("code", "unknown")) if isinstance(error, dict) else "unknown"


class SynologyFileStation:
    """Handles Synology FileStation API operations."""

    def __init__(
        self,
        base_url: str,
        session_id: str,
        verify_ssl: bool = True,
        syno_token: Optional[str] = None,
        max_file_content_size: int = 1_000_000,
        folder_guard: Optional[FolderGuard] = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.session_id = session_id
        self.verify_ssl = verify_ssl
        self.syno_token = syno_token
        self.api_url = f"{self.base_url}/webapi/entry.cgi"
        # get_file_content refuses to download a file larger than this,
        # checked via file metadata before any download request is made.
        self.max_file_content_size = max_file_content_size
        # Broker mode: only the folders the client's policy lists may be
        # reached. See `_check_critical_path` and `_verify_location`.
        self.folder_guard = folder_guard

    def _csrf_headers(self, *, post: bool) -> Dict[str, str]:
        """Build request headers, including X-SYNO-TOKEN for DSM 7.3.2+ CSRF.

        Always sets the UTF-8 charset on POSTs (preserves prior Unicode behavior).
        """
        headers: Dict[str, str] = {}
        if post:
            headers["Content-Type"] = "application/x-www-form-urlencoded; charset=utf-8"
        if self.syno_token:
            headers["X-SYNO-TOKEN"] = self.syno_token
        return headers

    def _upload_url(self, api: str, version: str, method: str) -> str:
        """The address of an upload, with the API and the session in its query.

        DSM reads the session of an upload from the address, before the body:
        with `_sid` only in the multipart body it answers 119 ("SID not found")
        to a session that is fine, and the broker then ends a good sign-in. Its
        own web page and the common Synology libraries send it here too. Every
        error raised from an upload is redacted, as for the GETs, which carry
        `_sid` in their address in the same way."""
        query = urlencode(
            {"api": api, "version": version, "method": method, "_sid": self.session_id}
        )
        return f"{self.api_url}?{query}"

    def _redact(self, message: str) -> str:
        """Redact this instance's live secrets from an error message."""
        return redact(message, live_secrets=[self.session_id, self.syno_token])

    def _make_request(
        self,
        api: str,
        version: str,
        method: str,
        use_post: bool = False,
        *,
        deadline: Optional[float] = None,
        _retry: bool = True,
        **params,
    ) -> Dict[str, Any]:
        """Make a request to Synology API.

        A lost session (DSM 106/107/119) is handled by `utils.synology_api`:
        manual mode raises `AuthenticationRequired`; legacy mode renews the
        session from its cached login once and repeats a read (`_retry` stops
        it looping). A change is never repeated, whatever its HTTP verb: it
        raises `SessionRenewedNotRepeated` with the session already renewed.

        `deadline` is a `time.monotonic()` timestamp the request must not
        outlive. Without one the request is limited only by its own timeout
        (`_REQUEST_TIMEOUT`). With one, the request is given at most the time
        that is left: it is not sent at all if none is, its timeout is capped
        to what remains, and — because a `requests` timeout limits each
        connect and each read, not the whole exchange, so a server that keeps
        trickling bytes can outlast it — it is also abandoned outright when the
        time is up. Running out of time raises `_DeadlineError`.
        """
        request_params = {
            "api": api,
            "version": version,
            "method": method,
            "_sid": self.session_id,
            **params,
        }

        timeout: float = _REQUEST_TIMEOUT
        remaining: Optional[float] = None
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise _DeadlineError()
            timeout = min(_REQUEST_TIMEOUT, remaining)

        def send() -> Any:
            if use_post:
                response = nas_tls.post(
                    self.api_url,
                    data=request_params,
                    headers=self._csrf_headers(post=True),
                    verify=self.verify_ssl,
                    timeout=timeout,
                    allow_redirects=False,
                )
            else:
                response = nas_tls.get(
                    self.api_url,
                    params=request_params,
                    headers=self._csrf_headers(post=False) or None,
                    verify=self.verify_ssl,
                    timeout=timeout,
                    allow_redirects=False,
                )
            refuse_redirect(response)
            response.raise_for_status()
            return response.json()

        try:
            data = send() if remaining is None else self._run_within(send, remaining)
        except requests.RequestException as e:
            if (
                isinstance(e, requests.Timeout)
                and remaining is not None
                and remaining < _REQUEST_TIMEOUT
            ):
                # The timeout that fired was the one cut down to the time left,
                # so it is the deadline arriving, not a slow NAS.
                raise _DeadlineError() from None
            # This GET request's URL carries `_sid=<session_id>` directly, and
            # `str(e)` on a RequestException commonly embeds the full URL —
            # redact before it propagates. Backstop; the tool-response
            # boundary in mcp_server.py also redacts.
            raise Exception(self._redact(f"Network error: {e}"))

        if not data.get("success"):
            error_code = data.get("error", {}).get("code", "unknown")
            error_info = data.get("error", {})

            raise_if_authentication_required(error_code)
            if _retry:
                recovered = recover_session(self.base_url, self.session_id, error_code)
                if recovered:
                    self.session_id, self.syno_token = recovered
                    # Only a read is repeated. Whether a request is one is decided by
                    # its method, not by GET or POST: a rename and the start of a
                    # delete or a move are GETs. A change stops here, with the
                    # session already renewed for the caller's next try.
                    raise_unless_read_only(api, method)
                    return self._make_request(
                        api, version, method, use_post, deadline=deadline, _retry=False, **params
                    )

            # Include detailed error information if available
            error_message = f"Synology API error: {error_code}"

            # Check for detailed errors array as mentioned in documentation
            if "errors" in error_info and error_info["errors"]:
                detailed_errors = []
                for err in error_info["errors"]:
                    err_detail = f"Code {err.get('code', 'unknown')}"
                    if "path" in err:
                        err_detail += f" for path: {err['path']}"
                    detailed_errors.append(err_detail)
                error_message += f" - Details: {'; '.join(detailed_errors)}"

            raise Exception(error_message)

        return data.get("data", {})

    @staticmethod
    def _run_within(func, seconds: float) -> Any:
        """Call `func()` and return its result, or raise `_DeadlineError` if
        it has not finished within `seconds`.

        `func` runs in a daemon thread, so giving up on it cannot hold up the
        caller or the process's exit. The abandoned request's result is
        discarded, and the `requests` timeout inside it still ends it in the
        background. Most such requests are reads (a task's status, a listing,
        a stop), but the request that *starts* a search, delete or move is
        not: the NAS may act on it even though no answer — and so no task id —
        ever reaches us. Callers that start something destructive therefore
        say so when that request is abandoned (see `delete` and `move_file`).
        The caller's context (which carries the secrets being redacted from
        log output) is copied into the thread.
        """
        outcome: Dict[str, Any] = {}

        def target() -> None:
            try:
                outcome["value"] = func()
            except Exception as e:  # handed back to the caller's thread below
                outcome["error"] = e

        thread = threading.Thread(
            target=contextvars.copy_context().run, args=(target,), daemon=True
        )
        thread.start()
        thread.join(seconds)
        if thread.is_alive():
            raise _DeadlineError()
        if "error" in outcome:
            raise outcome["error"]
        return outcome["value"]

    def _wait_for_task(self, api: str, version: str, task_id: str, deadline: float) -> Dict:
        """Poll a DSM task's status until it reports `finished`, and return that
        status. Raises `_DeadlineError` once `deadline` (a `time.monotonic()`
        timestamp) passes: every status request is cut off at the time left,
        and the deadline is checked again after each response, so the poll
        loop never starts another round it has no time for."""
        while True:
            status_data = self._make_request(
                api, version, "status", taskid=task_id, deadline=deadline
            )
            if status_data.get("finished"):
                return status_data
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise _DeadlineError()
            time.sleep(min(_POLL_INTERVAL, remaining))

    def _stop_task(self, api: str, version: str, task_id: str, *, also_clean: bool = False) -> None:
        """Ask DSM to stop a task that is being abandoned or has failed, and, for a
        search (`also_clean`), to forget it. Bounded by `_CLEANUP_TIMEOUT` in all,
        and any failure is ignored: this is cleanup, and must not replace the
        error that made it necessary."""
        deadline = time.monotonic() + _CLEANUP_TIMEOUT
        for method in ("stop", "clean") if also_clean else ("stop",):
            try:
                self._make_request(api, version, method, taskid=task_id, deadline=deadline)
            except Exception:
                pass

    def _make_upload_request(
        self, api: str, version: str, method: str, files: Dict[str, Any], **params
    ) -> Dict[str, Any]:
        """Make an upload request to Synology API."""
        # Multipart upload — let requests set Content-Type with the boundary;
        # we only thread the X-SYNO-TOKEN header (no charset override here).
        # The API and the session go in the address (see `_upload_url`); the
        # upload's own fields go in the body, before the file.
        upload_headers = {"X-SYNO-TOKEN": self.syno_token} if self.syno_token else None
        try:
            response = nas_tls.post(
                self._upload_url(api, version, method),
                data=params,
                files=files,
                headers=upload_headers,
                verify=self.verify_ssl,
                timeout=15,
                allow_redirects=False,
            )
            refuse_redirect(response)
            response.raise_for_status()
            data = response.json()
        except requests.RequestException as e:
            raise Exception(self._redact(f"Network error: {e}"))

        if not data.get("success"):
            error_code = data.get("error", {}).get("code", "unknown")
            raise_if_authentication_required(error_code)
            raise Exception(f"Synology API error: {error_code}")

        return data.get("data", {})

    def _format_path(self, path: str) -> str:
        """Format path for Synology API."""
        # Collapse any run of leading slashes to exactly one *before*
        # normpath: posixpath.normpath has a POSIX quirk where it preserves
        # exactly two leading slashes verbatim (three or more collapse to
        # one), so "//etc/passwd" would otherwise survive unchanged and
        # bypass a "/etc" prefix check even though the filesystem treats
        # "//" the same as "/".
        path = "/" + path.lstrip("/")

        # Resolve "." / ".." segments (POSIX-style, regardless of the host
        # OS this process runs on) before anything downstream — otherwise
        # e.g. "/share/../etc/passwd" never matches _check_critical_path's
        # prefix check on the literal, unresolved string, even though it
        # names a critical path once resolved.
        path = posixpath.normpath(path)

        # Normalize Unicode characters to NFC form (most common for filesystems)
        path = unicodedata.normalize("NFC", path)
        return path

    def list_shares(self) -> List[Dict[str, Any]]:
        """List all available shares."""
        data = self._make_request("SYNO.FileStation.List", "2", "list_share")
        shares = data.get("shares", [])
        if self.folder_guard is not None:
            # Only shares that are, hold or sit inside an allowed folder.
            shares = [s for s in shares if self.folder_guard.share_visible(s.get("path") or "")]

        return [
            {
                "name": share.get("name"),
                "path": share.get("path"),
                "description": share.get("desc", ""),
                "is_writable": share.get("iswritable", False),
            }
            for share in shares
        ]

    def list_directory(self, path: str, additional_info: bool = True) -> List[Dict[str, Any]]:
        """List contents of a directory."""
        formatted_path = self._format_path(path)
        self._check_critical_path(formatted_path)
        # Worked out once, here, for the folder and for every child below.
        denied = self._denied_locations()
        self._verify_location(formatted_path, denied)

        params: Dict[str, Any] = {"folder_path": formatted_path}

        additional_fields = ["time", "size", "owner", "perm"] if additional_info else []
        if self.folder_guard is not None:
            # Ask where each child really lives, so it can be judged below.
            additional_fields.append("real_path")
        if additional_fields:
            # DSM 7.3.2 silently drops the comma-string form; expects a JSON array.
            # Verified live: comma-string → no `additional` field in response;
            # JSON array → returns time/size/owner/perm as documented.
            params["additional"] = json.dumps(additional_fields)

        data = self._make_request("SYNO.FileStation.List", "2", "list", **params)
        files = data.get("files", [])
        if self.folder_guard is not None:
            # The folder asked for was checked above, but its children are not
            # necessarily the client's: a denied name, a denied folder, a link
            # leading out of the root or into a denied folder. Each is judged like
            # a search hit, and one that cannot be shown to be allowed is omitted,
            # with its metadata.
            shown = [entry for entry in files if self._entry_allowed(entry, denied)]
            if len(shown) != len(files):
                # A count and nothing else: no name or path reaches the log.
                logger.debug("A listing left out %d entries", len(files) - len(shown))
            files = shown

        result = []
        for file_info in files:
            item = {
                "name": file_info.get("name"),
                "path": file_info.get("path"),
                "type": "directory" if file_info.get("isdir") else "file",
                "size": file_info.get("size", 0),
            }

            # Add additional info if available
            if "additional" in file_info:
                additional = file_info["additional"]

                # DSM returns the requested "size" additional field nested
                # here, same as time/owner/perm below — not at the file
                # object's top level, despite the fallback above.
                if "size" in additional:
                    item["size"] = additional["size"]

                if "time" in additional:
                    time_info = additional["time"]
                    item.update(
                        {
                            "created": time_info.get("crtime"),
                            "modified": time_info.get("mtime"),
                            "accessed": time_info.get("atime"),
                        }
                    )

                if "owner" in additional:
                    owner_info = additional["owner"]
                    item.update(
                        {
                            "owner": owner_info.get("user", "unknown"),
                            "group": owner_info.get("group", "unknown"),
                        }
                    )

                if "perm" in additional:
                    perm_info = additional["perm"]
                    item["permissions"] = perm_info.get("posix", "unknown")

            result.append(item)

        return result

    def get_file_info(self, path: str, *, deadline: Optional[float] = None) -> Dict[str, Any]:
        """Get detailed information about a file or directory. `deadline` is
        passed to the request (see `_make_request`); `delete` uses it so that
        looking the path up counts against its time limit."""
        formatted_path = self._format_path(path)
        self._check_critical_path(formatted_path)
        self._verify_location(formatted_path)

        data = self._make_request(
            "SYNO.FileStation.List",
            "2",
            "getinfo",
            deadline=deadline,
            path=formatted_path,
            # DSM 7.3.2 requires JSON array; comma-string is silently ignored.
            additional=json.dumps(["time", "size", "owner", "perm"]),
        )

        files = data.get("files", [])
        if not files:
            raise FileNotFoundError(f"File not found: {path}")

        file_info = files[0]

        # DSM reports a per-path failure (e.g. 408 for a missing path) inside
        # the entry itself, with the request as a whole still success:true.
        if "code" in file_info:
            if file_info["code"] == 408:
                raise FileNotFoundError(f"File not found: {path}")
            raise Exception(f"Cannot get info for {path} (DSM error {file_info['code']})")

        result = {
            "name": file_info.get("name"),
            "path": file_info.get("path"),
            "type": "directory" if file_info.get("isdir") else "file",
            "size": file_info.get("size", 0),
        }

        # Add additional info
        if "additional" in file_info:
            additional = file_info["additional"]

            # DSM returns the requested "size" additional field nested
            # here, same as time/owner/perm below — not at the file
            # object's top level, despite the fallback above. Without this,
            # get_file_content's size cap (checked via this method's "size")
            # never fires against a real NAS.
            if "size" in additional:
                result["size"] = additional["size"]

            if "time" in additional:
                time_info = additional["time"]
                result.update(
                    {
                        "created": time_info.get("crtime"),
                        "modified": time_info.get("mtime"),
                        "accessed": time_info.get("atime"),
                    }
                )

            if "owner" in additional:
                owner_info = additional["owner"]
                result.update(
                    {
                        "owner": owner_info.get("user", "unknown"),
                        "group": owner_info.get("group", "unknown"),
                    }
                )

            if "perm" in additional:
                perm_info = additional["perm"]
                result["permissions"] = perm_info.get("posix", "unknown")

        return result

    def search_files(self, path: str, pattern: str) -> List[Dict[str, Any]]:
        """Search a folder, and everything under it, for names containing `pattern`.

        DSM compares without regard to case and gives wildcards no meaning of
        their own: `*.pdf` finds what `.pdf` finds.

        Starting the search and waiting for it to finish share one
        `_SEARCH_LIMIT` (120 s) budget; every request inside it is cut off at
        the time left. Fetching further pages of results (up to
        `_RESULTS_TIMEOUT`) and ending the task afterwards (up to
        `_CLEANUP_TIMEOUT`) have their own allowances, so the call takes at
        most 140 s in all.
        """
        formatted_path = self._format_path(path)
        self._check_critical_path(formatted_path)
        # Worked out once, here, for the folder and for every hit below.
        denied = self._denied_locations()
        self._verify_location(formatted_path, denied)

        # A wall-clock deadline, not a tally of time spent sleeping: each
        # request can itself take time a sleep counter never sees.
        deadline = time.monotonic() + _SEARCH_LIMIT
        found: Optional[List[Dict[str, Any]]] = None
        try:
            for attempt in range(_SEARCH_ATTEMPTS):
                if attempt:
                    time.sleep(_SEARCH_RETRY_DELAY)
                found = self._run_search(formatted_path, pattern, deadline)
                if found is not None:
                    break
        except _DeadlineError:
            raise Exception(f"Search operation timed out after {_SEARCH_LIMIT} seconds") from None
        if found is None:
            raise Exception(
                f"The NAS dropped the search {_SEARCH_ATTEMPTS} times in a row. "
                "Trying again usually works."
            )

        return [
            {
                "name": file_info.get("name"),
                "path": file_info.get("path"),
                "type": "directory" if file_info.get("isdir") else "file",
                "size": (file_info.get("additional") or {}).get("size", file_info.get("size", 0)),
            }
            for file_info in found
            if self._entry_allowed(file_info, denied)
        ]

    def _run_search(
        self, formatted_path: str, pattern: str, deadline: float
    ) -> Optional[List[Dict[str, Any]]]:
        """Run one search task and return everything it found, unfiltered, or None
        if DSM dropped the task. Raises `_DeadlineError` when time runs out."""
        start_data = self._make_request(
            "SYNO.FileStation.Search",
            "2",
            "start",
            deadline=deadline,
            folder_path=formatted_path,
            pattern=pattern,
        )
        task_id = start_data.get("taskid")
        if not task_id:
            raise Exception("Failed to start search task")

        try:
            # A search has no `status` method (DSM answers 103); its `list` says
            # whether it has finished.
            while True:
                page = self._search_page(task_id, 0, deadline)
                if page is None:
                    return None
                if page.get("finished"):
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise _DeadlineError()
                time.sleep(min(_POLL_INTERVAL, remaining))

            # The remaining pages get a fresh allowance, so a search that finishes
            # just inside its limit is not thrown away for want of time to read it.
            files = list(page.get("files") or [])
            total = page.get("total", len(files))
            results_deadline = time.monotonic() + _RESULTS_TIMEOUT
            while len(files) < total:
                try:
                    page = self._search_page(task_id, len(files), results_deadline)
                except _DeadlineError:
                    raise Exception(
                        f"Search finished, but fetching its results timed out after "
                        f"{_RESULTS_TIMEOUT} seconds"
                    ) from None
                if page is None:
                    # Gone part-way: start over rather than pass off some of the
                    # results as all of them.
                    return None
                batch = page.get("files") or []
                if not batch:
                    break
                files.extend(batch)
            return files
        finally:
            self._stop_task("SYNO.FileStation.Search", "2", task_id, also_clean=True)

    def _search_page(self, task_id: str, offset: int, deadline: float) -> Optional[Dict[str, Any]]:
        """One page of a search's results, or None if DSM no longer has the task.

        A live task always reports `total` or `files`, even while it runs; for one
        it does not know, DSM answers `finished` with neither. Asked twice before
        that is believed."""
        additional = ["size"]
        if self.folder_guard is not None:
            # Ask where each hit really lives, so a link out of the searched
            # folder can be filtered out.
            additional.append("real_path")
        for attempt in range(2):
            if attempt:
                time.sleep(min(_POLL_INTERVAL, max(0.0, deadline - time.monotonic())))
            data = self._make_request(
                "SYNO.FileStation.Search",
                "2",
                "list",
                deadline=deadline,
                taskid=task_id,
                offset=offset,
                limit=_SEARCH_PAGE_SIZE,
                additional=json.dumps(additional),
            )
            if "total" in data or "files" in data:
                return data
        return None

    def rename_file(
        self, path: str, new_name: str, *, deadline: Optional[float] = None
    ) -> Dict[str, Any]:
        """Rename a file or directory. `deadline` is passed to the request (see
        `_make_request`); `move_file` uses it to stay inside its time limit.

        Args:
            path: Full path to the file/directory to rename
            new_name: New name for the file/directory (just the name, not full path)

        Returns:
            Dict with operation result
        """
        formatted_path = self._format_path(path)

        # Check for critical paths
        self._check_critical_path(formatted_path, WRITE, whole=True)
        self._verify_location(formatted_path, need=WRITE, whole=True)

        # Validate new name
        if not new_name or new_name.strip() == "":
            raise Exception("New name cannot be empty")

        # Remove any path separators from new name
        new_name = new_name.strip().replace("/", "").replace("\\", "")

        if not new_name:
            raise Exception("Invalid new name")
        self._check_critical_path(f"{posixpath.dirname(formatted_path)}/{new_name}", WRITE)

        # According to official Synology API docs, path and name must be JSON arrays even for single values
        # The parameters should be formatted as: path=["/path"] and name=["name"]
        # Let requests library handle URL encoding automatically

        # Create JSON arrays without manual URL encoding - let requests handle it
        path_array = json.dumps([formatted_path])
        name_array = json.dumps([new_name])

        # Use GET request as specified in official documentation
        self._make_request(
            "SYNO.FileStation.Rename",
            "2",
            "rename",
            use_post=False,  # Official docs specify GET
            deadline=deadline,
            path=path_array,
            name=name_array,
        )

        # Get the parent directory path
        parent_dir = os.path.dirname(formatted_path)
        new_path = os.path.join(parent_dir, new_name).replace("\\", "/")

        return {
            "success": True,
            "old_path": formatted_path,
            "new_path": new_path,
            "old_name": os.path.basename(formatted_path),
            "new_name": new_name,
            "message": f"Successfully renamed '{os.path.basename(formatted_path)}' to '{new_name}'",
        }

    def create_file(self, path: str, content: str = "", overwrite: bool = False) -> Dict[str, Any]:
        """Create a new file with specified content.

        Args:
            path: Full path where the file should be created (must start with /)
            content: Content to write to the file (default: empty string)
            overwrite: Whether to overwrite existing file (default: False)

        Returns:
            Dict with operation result
        """
        formatted_path = self._format_path(path)

        # Validate path
        if not formatted_path or formatted_path == "/":
            raise Exception("Invalid file path")

        self._check_critical_path(formatted_path, WRITE)
        self._verify_location(formatted_path, need=WRITE)

        # Get directory and filename
        directory = os.path.dirname(formatted_path)
        filename = os.path.basename(formatted_path)

        if not filename:
            raise Exception("Invalid filename")

        # Create temporary file with content
        with tempfile.NamedTemporaryFile(mode="w", delete=False, encoding="utf-8") as temp_file:
            temp_file.write(content)
            temp_file_path = temp_file.name

        try:
            # Use context manager for session to prevent resource leak
            with nas_tls.session(self.verify_ssl) as session:
                with open(temp_file_path, "rb") as payload:
                    # The API and the session go in the address, where DSM
                    # reads them for an upload (see `_upload_url`); with `_sid`
                    # only in the body DSM answers 119 and the broker ends a
                    # good sign-in. The upload's own fields go in the body.
                    files = {"file": (filename, payload, "text/plain")}

                    data = {
                        "path": directory,
                        "create_parents": "true",
                        "overwrite": str(overwrite).lower(),
                    }

                    # Make the request — thread X-SYNO-TOKEN for DSM 7.3.2+ CSRF;
                    # let requests set Content-Type with the multipart boundary.
                    upload_headers = {"X-SYNO-TOKEN": self.syno_token} if self.syno_token else None
                    try:
                        response = session.post(
                            self._upload_url("SYNO.FileStation.Upload", "2", "upload"),
                            files=files,
                            data=data,
                            headers=upload_headers,
                            verify=self.verify_ssl,
                            timeout=15,
                            allow_redirects=False,
                        )
                        refuse_redirect(response)
                        response.raise_for_status()
                        result = response.json()
                    except requests.RequestException as e:
                        raise Exception(self._redact(f"Network error: {e}"))

                    if not result.get("success"):
                        error_code = result.get("error", {}).get("code", "unknown")
                        # A lost session is not an upload failure: in manual mode it
                        # is `AuthenticationRequired`, as for every other request.
                        raise_if_authentication_required(error_code)
                        raise Exception(f"Upload failed with error: {error_code}")

            return {
                "success": True,
                "path": formatted_path,
                "filename": filename,
                "directory": directory,
                "size": len(content.encode("utf-8")),
                "message": f"Successfully created file '{filename}' at '{directory}'",
            }

        finally:
            # Clean up temporary file
            try:
                os.unlink(temp_file_path)
            except Exception:
                pass  # Ignore cleanup errors

    def create_directory(
        self, folder_path: str, name: str, force_parent: bool = False
    ) -> Dict[str, Any]:
        """Create a new directory.

        Args:
            folder_path: Parent directory path where the new folder should be created (must start with /)
            name: Name of the new directory to create
            force_parent: Whether to create parent directories if they don't exist (default: False)

        Returns:
            Dict with operation result
        """
        formatted_folder_path = self._format_path(folder_path)

        # Validate folder path
        if not formatted_folder_path:
            raise Exception("Invalid folder path")

        self._check_critical_path(formatted_folder_path, WRITE)
        self._verify_location(formatted_folder_path, need=WRITE)

        # Validate name
        if not name or name.strip() == "":
            raise Exception("Directory name cannot be empty")

        # Remove any path separators from name
        clean_name = name.strip().replace("/", "").replace("\\", "")

        if not clean_name:
            raise Exception("Invalid directory name")
        self._check_critical_path(f"{formatted_folder_path}/{clean_name}", WRITE)

        # Use the exact working pattern from the user's request
        data = self._make_request(
            "SYNO.FileStation.CreateFolder",
            "2",
            "create",
            folder_path=formatted_folder_path,
            name=clean_name,
            force_parent=force_parent,
        )

        folders = data.get("folders", [])
        if not folders:
            raise Exception("Failed to create directory - no folder data returned")

        created_folder = folders[0]
        full_path = created_folder.get("path", f"{formatted_folder_path}/{clean_name}")

        return {
            "success": True,
            "folder_path": formatted_folder_path,
            "name": clean_name,
            "full_path": full_path,
            "is_directory": created_folder.get("isdir", True),
            "force_parent": force_parent,
            "message": f"Successfully created directory '{clean_name}' at '{formatted_folder_path}'",
        }

    def delete(self, path: str) -> Dict[str, Any]:
        """Delete a file or directory (auto-detects type).

        Looking the path up, starting the delete and waiting for it to finish
        share one `_DELETE_LIMIT` (120 s) budget, and every request inside it
        is cut off at the time left. Stopping the task after a failure gets its
        own `_CLEANUP_TIMEOUT`, so the call takes at most 125 s.

        Args:
            path: Full path to the file/directory to delete (must start with /)

        Returns:
            Dict with operation result
        """
        formatted_path = self._format_path(path)

        # Validate path
        if not formatted_path or formatted_path == "/":
            raise Exception("Invalid path - cannot delete root")

        self._refuse_share_root(formatted_path, "delete")
        self._check_critical_path(formatted_path, DELETE, whole=True)
        self._verify_location(formatted_path, need=DELETE, whole=True)

        deadline = time.monotonic() + _DELETE_LIMIT  # wall-clock, as in search_files
        timed_out = f"Delete operation timed out after {_DELETE_LIMIT} seconds"

        # Auto-detect if this is a file or directory. The lookup gets no more
        # than an ordinary request's time, so it can never use up the budget
        # that the request starting the delete needs: that request is the one
        # that must not be cut short (see _run_within).
        try:
            file_info = self.get_file_info(
                formatted_path, deadline=min(deadline, time.monotonic() + _REQUEST_TIMEOUT)
            )
            recursive = file_info.get("type") == "directory"
        except _DeadlineError:
            # Out of time before anything was started: don't fall through to
            # deleting it as a file on a guess.
            raise Exception(
                "Delete operation timed out while looking up the path; nothing was deleted."
            ) from None
        except (AuthenticationRequired, RedirectRefused):
            # Not a failure to classify the path: there is no session at all, or the
            # NAS is sending requests somewhere else. Neither is a reason to go on.
            raise
        except Exception:
            recursive = False  # Default to file behavior if can't determine

        item_name = os.path.basename(formatted_path)
        item_type = "directory" if recursive else "file"

        # Use the correct API format according to documentation
        path_array = json.dumps([formatted_path])

        # Start the delete task (async operation)
        try:
            start_data = self._make_request(
                "SYNO.FileStation.Delete",
                "2",
                "start",
                deadline=deadline,
                path=path_array,
                accurate_progress="true",
                recursive=str(recursive).lower(),
            )
        except _DeadlineError:
            # The request was abandoned without an answer, so whether DSM acted
            # on it is unknown — and there is no task id to stop.
            raise Exception(
                f"{timed_out} while starting the delete. The NAS may have started it anyway "
                f"— check {formatted_path} before retrying."
            ) from None

        task_id = start_data.get("taskid")
        if not task_id:
            raise Exception("Failed to start delete task")

        try:
            # Wait for delete to complete
            status_data = self._wait_for_task("SYNO.FileStation.Delete", "2", task_id, deadline)

            # Check if there were any errors
            if "error" in status_data:
                error_info = status_data["error"]
                raise Exception(f"Delete failed: {error_info}")

            return {
                "success": True,
                "path": formatted_path,
                "item_name": item_name,
                "item_type": item_type,
                "recursive": recursive,
                "task_id": task_id,
                "message": f"Successfully deleted {item_type} '{item_name}'",
            }

        except _DeadlineError:
            self._stop_task("SYNO.FileStation.Delete", "2", task_id)
            raise Exception(timed_out) from None
        except Exception:
            # Try to stop the task if it's still running
            self._stop_task("SYNO.FileStation.Delete", "2", task_id)
            raise

    @staticmethod
    def _refuse_share_root(path: str, action: str) -> None:
        """Refuse to delete or move a whole shared folder. File Station paths begin
        with the share, so a path of one part names all of it (or of two, when the
        first is a volume)."""
        if re.fullmatch(r"(/volume\d+)?/[^/]+", path):
            raise Exception(
                f"Refusing to {action} {path}: that is a whole shared folder. "
                "Name something inside it instead, or manage the share in DSM."
            )

    def _check_critical_path(self, path: str, need: str = READ, *, whole: bool = False) -> None:
        """Check if path is a critical system path, or inside one — raise if so.

        `_CRITICAL_PATHS_EXACT`/`_VOLUME_ROOT_RE` entries block only the
        literal path itself (a real share/subfolder underneath is
        unaffected); `_CRITICAL_PATHS_PREFIX` entries block the path and
        everything under it. This is the one denylist check every
        path-taking method below calls; it used to be exact-match-only here
        and separately duplicated with prefix-matching in `delete()` —
        consolidated so there is one definition of "critical path" instead
        of two that could drift apart.

        Args:
            path: Formatted path to check
            need: What is about to be done there (`READ`, `WRITE` or `DELETE`)
            whole: Whether it reaches everything under `path` too

        Raises:
            Exception: If path is or is inside a critical system path
        """
        if path in _CRITICAL_PATHS_EXACT or _VOLUME_ROOT_RE.fullmatch(path):
            raise Exception(f"Cannot access critical system path: {path}")
        for cp in _CRITICAL_PATHS_PREFIX:
            if path == cp or path.startswith(cp + "/"):
                raise Exception(f"Cannot access critical system path: {path}")
        # Broker mode: beyond never touching a system path, only the folders
        # the client's policy lists may be reached. Every path-taking method
        # calls this, so this is where the folder allowlist is enforced.
        if self.folder_guard is not None:
            self.folder_guard.check(path, need, whole=whole)

    def _lookup_real_path(self, formatted_path: str) -> Tuple[bool, Optional[str]]:
        """Ask DSM about `formatted_path`: whether it exists, and, if it does,
        where it really lives (its `real_path`, which is None if DSM does not
        say). The two are kept apart on purpose: a path that is missing may be
        judged by its parent, but one that exists and cannot be located may not."""
        data = self._make_request(
            "SYNO.FileStation.List",
            "2",
            "getinfo",
            path=formatted_path,
            additional=json.dumps(["real_path"]),
        )
        files = data.get("files", [])
        if not files or "code" in files[0]:
            return False, None
        return True, (files[0].get("additional") or {}).get("real_path")

    def _resolve_real_path(self, formatted_path: str) -> Optional[str]:
        """Where DSM says `formatted_path` really lives, or None when it doesn't
        exist or DSM doesn't say."""
        return self._lookup_real_path(formatted_path)[1]

    def _denied_locations(self) -> Optional[Tuple[str, ...]]:
        """Where the administrator's denied folders really are, worked out once for
        an operation that judges many entries (a listing, a search). A denied
        folder that does not exist is placed by walking up to its nearest existing
        parent, one request a level, and that answer is deliberately not
        remembered between requests; so it must not be worked out again for every
        entry. None without a folder policy."""
        guard = self.folder_guard
        return None if guard is None else guard.denied_locations(self._lookup_real_path)

    def _verify_location(
        self,
        formatted_path: str,
        denied: Optional[Tuple[str, ...]] = None,
        *,
        need: str = READ,
        whole: bool = False,
    ) -> None:
        """Broker mode: refuse unless `formatted_path` really lies inside an
        allowed root once symbolic links are resolved, and not inside a denied
        folder. For a path that does not exist yet (something about to be created)
        the nearest existing parent is judged instead. A no-op without a folder
        policy. `denied` is `_denied_locations()` when the caller already has it; `need`
        and `whole` are as for `_check_critical_path`."""
        guard = self.folder_guard
        if guard is None:
            return
        probe = formatted_path
        real: Optional[str] = None
        for _ in range(16):
            found, real = self._lookup_real_path(probe)
            parent = posixpath.dirname(probe)
            # Only a path that does not exist is judged by its parent. One that
            # exists but whose location DSM does not report is refused below.
            if found or parent in (probe, "/"):
                break
            probe = parent
        guard.verify_real(
            guard.check(probe),
            real,
            self._resolve_real_path,
            self._lookup_real_path,
            denied=denied,
            need=need,
            whole=whole,
        )

    def _deletable(self, formatted_path: str) -> bool:
        """Whether the client's policy lets it delete at this path, by where it really is.
        False without a folder policy, and when every folder may be deleted from: there is
        nothing to get around then."""
        guard = self.folder_guard
        if guard is None or not guard.limits(DELETE):
            return False
        try:
            self._verify_location(formatted_path, need=DELETE)
        except AuthorizationDenied:
            return False
        return True

    def _entry_allowed(
        self, entry: Dict[str, Any], denied: Optional[Tuple[str, ...]] = None
    ) -> bool:
        """Whether a result entry (from a search or a listing) may be shown: inside
        an allowed root both by name and by where DSM says it really is, and not in
        a denied folder either way. What cannot be shown to be allowed is omitted.
        `denied` is `_denied_locations()`, which a caller judging many entries
        works out once rather than once per entry."""
        guard = self.folder_guard
        if guard is None:
            return True
        if not isinstance(entry, dict):
            return False
        path = entry.get("path")
        if not path or not guard.allows(path):
            return False
        try:
            guard.verify_real(
                guard.check(path),
                (entry.get("additional") or {}).get("real_path"),
                self._resolve_real_path,
                self._lookup_real_path,
                denied=denied,
            )
        except AuthorizationDenied:
            return False
        return True

    def get_file_content(self, path: str) -> str:
        """Get the content of a file."""
        formatted_path = self._format_path(path)

        # Check for critical paths
        self._check_critical_path(formatted_path)

        # Enforce the size cap via file metadata, before any download
        # request is made — not after reading the whole file into memory.
        # File contents are sent to the MCP client's AI provider, and this
        # tool stays enabled even in restricted mode.
        info = self.get_file_info(formatted_path)
        size = info.get("size", 0)
        if size > self.max_file_content_size:
            raise Exception(
                f"File '{path}' is {size} bytes, which exceeds the configured "
                f"limit of {self.max_file_content_size} bytes (max_file_content_size)."
            )

        # Use the download API to get file content
        download_headers = {"X-SYNO-TOKEN": self.syno_token} if self.syno_token else None
        try:
            response = nas_tls.get(
                f"{self.base_url}/webapi/entry.cgi",
                params={
                    "api": "SYNO.FileStation.Download",
                    "version": "2",
                    "method": "download",
                    "path": formatted_path,
                    "_sid": self.session_id,
                },
                headers=download_headers,
                verify=self.verify_ssl,
                stream=True,
                timeout=15,
                allow_redirects=False,
            )
            # `with response:` closes the connection on every exit path —
            # the oversize abort, a DSM error, an exception mid-stream —
            # not only the one that used to call close() by hand.
            with response:
                refuse_redirect(response)
                response.raise_for_status()

                # Enforce the cap on the bytes actually read too, not just on
                # the get_file_info() pre-check above: that check can be stale
                # (the file can grow between the two requests) or silently
                # absent (info.get("size", 0) fails open to 0 if DSM's response
                # doesn't carry a size for some reason). Streaming (already
                # requested via stream=True) lets this abort mid-download
                # instead of buffering an oversized body into memory first.
                #
                # This read comes before any JSON handling on purpose:
                # response.json() would pull the entire body into memory
                # first, so a JSON response would bypass the cap.
                chunks = []
                total_bytes = 0
                for chunk in response.iter_content(chunk_size=65536):
                    if not chunk:
                        continue
                    total_bytes += len(chunk)
                    if total_bytes > self.max_file_content_size:
                        raise Exception(
                            f"File '{path}' exceeds the configured limit of "
                            f"{self.max_file_content_size} bytes (max_file_content_size) "
                            "while downloading."
                        )
                    chunks.append(chunk)
                body = b"".join(chunks)

                # The download API is special: it reports failure as a JSON
                # body rather than an HTTP error status. See
                # _dsm_download_error_code for why a JSON Content-Type isn't
                # enough to call it an error.
                if "application/json" in response.headers.get("Content-Type", "").lower():
                    error_code = _dsm_download_error_code(body)
                    if error_code is not None:
                        raise_if_authentication_required(error_code)
                        raise Exception(f"Synology API error: {error_code}")

                # Assuming the content is text, decode it
                # For binary files, this would need to be handled differently
                return _decode_downloaded_text(body, response.encoding)
        except requests.RequestException as e:
            # This GET request's URL carries `_sid=<session_id>` directly —
            # redact before a RequestException's str() (which commonly
            # embeds the full URL) propagates to the caller.
            raise Exception(self._redact(f"Network error: {e}"))

    def move_file(
        self, source_path: str, destination_path: str, overwrite: bool = False
    ) -> Dict[str, Any]:
        """Move a file or directory into a folder, or to a new full path.

        DSM can only move something into an existing folder, under the name it
        has. A destination that is not an existing folder is therefore taken as
        the new full path, and reached with a rename as well as a move.

        Everything up to the end of the move shares one `_MOVE_LIMIT` (60 s)
        budget, and the requests that look, rename and move are cut off at the
        time left. Clearing up after a failure, or checking the result of a
        success, gets its own `_CLEANUP_TIMEOUT`.

        Args:
            source_path: Full path to the file/directory to move
            destination_path: An existing folder to move into, or a full path whose
                last part is the new name
            overwrite: Whether to overwrite an existing file at the destination

        Returns:
            Dict with operation result
        """
        source = self._format_path(source_path)
        dest = self._format_path(destination_path)

        # Check for critical paths
        self._check_critical_path(dest, WRITE)
        self._verify_location(dest, need=WRITE)
        self._check_critical_path(source, WRITE, whole=True)
        self._verify_location(source, need=WRITE, whole=True)
        if self._deletable(dest):
            # Moving something to where it can be deleted takes the right to delete it where
            # it is, or a move would be a way around a folder that does not allow that.
            self._check_critical_path(source, DELETE, whole=True)
            self._verify_location(source, need=DELETE, whole=True)

        # Validate paths
        if not source or source == "/":
            raise Exception("Invalid source path")
        if not dest or dest == "/":
            raise Exception("Invalid destination path")
        self._refuse_share_root(source, "move")
        if (dest + "/").startswith(source + "/"):
            raise Exception(f"Cannot move {source} to itself or into itself: {dest}")

        deadline = time.monotonic() + _MOVE_LIMIT  # wall-clock, as in search_files
        source_folder, source_name = posixpath.split(source)
        try:
            into_folder = self._type_of(dest, deadline) == "directory"
            folder, name = (dest, source_name) if into_folder else posixpath.split(dest)
            if not into_folder:
                # The folder may lie outside the client's own even when `dest` does not.
                self._check_critical_path(folder, WRITE)
                if folder == "/" or self._type_of(folder, deadline) != "directory":
                    raise Exception(f"Destination folder does not exist: {folder}")
            final = f"{folder}/{name}"
            self._check_critical_path(final, WRITE)
            if final == source:
                raise Exception(f"{source} is already there")

            taken = self._type_of(final, deadline)
            if taken == "directory" or (taken and not overwrite):
                raise Exception(f"Destination path already exists: {final}")

            if folder == source_folder:
                if taken:
                    raise Exception(
                        f"Cannot replace {final} by renaming {source}. Delete {final} first."
                    )
                self._rename_step(source, name, deadline)
                return self._moved(source, final)
            if name == source_name:
                task_id = self._move_into(source, folder, overwrite, deadline)
                return self._moved(source, final, task_id)

            # A new folder and a new name. Rename first, so that the move cannot
            # meet a file with the old name in the new folder.
            staged = f"{source_folder}/{name}"
            self._check_critical_path(staged, WRITE)
            if self._type_of(staged, deadline):
                raise Exception(
                    f"Cannot move {source} to {final} in one step, because {staged} exists "
                    "too. Move it into the folder first, then rename it there."
                )
            self._rename_step(source, name, deadline)
            try:
                task_id = self._move_into(staged, folder, overwrite, deadline)
            except Exception as e:
                raise self._undo_rename(source, staged, e) from None
            return self._moved(source, final, task_id)
        except _DeadlineError:
            # Only a request that looks something up gets here; the ones that
            # change something say for themselves what may have happened.
            raise Exception(
                f"Move operation timed out after {_MOVE_LIMIT} seconds; nothing was moved"
            ) from None

    def _type_of(self, path: str, deadline: float) -> Optional[str]:
        """ "file" or "directory", or None if there is nothing at `path`."""
        try:
            return self.get_file_info(path, deadline=deadline)["type"]
        except FileNotFoundError:
            return None

    def _rename_step(self, path: str, name: str, deadline: float) -> None:
        """The rename that is part of a move."""
        try:
            self.rename_file(path, name, deadline=deadline)
        except _DeadlineError:
            raise Exception(
                f"Move operation timed out after {_MOVE_LIMIT} seconds while renaming. The NAS "
                f"may have renamed {path} to {name} anyway — check before retrying."
            ) from None

    def _undo_rename(self, source: str, staged: str, error: Exception) -> Exception:
        """After a rename whose move then failed: put the old name back if the item
        is still where it was, and return the error to raise, which says where the
        item is if it is not."""
        if isinstance(error, _MoveOutcomeUnknown):
            return Exception(f"{error} It was renamed first, so look for {staged} too.")
        try:
            deadline = time.monotonic() + _CLEANUP_TIMEOUT
            self.rename_file(staged, posixpath.basename(source), deadline=deadline)
        except Exception:
            message = f"{error}. {source} had already been renamed and may now be {staged}."
            if isinstance(error, (AuthenticationRequired, RedirectRefused)):
                # These must keep their type: the server acts on it.
                logger.warning("A move failed after its rename, which was not undone")
                return error
            return Exception(message)
        return error

    def _move_into(self, source: str, folder: str, overwrite: bool, deadline: float) -> str:
        """Have DSM move `source` into the existing `folder`, wait for it, and
        return the task's id."""
        timed_out = f"Move operation timed out after {_MOVE_LIMIT} seconds"
        try:
            start_data = self._make_request(
                "SYNO.FileStation.CopyMove",
                "3",
                "start",
                deadline=deadline,
                # A JSON array: given a plain path, DSM can report a finished task
                # that moved nothing.
                path=json.dumps([source]),
                dest_folder_path=folder,
                overwrite=json.dumps(overwrite),
                remove_src="true",  # a move, not a copy
                accurate_progress="true",
            )
        except _DeadlineError:
            # Abandoned without an answer: DSM may have acted on it, and there
            # is no task id to stop.
            raise _MoveOutcomeUnknown(
                f"{timed_out} while starting the move. The NAS may have started it anyway "
                f"— check {source} and {folder} before retrying."
            ) from None

        task_id = start_data.get("taskid")
        if not task_id:
            raise Exception("Failed to start move task")

        try:
            status_data = self._wait_for_task("SYNO.FileStation.CopyMove", "3", task_id, deadline)
        except _DeadlineError:
            self._stop_task("SYNO.FileStation.CopyMove", "3", task_id)
            raise _MoveOutcomeUnknown(
                f"{timed_out}. Part of it may have been moved — check {source} and {folder} "
                "before retrying."
            ) from None
        except Exception:
            # Try to stop the task if it's still running
            self._stop_task("SYNO.FileStation.CopyMove", "3", task_id)
            raise
        if "error" in status_data:
            raise Exception(f"Move failed: {status_data['error']}")
        return task_id

    def _moved(self, source: str, final: str, task_id: Optional[str] = None) -> Dict[str, Any]:
        """The answer for a move DSM says is done, once it has been looked for: DSM
        can report a finished task that moved nothing. If the look itself fails the
        move is still reported, as not checked."""
        deadline = time.monotonic() + _CLEANUP_TIMEOUT
        try:
            verified = self._type_of(final, deadline) is not None
        except Exception:
            verified = None
        if verified is False:
            raise Exception(
                f"The NAS reported the move as finished, but {final} is not there. "
                f"Check {source} before retrying."
            )
        result: Dict[str, Any] = {
            "success": True,
            "source_path": source,
            "destination_path": final,
            "verified": bool(verified),
            "message": f"Successfully moved '{source}' to '{final}'",
        }
        if task_id:
            result["task_id"] = task_id
        return result
