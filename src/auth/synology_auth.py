# src/synology_auth.py - Simple Synology authentication utilities

import logging
import threading
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Tuple

import requests

from broker.errors import RedirectRefused
from config import ManualAuthConfigError, config
from utils import nas_tls
from utils.redact import redact
from utils.synology_api import refuse_redirect

logger = logging.getLogger(__name__)


# DSM login error codes that mean "DSM made an authentication decision" —
# account disabled (401), permission denied (402), 2SV code required/wrong
# (403/404/406), IP auto-blocked (407), or password-expiry states (408-410).
# None of these are fixed by retrying with a different API version, and
# retrying anyway means resubmitting the password/OTP each time, which is
# exactly the pattern DSM's Auto Block watches for. Only a
# parameter/API/method/version-not-supported error (101-104) or a transport
# exception should fall through to the next API version.
_AUTH_OUTCOME_ERROR_CODES = {400, 401, 402, 403, 404, 406, 407, 408, 409, 410}

# Connect/read timeout for the login and logout requests: short enough that
# an unreachable NAS fails fast instead of hanging the server startup, long
# enough for a slow DSM box to answer.
_AUTH_TIMEOUT = (5, 10)

# Module-level registry of SynologyAuth instances, keyed by base_url.
# Used by SynologyAPIClient to perform transparent session re-auth when DSM
# returns error code 119 ("SID not found"), which happens when the server-side
# session expires (typically after ~1h of inactivity for SYNO.Core.* APIs).
# Without this, the client's SID stays dead until the process restarts.
_AUTH_REGISTRY: Dict[str, "SynologyAuth"] = {}


def get_auth_for_url(base_url: str) -> Optional["SynologyAuth"]:
    """Return the SynologyAuth instance registered for `base_url`, if any.

    Used by SynologyAPIClient.request() when it needs to recover from a
    DSM error 119 (SID expired) by silently re-authenticating.
    """
    return _AUTH_REGISTRY.get(base_url.rstrip("/"))


# Other holders of live secrets (the broker's session manager keeps its sessions
# apart from any SynologyAuth) register a function here that yields them, so
# the same redaction covers them.
_SECRET_SOURCES: List[Callable[[], Iterable[str]]] = []


def register_secret_source(source: Callable[[], Iterable[str]]) -> None:
    """Add a function yielding live secret values to what redaction masks.
    Registering the same function twice has no further effect."""
    if source not in _SECRET_SOURCES:
        _SECRET_SOURCES.append(source)


def iter_live_secrets():
    """Yield every currently-live secret value across all registered NAS units.

    Covers session IDs, SynoTokens, device tokens, and cached passwords.
    Used as the `secrets_provider` for the process-wide log redaction filter
    (see `src/utils/redact.py`) and by the tool-response redaction wrapper in
    `mcp_server.py`, so both stay current as sessions are created, refreshed,
    and torn down over the process lifetime rather than being frozen at
    startup.
    """
    for auth in list(_AUTH_REGISTRY.values()):
        if auth.current_session_id:
            yield auth.current_session_id
        if auth.current_syno_token:
            yield auth.current_syno_token
        if auth.current_device_id:
            yield auth.current_device_id
        if auth._cached_device_id:
            yield auth._cached_device_id
        if auth._credentials:
            _, password = auth._credentials
            if password:
                yield password
    for source in list(_SECRET_SOURCES):
        for value in source():
            if value:
                yield value


# Credentials submitted in the tool call being handled right now. A password,
# OTP code or device token that an application sends with a call is in none of the other
# inventories until a login has succeeded, so a validation error or a failed
# login would otherwise be free to echo it. A ContextVar, not a module-level
# set, so concurrent calls never see (or clear) each other's values.
_REQUEST_SECRETS: ContextVar[Tuple[str, ...]] = ContextVar("_REQUEST_SECRETS", default=())


@contextmanager
def request_secrets(values: Iterable[Optional[str]]) -> Iterator[None]:
    """Treat `values` as secrets, for redaction, until the block exits.

    Wraps one tool call: everything `iter_all_secrets()` feeds — the
    tool-response redaction and the process-wide log filter — masks these
    values wherever they appear, including on the error paths that run
    before any authentication has happened.

    The caller decides what counts as a secret; `mcp_server` passes the
    `password` and `device_id` arguments, and leaves out one-shot OTP codes
    for the reason `config.iter_configured_secrets()` gives.
    """
    token = _REQUEST_SECRETS.set(tuple(v for v in values if v))
    try:
        yield
    finally:
        _REQUEST_SECRETS.reset(token)


def iter_all_secrets():
    """Every secret this server currently knows about, live or merely
    configured, plus those submitted in the call being handled.

    Chains `iter_live_secrets()` (session IDs, SynoTokens, device IDs —
    only exist post-login) with `config.iter_configured_secrets()`
    (passwords and trusted-device tokens from settings.json/.env — see
    that method's docstring for why OTP codes are deliberately excluded)
    and with the current `request_secrets()` block, so a secret is
    redacted from logs and tool output even before any login using it has
    happened. The single place both `main.py`'s log filter and
    `mcp_server.py`'s tool-response redaction pull their secret list from,
    so the two can't drift apart.
    """
    yield from iter_live_secrets()
    yield from config.iter_configured_secrets()
    yield from _REQUEST_SECRETS.get()


class SynologyAuth:
    """Handles Synology NAS authentication using simple API calls."""

    def __init__(self, base_url: str, verify_ssl: bool = True, manual_mode: Optional[bool] = None):
        self.base_url = base_url.rstrip("/")
        self.verify_ssl = verify_ssl
        # Manual authentication: a person supplies the password (and any
        # one-time code) for each new sign-in, and this object keeps neither.
        # No credentials are cached, no trusted-device token is requested,
        # stored or reused, and an expired session is never renewed
        # automatically — see plans/shipped/2026-10-06-manual-authentication/PLAN.md
        # §5.2. Defaults to the process-wide auth mode.
        self.manual_mode: bool = (
            config.auth_mode == "broker" if manual_mode is None else manual_mode
        )
        if self.manual_mode and not (
            verify_ssl is True or (isinstance(verify_ssl, str) and verify_ssl.strip())
        ):
            # The password and one-time code travel over this connection (and a
            # session id over every later one): it must be verified. An empty
            # string would also switch verification off, so it is refused too.
            raise ManualAuthConfigError(
                "Manual authentication requires a verified connection to the NAS: "
                "verify_ssl must be true or the path of a CA bundle."
            )
        self.current_session_id: Optional[str] = None
        # Mirrors what login_with_session uses by default; overwritten on every login.
        self.current_session_type: str = "webui"
        self.current_syno_token: Optional[str] = None
        # Device token returned by DSM when login includes
        # `enable_device_token=yes` (the 2FA "remember this device" flow).
        # Reused by relogin() so OTP isn't required on session recovery.
        self.current_device_id: Optional[str] = None
        # Credentials cached on a successful login, used by relogin() to recover
        # from DSM session expiry without requiring a process restart.
        self._credentials: Optional[Tuple[str, str]] = None
        # Device token cached from a prior login. Sent on relogin() as
        # `device_id` so DSM treats us as a trusted device and skips OTP.
        # Only populated when the original login used `enable_device_token=yes`
        # — otherwise None, and relogin falls back to plain password auth.
        self._cached_device_id: Optional[str] = None
        # Optional callback invoked after a successful relogin() with
        # (base_url, session_id, syno_token). Lets the caller (e.g. mcp_server)
        # resync any cached session state with the refreshed SID.
        self.on_relogin: Optional[Callable[[str, Optional[str], Optional[str]], None]] = None
        # Serializes relogin() so concurrent DSM-119 recoveries don't each open a
        # separate session (which would leak the orphaned SIDs on the NAS).
        self._relogin_lock = threading.Lock()
        # Register this instance for cross-module discovery (see _AUTH_REGISTRY).
        # A manual-mode instance never renews a session, so there is nothing
        # for the registry to find, and a broker makes one only to log a session out.
        if not self.manual_mode:
            _AUTH_REGISTRY[self.base_url] = self

    def login(
        self,
        username: str,
        password: str,
        otp_code: Optional[str] = None,
        device_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Authenticate with Synology NAS and return session info.

        Defaults to `session=webui` — the same scope the DSM web UI uses.
        Per live testing on DSM 7.3.2, session type doesn't actually
        affect which APIs are reachable (account permissions do); we
        pick `webui` for semantic alignment with the official client.
        Use `login_with_session(...)` to pick a different session type.

        Auth options:
            - `device_id`: a previously-issued DSM device token. When supplied,
              DSM treats us as a trusted device and skips any 2FA/OTP step.
            - `otp_code`: a one-time 6-digit code from the user's authenticator.
              Required only on the first 2FA login (where no `device_id` is
              available yet). When both are given, `device_id` wins and the
              OTP is ignored — DSM won't ask for it on a trusted device.
        """
        return self.login_with_session(
            username, password, "webui", otp_code=otp_code, device_id=device_id
        )

    def login_with_session(
        self,
        username: str,
        password: str,
        session_type: str = "webui",
        otp_code: Optional[str] = None,
        device_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Authenticate with Synology NAS using specific session type.

        See `login()` for the meaning of `otp_code` and `device_id`.
        """
        if self.manual_mode and device_id:
            # A trusted-device token is a reusable credential; manual mode
            # takes a fresh one-time code each time instead.
            return {
                "success": False,
                "error": {
                    "code": "device_token_not_allowed",
                    "message": "Manual authentication does not accept a trusted-device "
                    "token. Sign in with a fresh verification code instead.",
                },
            }

        login_url = f"{self.base_url}/webapi/auth.cgi"

        # Try common API versions (start with newer versions)
        api_versions = ["7", "6", "3", "2"]

        # Set when a transport-level failure (as opposed to a DSM-returned
        # auth failure) stops the loop early, so the final return can give a
        # specific, distinguished error instead of a generic
        # "Authentication failed" for every kind of connection problem.
        last_exception: Optional[Exception] = None

        for version in api_versions:
            payload = {
                "api": "SYNO.API.Auth",
                "version": version,
                "method": "login",
                "account": username,
                "passwd": password,
                "session": session_type,
                "format": "sid",
                # DSM 7.3.2+ enforces CSRF on mutating endpoints; service
                # modules send the returned token as X-SYNO-TOKEN. Older DSM
                # ignores the flag (synotoken absent → header-less requests,
                # which still work pre-7.3.2).
                "enable_syno_token": "yes",
            }
            if device_id:
                # Returning trusted device → DSM skips OTP. This is the path
                # used by relogin() once we've cached a `did` from a prior
                # 2FA login, and by callers who pre-loaded a `did` from
                # settings.json at process start.
                payload["device_id"] = device_id
            elif otp_code:
                # First-time 2FA login: include the user-supplied OTP and ask
                # DSM to issue a device token (`did`) for reuse. Subsequent
                # re-logins on this process use the device_id path above.
                payload["otp_code"] = otp_code
                if not self.manual_mode:
                    payload["enable_device_token"] = "yes"

            try:
                # POST, not GET: the payload carries the password, OTP code,
                # and device token, and a GET would put all of them in the
                # URL query string — visible in DSM's own access log, any
                # intermediate proxy's log, and in `requests`' own exception
                # text if the request fails. `SYNO.API.Auth` accepts POST
                # for `login` the same way it does for every other method.
                #
                # No redirects: the body is the password and the one-time
                # code, and a followed redirect would send both to whatever
                # address the answer names.
                response = nas_tls.post(
                    login_url,
                    data=payload,
                    verify=self.verify_ssl,
                    timeout=_AUTH_TIMEOUT,
                    allow_redirects=False,
                )
                refuse_redirect(response)
                response.raise_for_status()
                result = response.json()

                if result.get("success"):
                    # Store session info for automatic logout
                    self.current_session_id = result["data"]["sid"]
                    self.current_session_type = session_type
                    self.current_syno_token = result["data"].get("synotoken")
                    if self.manual_mode:
                        # Nothing reusable is kept, and nothing reusable is
                        # passed on: drop a device token even if DSM sent one.
                        result["data"].pop("did", None)
                        return result
                    # Cache the trusted-device token for relogin(). DSM only
                    # returns `did` when the request includes
                    # `enable_device_token=yes` (the first-time-OTP path); on
                    # the returning-device path we send `device_id` but DSM
                    # doesn't echo it back, so fall back to the input value.
                    # Without this, relogin() would lose the device token
                    # after the first successful login on the steady-state
                    # configuration and silently fall through to plain
                    # password auth — which DSM rejects for 2FA accounts.
                    did = result["data"].get("did") or device_id
                    if did:
                        self.current_device_id = did
                        self._cached_device_id = did
                    # Cache credentials so relogin() can recover from session expiry.
                    self._credentials = (username, password)
                    return result
                else:
                    error_code = result.get("error", {}).get("code", "unknown")
                    # An auth-outcome error is DSM's final answer for this
                    # account/credential — retrying with another API version
                    # would just resubmit the same password again. Only an
                    # unsupported-API/version error (or a transport
                    # exception, below) is worth retrying.
                    if error_code in _AUTH_OUTCOME_ERROR_CODES:
                        return result
            except RedirectRefused as e:
                # The address answers with a redirect whatever the API
                # version, so another version would only meet it again.
                last_exception = e
                break
            except requests.exceptions.SSLError as e:
                # A certificate problem is about the connection itself, not
                # the API version being tried — every version would hit the
                # same failure, so stop instead of retrying three more times.
                last_exception = e
                break
            except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as e:
                # Same reasoning: an unreachable host or a connection that
                # doesn't answer within the timeout isn't fixed by trying a
                # different API version.
                last_exception = e
                break
            except Exception as e:
                # requests' HTTPAdapter.cert_verify() raises a bare OSError
                # (not requests.exceptions.SSLError) when a VERIFY_SSL
                # CA-bundle path doesn't exist on disk — arguably the most
                # likely misconfiguration for that feature. Every
                # requests.exceptions.RequestException (HTTPError from
                # raise_for_status(), JSONDecodeError from a malformed
                # response, and the three types already handled above) is
                # *also* an OSError subclass, so this checks specifically
                # for a bare one that isn't any of those — otherwise this
                # would misclassify e.g. an HTTPError from a reverse proxy
                # in front of DSM as a certificate problem, and stop
                # retrying other API versions for a reason that has
                # nothing to do with the CA bundle.
                if isinstance(e, OSError) and not isinstance(
                    e, requests.exceptions.RequestException
                ):
                    last_exception = e
                    break
                last_exception = e
                continue

        if isinstance(last_exception, RedirectRefused):
            return {
                "success": False,
                "error": {"code": "redirect_refused", "message": str(last_exception)},
            }
        if isinstance(last_exception, requests.exceptions.SSLError):
            return {
                "success": False,
                "error": {
                    "code": "certificate_error",
                    "message": redact(
                        f"TLS certificate verification failed for {self.base_url}: "
                        f"{last_exception}. If this NAS uses a self-signed certificate "
                        "or a private CA, set VERIFY_SSL to that CA bundle's file path "
                        "instead of disabling verification.",
                        live_secrets=(password,),
                    ),
                },
            }
        if isinstance(last_exception, requests.exceptions.Timeout):
            return {
                "success": False,
                "error": {
                    "code": "connection_timeout",
                    "message": f"Connection to {self.base_url} timed out.",
                },
            }
        if isinstance(last_exception, requests.exceptions.ConnectionError):
            return {
                "success": False,
                "error": {
                    "code": "connection_error",
                    "message": redact(
                        f"Could not connect to {self.base_url}: {last_exception}. "
                        "Check the host and port, and that DSM is reachable over HTTPS.",
                        live_secrets=(password,),
                    ),
                },
            }
        # A bare OSError that isn't a requests.exceptions.RequestException
        # (every RequestException, including the three special-cased above,
        # is itself an OSError subclass) — this is the
        # VERIFY_SSL-points-to-a-missing-CA-bundle-file case specifically,
        # not an HTTPError/JSONDecodeError/other requests-level failure.
        if isinstance(last_exception, OSError) and not isinstance(
            last_exception, requests.exceptions.RequestException
        ):
            return {
                "success": False,
                "error": {
                    "code": "certificate_error",
                    "message": redact(
                        f"Invalid VERIFY_SSL configuration for {self.base_url}: "
                        f"{last_exception}. If VERIFY_SSL is set to a CA bundle file "
                        "path, confirm that path exists and is readable by this process.",
                        live_secrets=(password,),
                    ),
                },
            }

        # If every version was tried and none succeeded for a DSM-level
        # reason (not a transport error), return a generic failure.
        return {"success": False, "error": {"code": "unknown", "message": "Authentication failed"}}

    def login_download_station(
        self,
        username: str,
        password: str,
        otp_code: Optional[str] = None,
        device_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Authenticate specifically for Download Station."""
        return self.login_with_session(
            username, password, "DownloadStation", otp_code=otp_code, device_id=device_id
        )

    def relogin(self, stale_session_id: Optional[str] = None) -> bool:
        """Re-authenticate using credentials cached from the last successful login.

        Returns True on success, False if no credentials are cached or login fails.
        Called by SynologyAPIClient when DSM returns error code 119 ("SID not
        found"), which happens when the server-side session expires (typically
        after ~1h of inactivity for SYNO.Core.* APIs). Without this, the client's
        SID stays dead until the process restarts.

        Concurrency-safe: the login is serialized by a per-instance lock. If
        `stale_session_id` is given and another thread already refreshed the
        session while this caller waited for the lock, the relogin is skipped
        (the current session is already valid) — so simultaneous 119s open a
        single new session instead of one per caller.
        """
        if self.manual_mode or not self._credentials:
            # Manual mode never signs in again from a stored secret: the
            # caller must ask the user to sign in privately.
            return False
        with self._relogin_lock:
            # Another thread already recovered the session under the lock.
            if (
                stale_session_id is not None
                and self.current_session_id is not None
                and self.current_session_id != stale_session_id
            ):
                return True
            username, password = self._credentials
            # Reuse the cached device token when available: DSM treats us as
            # a trusted device and won't require OTP. If we never had one
            # (the initial login didn't use enable_device_token), this falls
            # through to plain password auth — same behavior as pre-OTP.
            result = self.login_with_session(
                username,
                password,
                self.current_session_type,
                device_id=self._cached_device_id,
            )
            success = bool(result.get("success"))
            if success and self.on_relogin is not None:
                # Notify the caller so it can resync cached session state with the
                # new SID. A callback failure must never break the relogin path.
                try:
                    self.on_relogin(self.base_url, self.current_session_id, self.current_syno_token)
                except Exception as exc:  # pragma: no cover - defensive
                    logger.warning("on_relogin callback failed for %s: %s", self.base_url, exc)
            return success

    def _clear_local_session(self) -> None:
        """Forget the current session and everything that could renew it."""
        self.current_session_id = None
        self.current_session_type = "webui"
        self.current_syno_token = None
        self._credentials = None
        self.current_device_id = None
        self._cached_device_id = None

    def logout(
        self, session_id: Optional[str] = None, session_type: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Logout from Synology NAS.

        Args:
            session_id: Session ID to logout. If None, uses current session.
            session_type: Session type to logout. If None, uses current session type.

        Returns:
            Dict with success status and any error details.

        In manual mode the local session is dropped whatever the NAS answers
        (or fails to answer): a failed or timed-out remote logout must never
        leave a usable session behind. The remote call itself is bounded by
        `_AUTH_TIMEOUT`.
        """
        try:
            return self._logout_remote(session_id, session_type)
        finally:
            # Even if the remote call raises, not just when it answers badly.
            if self.manual_mode and (session_id is None or session_id == self.current_session_id):
                self._clear_local_session()

    def _logout_remote(
        self, session_id: Optional[str] = None, session_type: Optional[str] = None
    ) -> Dict[str, Any]:
        """The logout request itself; see `logout`."""
        # Use provided parameters or fall back to current session
        logout_session_id = session_id or self.current_session_id
        logout_session_type = session_type or self.current_session_type

        if not logout_session_id:
            return {
                "success": False,
                "error": {"code": "no_session", "message": "No session ID provided or available"},
            }

        logout_url = f"{self.base_url}/webapi/auth.cgi"

        # Try multiple API versions for logout (same approach as login)
        api_versions = ["7", "6", "3", "2"]
        last_error = None

        for version in api_versions:
            payload = {
                "api": "SYNO.API.Auth",
                "version": version,
                "method": "logout",
                "session": logout_session_type,
                "_sid": logout_session_id,
            }

            try:
                # POST, not GET: same reasoning as login() — the payload
                # carries `_sid`, and a GET would put it in the URL query
                # string, visible in DSM's own access log and any
                # intermediate proxy's log.
                response = nas_tls.post(
                    logout_url,
                    data=payload,
                    verify=self.verify_ssl,
                    timeout=_AUTH_TIMEOUT,
                    allow_redirects=False,
                )
                refuse_redirect(response)
                response.raise_for_status()
                result = response.json()

                if result.get("success"):
                    # Clear current session if we logged out our own session
                    if logout_session_id == self.current_session_id:
                        self.current_session_id = None
                        self.current_session_type = "webui"
                        self.current_syno_token = None
                        # Drop cached credentials when the user explicitly logs out;
                        # otherwise a subsequent 119 would silently re-auth them
                        # against their explicit intent.
                        self._credentials = None
                        # Also forget the trusted-device token: a user-initiated
                        # logout ends the session deliberately, and reusing the
                        # device_id on a later auto-relogin would contradict that.
                        self.current_device_id = None
                        self._cached_device_id = None
                    return result
                else:
                    last_error = result
                    error_code = result.get("error", {}).get("code", "unknown")
                    # For certain errors, don't try other versions
                    if error_code in [105, 106]:  # Invalid session or not logged in
                        break

            except RedirectRefused as e:
                # Every version goes to the same address; stop at the first.
                last_error = {
                    "success": False,
                    "error": {"code": "redirect_refused", "message": str(e)},
                }
                break
            except requests.RequestException as e:
                # `str(e)` on a RequestException can still embed request
                # details (e.g. the resolved host on a connection failure);
                # redact defensively before returning it to the caller
                # (redaction here is a backstop; the tool-response boundary
                # in mcp_server.py also redacts).
                last_error = {
                    "success": False,
                    "error": {
                        "code": "network_error",
                        "message": redact(
                            f"Network error: {str(e)}", live_secrets=[logout_session_id]
                        ),
                    },
                }
                continue
            except Exception as e:
                last_error = {
                    "success": False,
                    "error": {
                        "code": "unknown_error",
                        "message": redact(
                            f"Unexpected error: {str(e)}", live_secrets=[logout_session_id]
                        ),
                    },
                }
                continue

        # If we reach here, all attempts failed
        if last_error:
            return last_error
        else:
            return {
                "success": False,
                "error": {
                    "code": "all_versions_failed",
                    "message": "Logout failed with all API versions",
                },
            }

    def is_logged_in(self) -> bool:
        """Check if there's an active session."""
        return self.current_session_id is not None

    def get_session_info(self) -> Dict[str, Any]:
        """Get current session information."""
        return {
            "session_id": self.current_session_id,
            "session_type": self.current_session_type,
            "syno_token": self.current_syno_token,
            "device_id": self.current_device_id,
            "logged_in": self.is_logged_in(),
        }
