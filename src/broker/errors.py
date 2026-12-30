# src/broker/errors.py - Stable, value-free errors shared by every service module.
#
# In manual (broker) authentication mode the server never holds a password, so
# it cannot renew a lost DSM session by itself. Instead of returning a raw DSM
# error code that looks like a bug, the service layer raises
# `AuthenticationRequired`: a typed error whose message tells the caller to
# have the user sign in privately. None of these messages ever carry a
# submitted value, a session id or a token.

from typing import Any, Optional

# DSM codes that mean "this session is gone", as opposed to "this session is
# not allowed to do that" (105) or an error specific to one API:
#   106  session timeout
#   107  session interrupted by a duplicate login
#   119  SID not found
SESSION_LOST_CODES = frozenset({106, 107, 119})

AUTHENTICATION_REQUIRED = "AUTHENTICATION_REQUIRED"
AUTHORIZATION_DENIED = "AUTHORIZATION_DENIED"
REDIRECT_REFUSED = "REDIRECT_REFUSED"
SESSION_RENEWED = "SESSION_RENEWED"

_AUTHENTICATION_REQUIRED_MESSAGE = (
    f"{AUTHENTICATION_REQUIRED}: this NAS has no active session. Ask the user to sign in "
    "through the private login page. Never ask for, or accept, the NAS password or a "
    "verification code in chat or in a tool call."
)

# Fixed on purpose: where the NAS tried to send the request is not repeated, so
# nothing it controls can reach a log line or a tool result.
_REDIRECT_REFUSED_MESSAGE = (
    "The NAS answered with a redirect, so nothing more was sent. Check the NAS address "
    "and port in the broker's settings."
)

_SESSION_RENEWED_MESSAGE = (
    "The NAS refused this request because the session had expired. The session has been "
    "renewed; run it again if it is still wanted."
)


SESSION_STILL_ACTIVE = "SESSION_STILL_ACTIVE"

# For a request the NAS refused as if the session were gone while a check made
# straight after shows it still works: the sign-in is kept, and nothing that
# request asked for was done.
SESSION_STILL_ACTIVE_MESSAGE = (
    f"{SESSION_STILL_ACTIVE}: the NAS refused this request as if nobody were signed in, "
    "but the sign-in still works, so it was kept. Nothing this request asked for was done. "
    "Do not ask the user to sign in again; if the same request fails this way again, "
    "report it as a fault in this server."
)


def is_session_lost(code: Any) -> bool:
    """Whether a DSM error `code` (an int, or the string form some APIs use)
    says the session no longer exists."""
    try:
        return int(code) in SESSION_LOST_CODES
    except (TypeError, ValueError):
        return False


def why_refused(code: Any) -> str:
    """What a session-lost `code` says happened, for the owner's log."""
    try:
        number = int(code)
    except (TypeError, ValueError):
        return ""
    why = {
        106: "it timed out on the NAS. DSM's own limit is under Control Panel > Security",
        107: "another sign-in with the same account replaced it",
        119: "the NAS no longer knows it",
    }.get(number)
    return f"{why} (code {number})" if why else f"code {number}"


class AuthenticationRequired(Exception):  # noqa: N818
    """No usable DSM session exists, and a new private login is needed."""

    code = AUTHENTICATION_REQUIRED

    def __init__(self, message: Optional[str] = None, *, dsm_code: Any = None):
        super().__init__(message or _AUTHENTICATION_REQUIRED_MESSAGE)
        # The code the NAS refused the session with, or None when there was no session.
        # For the owner's log; it is not in the message, which goes to the AI client.
        self.dsm_code = dsm_code


class AuthorizationDenied(Exception):  # noqa: N818
    """The request is not permitted by policy, whatever the session state."""

    code = AUTHORIZATION_DENIED

    def __init__(self, message: Optional[str] = None):
        super().__init__(message or f"{AUTHORIZATION_DENIED}: this operation is not permitted.")


class SessionRenewedNotRepeated(Exception):  # noqa: N818
    """Legacy mode renewed a lost session from the stored login, but the request
    that found it lost was a change, and a change is never repeated automatically:
    DSM refused the first attempt, but the caller, not the server, decides whether
    it is still wanted."""

    code = SESSION_RENEWED

    def __init__(self, message: Optional[str] = None):
        super().__init__(message or _SESSION_RENEWED_MESSAGE)


class RedirectRefused(Exception):  # noqa: N818
    """The NAS answered a request with a redirect. Following it would send the
    request's body (a password and code, for a login) and its session headers to
    whatever address the answer names, so the request ends here."""

    code = REDIRECT_REFUSED

    def __init__(self, message: Optional[str] = None):
        super().__init__(message or _REDIRECT_REFUSED_MESSAGE)
