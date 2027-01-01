# src/private_auth/app.py - The private login interface.
#
# A small HTTPS site for the owner, on its own port and apart from the MCP API.
# The owner proves who they are with a passkey; then sees which clients are
# waiting for a NAS sign-in, checks which NAS, which account, which client and
# what access is involved, and types the NAS password (and a one-time code, if
# the account has one). Nothing here is reachable with an MCP client's bearer
# token, and an MCP call cannot approve, start or alter a sign-in.
#
# What it guarantees (plans/shipped/2026-10-06-manual-authentication/PLAN.md §5.1):
#   - every response carries no-store, a strict CSP and framing/referrer limits;
#   - every state-changing request needs the owner session, a CSRF token and a
#     matching Origin;
#   - cookies are Secure, HttpOnly and SameSite=Strict;
#   - the page loads nothing from another origin and has no inline script;
#   - passwords, codes and sessions never appear in a URL, a cookie, a log line,
#     a response body or a redirect.

import asyncio
import contextvars
import datetime
import html
import json
import re
import time
import urllib.parse
from typing import (
    Any,
    Callable,
    Dict,
    List,
    Mapping,
    Optional,
    Protocol,
    Sequence,
    Tuple,
    Union,
)

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)
from starlette.routing import Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

import activity
from activity import OWNER
from broker.policy import GRANT_WARN_SECONDS
from broker.runtime import BrokerRuntime
from nas_names import MAX_ACCOUNT_LENGTH, MAX_NAME_LENGTH, UNNAMED, clean_account
from private_auth.devices import DeviceService
from private_auth.logbuffer import RingLogHandler
from private_auth.login import LoginOutcome, LoginService
from private_auth.owner import ADD_PASSKEY_BINDING
from private_auth.security import (
    SECURITY_HEADERS,
    OwnerSession,
    OwnerSessions,
    RateLimiter,
    constant_time_equal,
    origin_allowed,
)
from private_auth.settings import (
    SettingsError,
    SettingsService,
    access_text,
    client_folders,
)
from tool_catalog import DELETE, READ, WRITE

MAX_FORM_BYTES = 8 * 1024
MAX_JSON_BYTES = 64 * 1024

# How new this private page is, as /healthz reports it. The desktop app compares it with
# the level it needs and offers to update a broker that reports less (or, as brokers
# from before this number existed do, nothing). Raise it whenever the page gains
# something the app opens or reads.
#   1: Sign in all, the dashboard figures, the log, settings and /attention, and adding
#      a passkey from the settings page.
#   2: The one-window app: the Clients page (the dashboard and Sign in all in one table,
#      with dots for the state and the expiry date), settings with a card per client, and
#      pages that leave out their own navigation when the app shows them.
#   3: No new page. A file save (create_file) no longer ends a working sign-in
#      (PR #39). Raised so the app offers Update Broker to a level 2 broker, which
#      has that fault.
#   4: The passkey prompt goes straight to the fingerprint for a passkey on this device.
#      No new page; raised so the app offers Update Broker for it.
#   5: The log leaves out successful routine requests and masks sign-in ids, as it was
#      meant to. No new page; raised so the app offers Update Broker for it.
#   6: The passkey step no longer gets stuck behind the browser's own error box after a
#      sign-in ends. No new page; raised so the app offers Update Broker for it.
#   7: File search works on DSM 7.3.2, with other NAS fixes taken from the original
#      project. No new page; raised so the app offers Update Broker for it.
#   8: A NAS is called by its model (DS923+), the Clients page has one list per NAS, and
#      the settings page chooses and manages the NAS units.
#   9: A NAS's self-signed certificate can be approved whatever name it was issued for.
#      No new page; raised so the app offers Update Broker for it.
#  10: Every NAS is in use at once, each with its own tab on the Clients page; signing in
#      is a window that takes one client at a time, each with its own NAS account; write
#      and delete access are given per folder.
#  11: The log says in plain words who did what, with each command folded away; Settings
#      has a Devices and a Security tab, with each device's clients in its card; the
#      Clients page shows a request to sign in as a bar and no longer has a State column.
#  12: A client whose sign-in the NAS ended asks for a new one at once, the log says why a
#      sign-in ended, and Settings says how long a request to sign in is kept.
#  13: How long a NAS session may be unused is the NAS's own Logout timer, which Settings
#      shows and no longer sets.
#  14: Settings has a card for each NAS with its session times. The Logout timer in it can
#      only be read, and is empty until a client has signed in there.
#  15: Settings says for each client what it may read, change and delete in every category
#      of tools, and tool by tool; the app updates the broker by itself at its start.
PRIVATE_PAGE_LEVEL = 15

# The app shows these pages inside its own window and says so in its user agent. They
# then leave out the navigation (the app has its own) and sign in by themselves. This
# is presentation only: nothing is allowed or refused because of it.
APP_USER_AGENT = "SynologyBrokerApp/"
_embedded: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "private_page_embedded", default=False
)

# A session counts as "ending soon" in /attention when its absolute deadline is this
# close. Its idle deadline does not count: an unused session runs that down by itself.
ENDING_SOON_SECONDS = 600

# What `?m=` may say after a redirect: fixed sentences, never a value.
_NOTICES = {
    "connected": "Connected. The client can use the NAS now.",
    "disconnected": "Disconnected.",
    "cancelled": "Sign-in request cancelled.",
    "expired": (
        "That sign-in request has expired or was already used. If you have just signed in, "
        "the table below shows whether it worked."
    ),
    "progress": (
        "A sign-in for this request is already in progress. This page updates by itself "
        "and shows Connected when it finishes. If it does not connect, choose Continue "
        "to try again."
    ),
    "withdrawn": (
        "That sign-in was cancelled or expired before it finished, so it was not used. "
        "Start a new one."
    ),
    "all_disconnected": "Every client is disconnected.",
}


def _span(seconds: Optional[int]) -> str:
    """A length of time for a person: '5 min', '7 h 30 min', '3 days'. Only ever
    rounded down to the minute, so a deadline is never described as further off
    than it is."""
    if seconds is None:
        return ""
    if seconds <= 0:
        return "ended"
    minutes = seconds // 60
    if minutes < 1:
        return "under a minute"
    if minutes < 60:
        return f"{minutes} min"
    hours, rest = divmod(minutes, 60)
    if hours < 48:
        return f"{hours} h {rest} min" if rest else f"{hours} h"
    return f"{hours // 24} days"


def _number_text(value: float) -> str:
    """`value` for a number field: as many decimals as it needs, up to six, and no more.
    A value that is shown and saved back untouched must come back as the same number of
    seconds: six decimals of an hour is under two milliseconds, and `%g` (six significant
    figures) is not that precise for a value like 167.99972 hours."""
    return f"{value:.6f}".rstrip("0").rstrip(".")


def _grant_text(left: Optional[int], ends_at: Optional[float]) -> str:
    if left is None or ends_at is None:
        return ""
    day = datetime.datetime.fromtimestamp(ends_at, datetime.timezone.utc).strftime("%Y-%m-%d")
    if left <= 0:
        return f"ended {day}: renew it"
    if left <= GRANT_WARN_SECONDS:
        return f"ends {day} (in {_span(left)}): renew soon"
    return f"ends {day}"


class OwnerAuthenticator(Protocol):
    def has_owner(self) -> bool: ...

    def begin_authentication(self) -> Optional[Tuple[str, Dict[str, Any]]]: ...

    def finish_authentication(self, state: str, credential: Dict[str, Any]) -> bool: ...

    def begin_enrollment(self, code: str) -> Optional[Tuple[str, Dict[str, Any]]]: ...

    def finish_enrollment(
        self, state: str, credential: Dict[str, Any], label: str = "passkey"
    ) -> bool: ...

    def begin_confirmation(self, binding: str) -> Optional[Tuple[str, Dict[str, Any]]]: ...

    def finish_confirmation(self, state: str, credential: Dict[str, Any]) -> Optional[str]: ...

    def passkeys(self) -> List[Tuple[str, str]]: ...

    def begin_additional_enrollment(self) -> Optional[Tuple[str, Dict[str, Any]]]: ...


class EmbeddedMiddleware:
    """Notes, for the length of a request, that the app is the one asking (see
    `APP_USER_AGENT`). Only what a page looks like follows from it."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        agent = dict(scope.get("headers") or []).get(b"user-agent", b"")
        token = _embedded.set(APP_USER_AGENT.encode() in agent)
        try:
            await self.app(scope, receive, send)
        finally:
            _embedded.reset(token)


class SecurityHeadersMiddleware:
    """Adds the security headers to every response, errors included."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = [
                    (k, v)
                    for k, v in message.get("headers", [])
                    if k.decode().lower() not in {h.lower() for h in SECURITY_HEADERS}
                ]
                headers += [(k.lower().encode(), v.encode()) for k, v in SECURITY_HEADERS.items()]
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)


_CSS = """
:root{color-scheme:light dark;--bg:#fff;--fg:#1b1f23;--muted:#57606a;--line:#d0d7de;--panel:#f6f8fa;--accent:#0969da;--ok:#1a7f37;--warn:#9a6700;--bad:#cf222e}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--muted:#8b949e;--line:#30363d;--panel:#161b22;--accent:#58a6ff;--ok:#3fb950;--warn:#d29922;--bad:#f85149}}
*{box-sizing:border-box}
body{margin:0;font:15px/1.5 system-ui,"Segoe UI",sans-serif;background:var(--bg);color:var(--fg)}
body.web{max-width:64rem;margin:2rem auto;padding:0 1.2rem 3rem}
body.embedded{padding:1.4rem 1.8rem 3rem}
body.bare{padding:0}
body.bare h1,body.bare nav{display:none}
h1{font-size:1.15rem;margin:0 0 1rem}
body.web h1{font-size:1.4rem}
h2{font-size:.8rem;letter-spacing:.05em;text-transform:uppercase;color:var(--muted);margin:1.8rem 0 .2rem}
a{color:var(--accent)}
nav{margin:0 0 1rem}
nav a{margin-right:1rem}
label{display:block;margin:.9rem 0 .25rem;font-weight:600}
label.check{display:flex;gap:.5rem;align-items:center;font-weight:400;margin:.5rem 0}
input[type=password],input[type=text],input[type=number],select,textarea{width:100%;padding:.5rem;font:inherit;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg)}
textarea{font:.85rem/1.5 ui-monospace,Consolas,monospace;resize:vertical}
input:focus-visible,select:focus-visible,textarea:focus-visible,button:focus-visible,a:focus-visible,summary:focus-visible{outline:2px solid var(--accent);outline-offset:1px}
button{font:inherit;padding:.45rem 1rem;border:1px solid var(--line);border-radius:6px;background:var(--panel);color:var(--fg);cursor:pointer}
button:hover:not(:disabled){border-color:var(--accent)}
button:disabled{opacity:.55;cursor:default}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
body.bare button{width:100%;margin:0}
form.inline{display:inline}
form.narrow,.narrow{max-width:26rem}
.titled{display:flex;align-items:center;gap:.4rem;margin:.9rem 0 .25rem;position:relative}
.titled label{margin:0}
.info{flex:none;width:1.05rem;height:1.05rem;border:1px solid var(--muted);border-radius:50%;color:var(--muted);font:600 .7rem/1rem Georgia,serif;text-align:center;cursor:help}
.info:hover,.info:focus-visible{border-color:var(--accent);color:var(--accent);outline:none}
.info[data-tip]:hover::after,.info[data-tip]:focus-visible::after{content:attr(data-tip);position:absolute;left:0;bottom:calc(100% + .35rem);z-index:1;max-width:100%;padding:.4rem .6rem;border:1px solid var(--line);border-radius:6px;background:var(--panel);color:var(--fg);font:400 .75rem/1.4 "Segoe UI",system-ui,sans-serif;text-align:left}
input:disabled{background:var(--panel);color:var(--muted)}
.wide{max-width:51rem}
.bar{display:flex;gap:.5rem;margin-top:1rem}
.row{display:flex;flex-wrap:wrap;gap:0 .75rem}
.row>div{flex:1 1 11rem}
.row>div.port{flex:0 0 6.5rem}
.found{display:grid;gap:.4rem;margin-top:.8rem}
.found button{text-align:left}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:.5rem .4rem;border-bottom:1px solid var(--line);vertical-align:middle}
th{font-size:.8rem;color:var(--muted);font-weight:600}
td.num{white-space:nowrap}
td.sel,th.sel{width:2rem;padding-right:0}
.scroll{overflow-x:auto}
table.clients{min-width:44rem}
table.clients th.name{width:17%;font-size:inherit;color:inherit;font-weight:400}
table.clients th.wide{width:53%}
.account .on{color:var(--ok);font-weight:600}
.request{display:flex;flex-wrap:wrap;align-items:center;gap:.5rem .8rem;margin-bottom:.6rem;padding:.5rem .5rem .5rem .9rem;border:1px solid var(--warn);border-radius:8px;background:var(--panel)}
.request>span{flex:1 1 16rem;overflow-wrap:anywhere}
.request>div{display:flex;gap:.5rem}
table.clients th.c,table.clients td.c{text-align:center}
.sdot{display:inline-block;width:.8rem;height:.8rem;border-radius:50%;background:var(--muted);cursor:help;vertical-align:middle}
.sdot.ok{background:var(--ok)}
.sdot.warn{background:var(--warn)}
.sdot.bad{background:var(--bad)}
.muted{color:var(--muted)}
.warn{color:var(--warn);font-weight:600}
.facts{display:grid;grid-template-columns:max-content 1fr;gap:.3rem 1.2rem;margin:0 0 .6rem}
.facts dt{color:var(--muted)}
.facts dd{margin:0}
.note{overflow-wrap:anywhere;white-space:pre-line;margin:1rem 0 0;padding:.55rem .8rem;border:1px solid var(--line);border-radius:6px;background:var(--panel);font-size:.9rem}
.note.error,.error{border-color:var(--bad);color:var(--bad)}
.note.good{display:flex;align-items:center;gap:.65rem;border-color:var(--line);color:var(--fg)}
.note.good::before{content:"\\2713";flex:none;width:1.15rem;height:1.15rem;border-radius:50%;background:var(--ok);color:var(--bg);font:700 .8rem/1.15rem "Segoe UI",system-ui,sans-serif;text-align:center}
.note.good button{display:grid;place-items:center;width:2rem;height:2rem;margin:-.35rem -.35rem -.35rem auto;padding:0;border:0;background:none;color:var(--muted)}
.note.good button:hover{color:var(--fg)}
body.bare .note{margin:.6rem 0 0}
details.client{margin:.6rem 0 0;border:1px solid var(--line);border-radius:8px}
details.client>summary{display:flex;align-items:center;gap:.5rem;padding:.55rem .9rem;font-weight:600;cursor:pointer;list-style:none;border-radius:8px}
details.client>summary::-webkit-details-marker{display:none}
details.client>summary::before{content:"";width:.45rem;height:.45rem;border-right:2px solid var(--muted);border-bottom:2px solid var(--muted);transform:rotate(-45deg);transition:transform .15s}
details.client[open]>summary::before{transform:rotate(45deg)}
details.client>summary:hover{background:var(--panel)}
details.client .body{padding:0 1rem 1rem}
.device .bar{flex-wrap:wrap}
ul.keys{list-style:none;margin:.6rem 0 0;padding:0}
ul.keys li{padding:.45rem 0;border-bottom:1px solid var(--line)}
.tabs{display:flex;gap:.25rem;margin-bottom:.5rem;border-bottom:1px solid var(--line);overflow-x:auto}
.tabs button{flex:none;min-height:2.75rem;border:0;border-bottom:2px solid transparent;border-radius:0;background:none;color:var(--muted);font-weight:600}
.tabs button:hover{color:var(--fg)}
.tabs button[aria-selected=true]{color:var(--fg);border-bottom-color:var(--accent)}
.tabs button:focus-visible{outline-offset:-2px}
.tabs button.waiting:not([aria-selected=true])::after{content:"";display:inline-block;width:.5rem;height:.5rem;margin-left:.5rem;border-radius:50%;background:var(--warn);vertical-align:middle}
.cards{display:flex;flex-wrap:wrap;gap:.5rem}
.card{display:flex;align-items:center;gap:.5rem;max-width:100%;padding:.35rem .75rem .35rem .6rem;border:1px solid var(--line);border-radius:8px;background:var(--panel)}
.card svg{flex:none;color:var(--accent)}
.card span{overflow-wrap:anywhere}
button.icon{display:grid;place-items:center;flex:none;width:2.75rem;height:2.75rem;padding:0;border:0;background:none;color:var(--muted)}
button.icon:hover:not(:disabled){color:var(--fg);background:var(--panel)}
.permissions{--locked:#afb8c1;--locked-tick:#57606a}
@media (prefers-color-scheme:dark){.permissions{--locked:#484f58;--locked-tick:#a5adb6}}
.perm{display:grid;grid-template-columns:minmax(0,1fr) repeat(3,3.75rem) 4.75rem 5.25rem;align-items:center}
.perm.titles{padding:.3rem 0 .5rem .9rem;font-size:.8rem;font-weight:600;color:var(--muted)}
.perm.titles>:not(:first-child),.perm .none,.perm .count{text-align:center}
.perm .none,.perm .count{color:var(--muted)}
.perm .count{font-size:.9rem;white-space:nowrap}
.category{position:relative;padding-left:.9rem;border-top:1px solid var(--line)}
.category>.perm{min-height:2.75rem}
.category .name{padding:.15rem 0;font-weight:600;line-height:1.3}
.perm .tick{display:grid;place-items:center;height:2.75rem;margin:0;cursor:pointer}
.perm .tick:has(:disabled){cursor:default}
.options{display:grid;grid-template-columns:2rem 2rem;justify-content:center;place-items:center}
.options button{display:grid;place-items:center;width:2rem;height:2.75rem;padding:0;border:0;background:none;color:var(--muted)}
.options button:hover{color:var(--fg)}
.options button .info{cursor:pointer}
.options button:hover .info,.options button[aria-expanded=true] .info{border-color:var(--accent);color:var(--accent)}
.options button[aria-expanded=true] svg{transform:rotate(180deg)}
.permissions input[type=checkbox]{display:grid;place-items:center;flex:none;width:1.06rem;height:1.06rem;appearance:none;border:1px solid var(--muted);border-radius:3px;background:none;cursor:inherit}
.permissions input[type=checkbox]:is(:checked,:indeterminate){border-color:var(--accent);background:var(--accent)}
.permissions input[type=checkbox]:is(:checked,:indeterminate)::before{content:"";width:70%;height:70%;background:var(--bg);clip-path:polygon(0 52%,14% 38%,38% 62%,86% 8%,100% 22%,38% 90%)}
.permissions input[type=checkbox]:indeterminate::before{clip-path:inset(40% 5%)}
.permissions input[type=checkbox]:disabled{border-color:var(--locked)}
.permissions input[type=checkbox]:disabled:checked{background:var(--locked)}
.permissions input[type=checkbox]:disabled:checked::before{background:var(--locked-tick)}
.tools{position:absolute;z-index:3;right:.5rem;top:2.5rem;display:flex;gap:1rem;width:min(600px,calc(100% - 1rem));padding:.6rem .8rem;border:1px solid var(--line);border-radius:6px;background:var(--panel);font-size:12px;box-shadow:0 8px 24px rgba(0,0,0,.5)}
.tools>div{flex:1 1 0;min-width:0}
.tools b{font-weight:600}
.tools label{display:flex;align-items:center;gap:.5rem;min-height:1.6rem;margin:0;font-weight:400;cursor:pointer}
.tools label:not(:has(:checked)){color:var(--muted)}
.tools label:has(:disabled){cursor:default}
.permissions .tools input[type=checkbox]{width:14px;height:14px}
.list{padding-bottom:.9rem}
.folders{display:grid;gap:.5rem}
.folder input[type=text]{height:2.5rem;min-width:0;padding:0 .65rem;font:.9rem ui-monospace,Consolas,monospace}
input[type=checkbox]{width:1rem;height:1rem;margin:0;accent-color:var(--accent)}
@media (max-width:40rem){.perm{grid-template-columns:minmax(0,1fr) repeat(3,2.9rem) 4rem 4.25rem}}
.list>button{margin-top:.5rem}
dialog{width:25rem;max-width:calc(100% - 2rem);margin:2.5rem auto auto;padding:0;border:1px solid var(--line);border-radius:10px;background:var(--bg);color:var(--fg);box-shadow:0 16px 48px rgba(0,0,0,.6)}
dialog::backdrop{background:rgba(1,4,9,.72)}
dialog .top{display:flex;align-items:center;justify-content:space-between;padding:.5rem .5rem .5rem 1.25rem;border-bottom:1px solid var(--line)}
dialog h2{font-size:1.1rem;letter-spacing:0;text-transform:none;color:var(--fg);margin:0;overflow-wrap:anywhere}
dialog .in{padding:1.1rem 1.25rem 1.25rem}
dialog .bar{justify-content:flex-end;margin-top:1.25rem}
.unseen{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
.one b{display:block;font-size:1.05rem}
.extra{margin-top:.5rem}
ol.steps{list-style:none;display:flex;margin:0 0 1.25rem;padding:0}
ol.steps li{flex:1;min-width:0;position:relative;display:flex;flex-direction:column;align-items:center;gap:.4rem;font-size:.85rem;text-align:center;color:var(--muted);overflow-wrap:anywhere}
ol.steps .mark{width:30px;height:30px;border-radius:50%;display:grid;place-items:center;font-weight:700;border:1px solid var(--line);background:var(--panel)}
ol.steps li+li::before{content:"";position:absolute;top:14px;right:calc(50% + 22px);width:calc(100% - 44px);height:2px;background:var(--line)}
ol.steps li.now,ol.steps li.done{color:var(--fg)}
ol.steps li.now .mark{background:var(--accent);border-color:var(--accent);color:var(--bg)}
ol.steps li.done .mark{background:var(--ok);border-color:var(--ok);color:var(--bg)}
ol.steps li.now::before,ol.steps li.done::before{background:var(--ok)!important}
[hidden]{display:none!important}
.head{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:0 1.2rem;margin:0 0 .6rem}
.head h1{margin:0}
.head label.check{min-height:2.75rem;margin:0;cursor:pointer}
.log{max-height:calc(100vh - 8rem);overflow:auto}
.log table{min-width:35rem;table-layout:fixed;border-collapse:separate;border-spacing:0}
.log thead th{position:sticky;top:0;background:var(--bg);z-index:1}
.log th:nth-child(1){width:12%}
.log th:nth-child(2){width:20%}
.log td{padding:.45rem .4rem;vertical-align:top;overflow-wrap:anywhere}
.log td.time{color:var(--muted);font-variant-numeric:tabular-nums}
.log td.what{padding-right:2.2rem}
.log tr.problem td.what{color:var(--bad)}
.log tr.day td{color:var(--muted);font-weight:600}
.log:not(.all) tr.technical{display:none}
.log summary{position:relative;margin-right:-1.8rem;padding-right:1.8rem;list-style:none;cursor:pointer;user-select:text;-webkit-user-select:text}
.log summary::-webkit-details-marker{display:none}
.log summary::after{content:"";position:absolute;right:.35rem;top:.45rem;width:.4rem;height:.4rem;border-right:2px solid var(--muted);border-bottom:2px solid var(--muted);transform:rotate(45deg)}
.log details[open]>summary::after{top:.65rem;transform:rotate(225deg)}
.log summary:hover{text-decoration:underline;text-underline-offset:3px}
.log .under{padding:.25rem 0 .1rem;white-space:pre-wrap;font:.85rem/1.5 ui-monospace,Consolas,monospace;color:var(--muted)}
"""

# A row of tabs. The one looked at last is on show again when the page is loaded again.
_TABS_JS = """
function tabList(tabs, key, picked){
  const panel = tab => document.getElementById(tab.getAttribute('aria-controls'));
  function pick(tab, focus){
    tabs.forEach(other => {
      const on = other === tab;
      other.setAttribute('aria-selected', on ? 'true' : 'false');
      other.tabIndex = on ? 0 : -1;
      panel(other).hidden = !on;
    });
    if(focus) tab.focus();
    try{sessionStorage.setItem(key, tab.id);}catch(e){}
    if(picked) picked(tab);
  }
  tabs.forEach((tab, i) => {
    tab.addEventListener('click', () => pick(tab));
    tab.addEventListener('keydown', event => {
      const to = {ArrowRight:i + 1, ArrowLeft:i - 1 + tabs.length, Home:0, End:tabs.length - 1}[event.key];
      if(to === undefined) return;
      event.preventDefault(); pick(tabs[to % tabs.length], true);
    });
  });
  let last = null;
  try{last = sessionStorage.getItem(key);}catch(e){}
  const again = tabs.find(tab => tab.id === last);
  if(again) pick(again);
  return pick;
}
"""

# Keeps the Clients page current: the dot for the expiry date, the NAS account, what each device is called and what a tick box may do. It asks /api/state
# without touching the owner session's idle clock, so a window left open cannot keep the
# owner signed in. A row or a device that appeared or went away reloads the page, but not
# while the sign-in window is open; anything else is changed in place, so the ticks and
# what is being typed are never lost. It also runs the tabs, one per device.
_DASHBOARD_JS = """
(function(){
  const table = document.getElementById('rows');
  if(!table) return;
  const tabs = Array.from(table.querySelectorAll('[role=tab]'));
  const panel = tab => document.getElementById(tab.getAttribute('aria-controls'));
  tabList(tabs, 'device', () => table.dispatchEvent(new Event('change',{bubbles:true})));
  let busy = false;
  function paint(tr, row){
    const account = tr.querySelector('td.account > span'), expiry = tr.querySelector('.sdot.expiry');
    const box = tr.querySelector('input.pair');
    account.textContent = row.account_shown; account.className = row.state === 'connected' ? 'on' : 'muted';
    account.title = row.account_title; account.setAttribute('aria-label', row.account_said);
    expiry.className = 'sdot expiry ' + row.grant_dot;
    expiry.title = row.grant_title; expiry.setAttribute('aria-label', row.grant_title);
    box.dataset.state = row.state; box.dataset.account = row.account;
  }
  async function tick(force){
    if(busy || (document.hidden && force !== true)) return;
    busy = true;
    try{
      const r = await fetch('/api/state',{credentials:'same-origin',cache:'no-store'});
      if(r.status===401){location.href='/?m=ended';return;}
      if(!r.ok) return;
      const data = await r.json();
      const shown = table.querySelectorAll('tbody tr[data-client]');
      const same = data.rows.length === shown.length && data.rows.every((row, i) =>
        shown[i].dataset.client === row.client && shown[i].dataset.nas === row.nas)
        && Object.keys(data.nas).length === tabs.length && tabs.every(tab => data.nas[tab.dataset.nas]);
      if(!same){if(!document.querySelector('dialog[open]')) location.reload(); return;}
      data.rows.forEach((row, i) => paint(shown[i], row));
      tabs.forEach(tab => {
        const nas = data.nas[tab.dataset.nas];
        tab.textContent = nas.name;
        tab.classList.toggle('waiting', nas.waiting);
        panel(tab).dataset.nasName = nas.name;
        panel(tab).dataset.accounts = JSON.stringify(nas.accounts);
      });
      table.dataset.signature = data.signature;
      table.dispatchEvent(new Event('change',{bubbles:true}));
    }catch(e){}finally{busy=false;}
  }
  document.addEventListener('clients:refresh', () => tick(true));
  setInterval(tick, 5000);
})();
"""

# The log's rows. New ones are added under the others and nothing that is there is written
# again, so text that is being selected stays selected. A row is opened by a click on its
# line, but not by the end of a selection made in it.
_LOG_JS = """
(function(){
  const box = document.getElementById('log');
  if(!box) return;
  const rows = box.querySelector('tbody'), tech = document.getElementById('technical');
  const KEEP = 400;
  let last = 0, day = '', busy = false;
  const selecting = () => {
    const chosen = getSelection();
    return !chosen.isCollapsed && chosen.containsNode(box, true);
  };
  function cell(tr, text, name){
    const td = document.createElement('td');
    td.textContent = text; if(name) td.className = name;
    tr.append(td); return td;
  }
  function add(entry){
    if(entry.day !== day){
      // Not for the first row: the day matters once there is more than one.
      if(day){
        const line = document.createElement('tr'); line.className = 'day';
        cell(line, entry.day).colSpan = 3; rows.append(line);
      }
      day = entry.day;
    }
    const tr = document.createElement('tr');
    if(entry.technical) tr.className = 'technical';
    if(entry.problem) tr.classList.add('problem');
    cell(tr, entry.time, 'time').title = entry.day;
    cell(tr, entry.who);
    const what = cell(tr, entry.detail ? '' : entry.text, 'what');
    if(entry.detail){
      const fold = document.createElement('details'), line = document.createElement('summary');
      const under = document.createElement('div');
      line.textContent = entry.text; under.textContent = entry.detail; under.className = 'under';
      fold.append(line, under); what.append(fold);
    }
    rows.append(tr);
  }
  function trim(){
    if(selecting()) return;
    ['tr.technical', 'tr:not(.technical):not(.day)'].forEach(kind => {
      const all = rows.querySelectorAll(kind);
      for(let i = 0; i < all.length - KEEP; i++) all[i].remove();
    });
  }
  async function tick(force){
    if(busy || (document.hidden && force !== true)) return;
    busy = true;
    try{
      const r = await fetch('/api/log?after=' + last,{credentials:'same-origin',cache:'no-store'});
      if(r.status===401){location.href='/?m=ended';return;}
      if(!r.ok) return;
      const entries = (await r.json()).entries;
      if(!entries.length) return;
      const atEnd = box.scrollTop + box.clientHeight >= box.scrollHeight - 20;
      entries.forEach(add);
      last = entries[entries.length - 1].id;
      if(atEnd && !selecting()) box.scrollTop = box.scrollHeight;
      trim();
    }catch(e){}finally{busy = false;}
  }
  rows.addEventListener('click', event => {
    if(event.target.closest('summary') && selecting()) event.preventDefault();
  });
  // A copied row is one line of text, whatever the table is made of.
  box.addEventListener('copy', event => {
    const text = getSelection().toString().replace(/\\t\\s*\\n/g, '\\t').replace(/\\n{2,}/g, '\\n');
    if(!text) return;
    event.clipboardData.setData('text/plain', text.trim());
    event.preventDefault();
  });
  function show(){
    const atEnd = box.scrollTop + box.clientHeight >= box.scrollHeight - 20;
    box.classList.toggle('all', tech.checked);
    if(atEnd) box.scrollTop = box.scrollHeight;
  }
  try{tech.checked = sessionStorage.getItem('technical') === 'yes';}catch(e){}
  tech.addEventListener('change', () => {
    try{sessionStorage.setItem('technical', tech.checked ? 'yes' : 'no');}catch(e){}
    show();
  });
  show(); tick(true);
  setInterval(tick, 3000);
})();
"""

# The choice of the NAS account at a sign-in: the ones known on that NAS, or another one,
# whose name is then typed. For the sign-in window and for the page of one request.
_ACCOUNT_JS = """
function accountChoice(form){
  const select = form.elements.account, typed = form.elements.username;
  function show(focus){
    const other = select.value === '';
    typed.hidden = !other; typed.required = other;
    if(!other) typed.value = '';
    if(other && focus) typed.focus();
  }
  select.addEventListener('change', () => show(true));
  show(false);
  return {
    value: () => select.value || typed.value.trim(),
    set(accounts, account){
      select.textContent = '';
      accounts.forEach(name => select.add(new Option(name, name)));
      select.add(new Option('Another account...', ''));
      select.value = accounts.includes(account) ? account : (accounts[0] || '');
      typed.value = ''; show(false);
    }
  };
}
document.addEventListener('DOMContentLoaded', () => {
  const alone = document.getElementById('login');
  if(alone) accountChoice(alone);
});
"""

# The Clients page's buttons and its sign-in window. Tick some clients of the device on
# show, and Sign in takes the ones that are not connected one at a time: the account, its
# password and its code are typed for each, and the next client comes once the one before
# is connected. Closing the window keeps the ones that are. A password lives only in the
# window's field: it is sent with that one step, never stored, and the field is cleared
# as soon as the step has worked or the window closes.
_LOGIN_ALL_JS = """
(function(){
  const page = document.getElementById('clients'), dialog = document.getElementById('signin-window');
  if(!page || !dialog) return;
  const form = dialog.querySelector('form'), steps = document.getElementById('steps'), one = document.getElementById('one');
  const msg = document.getElementById('msg'), problem = document.getElementById('signin-msg');
  const go = document.getElementById('go'), drop = document.getElementById('drop'), submit = document.getElementById('signin-go');
  const password = form.elements.password, otp = form.elements.otp;
  const account = accountChoice(form);
  const csrf = form.elements.csrf.value;
  const ENDED = 'Your passkey sign-in has ended. Reload this page and sign in again.';
  const requests = document.getElementById('requests');
  let dropping = false, asked = '';
  let queue = [], at = 0, sending = null, tried = false;
  const panel = () => page.querySelector('[role=tabpanel]:not([hidden])');
  const boxes = () => Array.from(panel().querySelectorAll('input.pair'));
  function say(place, text){place.textContent = text; place.className = 'note error'; place.hidden = !text;}
  function sync(){
    page.querySelectorAll('[role=tabpanel]').forEach(list => {
      const all = list.querySelector('input.all'), every = Array.from(list.querySelectorAll('input.pair'));
      if(!all) return;
      const ticked = every.filter(box => box.checked);
      all.checked = ticked.length > 0 && ticked.length === every.length;
      all.indeterminate = ticked.length > 0 && ticked.length < every.length;
    });
    const on = boxes().filter(box => box.checked);
    go.disabled = dropping || !on.some(box => box.dataset.state !== 'connected');
    drop.disabled = dropping || !on.some(box => box.dataset.state !== 'not connected');
    bars();
  }
  // A bar for each client that asks to sign in, on whichever device. Not while the window
  // is open: a request is also what a sign-in started there looks like meanwhile.
  function bars(){
    if(dialog.open) return;
    const waiting = Array.from(page.querySelectorAll('input.pair[data-state=waiting]'));
    const place = box => box.closest('[role=tabpanel]').dataset.nasName;
    const now = JSON.stringify(waiting.map(box => [box.dataset.client, box.dataset.nas, place(box)]));
    if(now === asked) return;
    asked = now; requests.textContent = '';
    waiting.forEach(box => {
      const bar = document.createElement('div'), text = document.createElement('span');
      const who = document.createElement('b'), buttons = document.createElement('div');
      const yes = document.createElement('button'), no = document.createElement('button');
      bar.className = 'request'; who.textContent = box.dataset.client;
      text.append(who, ' is asking to sign in to ' + place(box));
      yes.type = no.type = 'button'; yes.className = 'primary';
      yes.textContent = 'Sign in'; no.textContent = 'Dismiss';
      yes.addEventListener('click', () => {
        const tab = document.getElementById(box.closest('[role=tabpanel]').getAttribute('aria-labelledby'));
        if(tab.getAttribute('aria-selected') !== 'true') tab.click();
        start([box]);
      });
      no.addEventListener('click', async () => {
        yes.disabled = no.disabled = true; say(msg, '');
        try{
          const r = await send('/pending/cancel', box);
          if(r.status===401 || r.status===403) say(msg, ENDED);
          else if(!r.ok && r.type !== 'opaqueredirect') say(msg, 'That request could not be dismissed.');
          else box.dataset.state = 'not connected';
        }catch(error){say(msg, 'The broker could not be reached.');}
        yes.disabled = no.disabled = false; sync(); refresh();
      });
      buttons.append(yes, no); bar.append(text, buttons); requests.append(bar);
    });
  }
  page.addEventListener('change', event => {
    if(event.target.classList.contains('all')) boxes().forEach(box => {box.checked = event.target.checked;});
    sync();
  });
  const refresh = () => document.dispatchEvent(new Event('clients:refresh'));
  function send(path, box){
    return fetch(path,{method:'POST', credentials:'same-origin', redirect:'manual',
      headers:{'Content-Type':'application/x-www-form-urlencoded'},
      body:new URLSearchParams({csrf:csrf, client:box.dataset.client, nas:box.dataset.nas})});
  }

  // -- the window --
  function busy(on){
    Array.from(form.elements).forEach(field => {if(!field.classList.contains('closes')) field.disabled = on;});
    submit.textContent = on ? 'Signing in...' : 'Sign in';
  }
  function show(){
    const box = queue[at], list = box.closest('[role=tabpanel]');
    document.getElementById('signin-title').textContent = 'Sign in to ' + list.dataset.nasName;
    one.hidden = queue.length > 1; steps.hidden = queue.length < 2;
    one.querySelector('b').textContent = box.dataset.client;
    steps.textContent = '';
    queue.forEach((step, i) => {
      const item = document.createElement('li'), mark = document.createElement('span');
      item.className = i < at ? 'done' : i === at ? 'now' : '';
      if(i === at) item.setAttribute('aria-current', 'step');
      mark.className = 'mark'; mark.textContent = i < at ? '\u2713' : String(i + 1);
      mark.setAttribute('aria-hidden', 'true');
      item.append(mark, step.dataset.client);
      if(i < at){
        const done = document.createElement('span'); done.className = 'unseen'; done.textContent = ' signed in';
        item.append(done);
      }
      steps.append(item);
    });
    password.value = ''; otp.value = ''; say(problem, ''); tried = false;
    account.set(JSON.parse(list.dataset.accounts), box.dataset.account);
    busy(false);
    (account.value() ? password : form.elements.username).focus();
  }
  function start(wanted){
    queue = wanted;
    if(!queue.length) return;
    queue.forEach(box => {box.dataset.before = box.dataset.state;});
    at = 0; say(msg, ''); dialog.showModal(); show();
  }
  go.addEventListener('click', () => start(boxes().filter(box => box.checked && box.dataset.state !== 'connected')));
  dialog.querySelectorAll('button.closes').forEach(button => button.addEventListener('click', () => dialog.close()));
  dialog.addEventListener('close', async () => {
    const box = queue[at], open = sending;
    sending = null; password.value = ''; otp.value = ''; busy(false);
    // A sign-in still on its way is withdrawn, so that it cannot connect after all; and a
    // request that only this window made does not stay behind as one that is waiting.
    if(box && (open || (tried && box.dataset.before === 'not connected'))){
      try{await send('/pending/cancel', box);}catch(error){}
    }
    queue = []; at = 0; sync(); refresh();
  });
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if(sending || !queue.length) return;
    const name = account.value();
    if(!name){form.elements.username.focus(); return;}
    if(!password.value){password.focus(); return;}
    const box = queue[at], mine = sending = {};
    const body = JSON.stringify({csrf:csrf, client:box.dataset.client, nas:box.dataset.nas,
      password:password.value, otp:otp.value, username:name});
    tried = true; say(problem, ''); busy(true);
    let status = 0, answer = {};
    try{
      const response = await fetch('/api/login-all/step',{method:'POST',
        headers:{'Content-Type':'application/json'}, credentials:'same-origin', body:body});
      status = response.status;
      answer = await response.json().catch(() => ({}));
    }catch(error){}
    if(sending !== mine) return;  // the window was closed meanwhile
    sending = null;
    if(answer.ok){
      const list = box.closest('[role=tabpanel]'), known = JSON.parse(list.dataset.accounts);
      if(!known.includes(name)) list.dataset.accounts = JSON.stringify(known.concat(name));
      box.checked = false; box.dataset.state = 'connected'; box.dataset.account = name;
      sync(); refresh();
      if(at + 1 < queue.length){at += 1; show();}
      else{
        // Clients that were connected already are unticked too, so that the next press of
        // Disconnect does not take them along unnoticed.
        boxes().forEach(other => {other.checked = false;});
        queue = []; sync(); dialog.close();
      }
      return;
    }
    busy(false);
    if(!status) say(problem, 'The broker could not be reached.');
    else if(status === 401 || (status === 403 && !answer.code)) say(problem, ENDED);
    else say(problem, answer.message || 'The sign-in did not complete.');
    if(answer.code === '400') password.value = '';
    if(['400', '403', '404'].includes(answer.code)) otp.value = '';
    (['403', '404'].includes(answer.code) ? otp : password).focus();
  });

  drop.addEventListener('click', async () => {
    const todo = boxes().filter(box => box.checked && box.dataset.state !== 'not connected');
    if(!todo.length) return;
    dropping = true; say(msg, ''); sync();
    try{
      for(const box of todo){
        const r = await send(box.dataset.state === 'connected' ? '/disconnect' : '/pending/cancel', box);
        if(r.status===401 || r.status===403){say(msg, ENDED); return;}
        if(!r.ok && r.type !== 'opaqueredirect'){say(msg, 'That client could not be disconnected.'); return;}
        box.checked = false;
      }
    }catch(error){say(msg, 'The broker could not be reached.');}
    finally{dropping = false; sync(); refresh();}
  });
  sync();
})();
"""

# The settings page. `changeWith` saves something in two steps: the server checks the
# change, says what it would do and asks for a passkey bound to exactly that change; only
# the passkey's answer lets the server apply it. `askPasskey` and `post` are helpers that
# passkey.js defines, `tabList` is in tabs.js.
_SETTINGS_JS = """
const SETTINGS_ENDED = 'Your passkey sign-in has ended. Reload this page and sign in again.';
function sayIn(note, lines, bad){
  note.textContent = [].concat(lines).join('\\n');
  note.className = 'note' + (bad ? ' error' : ''); note.hidden = false;
  note.scrollIntoView({block:'nearest'});
}
// Good news, with an x that closes it.
function goodIn(note, line){
  sayIn(note, line, false);
  const close = document.createElement('button');
  close.type = 'button'; close.setAttribute('aria-label', 'Close the note');
  close.innerHTML = '<svg aria-hidden="true" width="12" height="12" viewBox="0 0 14 14" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M2 2l10 10M12 2L2 12"/></svg>';
  close.addEventListener('click', () => {note.hidden = true;});
  note.classList.add('good'); note.append(close);
}
async function changeWith(path, body, note, buttons){
  const say = (lines, bad) => sayIn(note, lines, bad);
  const off = buttons.filter(button => !button.disabled);
  off.forEach(button => {button.disabled = true;});
  const slow = setTimeout(() => say('Checking...', false), 400);
  try{
    const begun = await post(path + '/begin', body);
    clearTimeout(slow);
    if(begun.status===401 || (begun.status===403 && !begun.data.message)){say(SETTINGS_ENDED, true); return null;}
    if(!begun.data.ok){say(begun.data.message || 'The change was not accepted.', true); return null;}
    if(!begun.data.changes.length){
      if(begun.data.note) goodIn(note, begun.data.note); else say('Nothing has changed.', false);
      return null;
    }
    say(['Confirm with your passkey to apply:'].concat(begun.data.changes.map(line=>'- ' + line)), false);
    let credential;
    try{ credential = await askPasskey(begun.data.options); }
    catch(error){say('The passkey check was cancelled. Nothing was changed.', true); return null;}
    const done = await post(path + '/commit', {csrf: body.csrf, state: begun.data.state, credential});
    if(!done.data.ok){say(done.data.message || 'The change was not saved.', true); return null;}
    say(['Saved and active now:'].concat(done.data.changes.map(line=>'- ' + line)), false);
    return done.data;
  }catch(error){say('The change could not be sent.', true); return null;}
  finally{clearTimeout(slow); off.forEach(button => {button.disabled = false;});}
}
(function(){
  const tabs = document.getElementById('settings-tabs');
  if(tabs) tabList(Array.from(tabs.querySelectorAll('[role=tab]')), 'settings');
  const form = document.getElementById('settings');
  if(!form) return;
  form.addEventListener('submit', event => {
    event.preventDefault();
    const session = {}, nas_sessions = {};
    form.querySelectorAll('input[data-field]').forEach(input=>{
      const card = input.closest('[data-nas]');
      const part = card ? (nas_sessions[card.dataset.nas] ||= {}) : session;
      part[input.dataset.field] = input.value === '' ? null : Number(input.value);
    });
    changeWith('/api/settings', {csrf: form.elements.csrf.value, proposal: {session, nas_sessions}},
      document.getElementById('msg'), [document.getElementById('save')]);
  });
})();
"""

# The Devices tab: a card per device with its name, its address and what its clients may do,
# all saved with one button and one passkey check.
_DEVICES_JS = """
(function(){
  const box = document.getElementById('devices');
  if(!box) return;
  const csrf = box.dataset.csrf;
  const buttons = () => Array.from(box.querySelectorAll('button'));
  const noteOf = form => form.querySelector('.note');
  const pathOf = row => row.querySelector('input[data-kind=path]').value.trim();
  const rowsOf = part => Array.from(part.querySelectorAll('.folder[data-row]'));
  const LEVELS = ['read', 'write', 'delete'];
  const levelOf = (part, level) => part.querySelector('input[data-level=' + level + ']');
  const toolsOf = (part, level) => Array.from(part.querySelectorAll(
    'input[data-tool]' + (level ? '[data-of=' + level + ']' : '')));
  const kindOf = (row, kind) => row.querySelector('input[data-kind=' + kind + ']');
  function show(tick, list){
    if(!tick) return;
    const on = list.filter(Boolean).length;
    tick.checked = on > 0 && on === list.length;
    tick.indeterminate = on > 0 && on < list.length;
  }
  // The ticks of a category and its number of tools. Those of files follow the folders.
  function sync(part){
    if(part.dataset.category === 'files'){
      const rows = rowsOf(part), fresh = !part.closest('[data-has]');
      LEVELS.forEach(level => {
        const given = rows.map(row => level === 'read' || kindOf(row, level).checked);
        toolsOf(part, level).forEach(tool => {
          const may = level !== 'read' || fresh || 'listed' in tool.dataset;
          tool.checked = may && given.some(Boolean);
        });
        show(levelOf(part, level), given);
        if(level !== 'read') levelOf(part, level).disabled = !rows.length;
      });
    }else LEVELS.forEach(level => show(levelOf(part, level), toolsOf(part, level).map(tool => tool.checked)));
    const all = toolsOf(part);
    part.querySelector('.count').textContent = all.filter(tool => tool.checked).length + ' of ' + all.length;
  }
  // Deleting takes writing, and writing takes reading: ticking one turns on what it needs
  // where there is none of it yet, and unticking one turns off what needs it.
  function setLevel(part, level, on){
    const at = LEVELS.indexOf(level);
    const alone = part.dataset.category === 'connection';
    LEVELS.filter((_, i) => i === at || (!alone && (on ? i < at : i > at))).forEach(each => {
      const tools = toolsOf(part, each);
      if(!on || each === level || !tools.some(tool => tool.checked)) tools.forEach(tool => {tool.checked = on;});
    });
  }
  function setFolder(row, level, on){
    kindOf(row, level).checked = on;
    if(level === 'delete' && on) kindOf(row, 'write').checked = true;
    if(level === 'write' && !on) kindOf(row, 'delete').checked = false;
  }
  box.addEventListener('change', event => {
    const tick = event.target, part = tick.closest('.category');
    if(!part || tick.type !== 'checkbox') return;
    const {level, kind} = tick.dataset;
    if(kind) setFolder(tick.closest('.folder'), kind, tick.checked);
    else if(level && part.dataset.category === 'files') rowsOf(part).forEach(row => setFolder(row, level, tick.checked));
    else if(level) setLevel(part, level, tick.checked);
    sync(part);
  });
  box.querySelectorAll('.category').forEach(sync);
  // The tools of a category: open until a click elsewhere, Escape or the "i" again.
  let opened = null;
  function openTools(button){
    if(opened){
      opened.setAttribute('aria-expanded', 'false');
      opened.closest('.category').querySelector('.tools').hidden = true;
    }
    opened = button;
    if(!button) return;
    button.setAttribute('aria-expanded', 'true');
    const tools = button.closest('.category').querySelector('.tools');
    tools.hidden = false; tools.scrollIntoView({block:'nearest'});
  }
  document.addEventListener('click', event => {
    const button = event.target.closest('button[data-action=tools]');
    if(button) openTools(button === opened ? null : button);
    else if(opened && !event.target.closest('.tools')) openTools(null);
  });
  document.addEventListener('keydown', event => {
    if(event.key !== 'Escape' || !opened) return;
    const button = opened;
    openTools(null); button.focus();
  });
  box.addEventListener('click', event => {
    const button = event.target.closest('.category button[data-action]');
    if(!button) return;
    const part = button.closest('.category'), list = part.querySelector('.list');
    if(button.dataset.action === 'add-folder'){
      const rows = list.querySelector('.folders');
      rows.append(list.querySelector('template').content.cloneNode(true));
      kindOf(rows.lastElementChild, 'path').focus();
      sync(part);
    }else if(button.dataset.action === 'remove-folder'){
      button.closest('.folder').remove();
      list.querySelector('[data-action=add-folder]').focus();
      sync(part);
    }else if(button.dataset.action === 'folders'){
      list.hidden = !list.hidden;
      button.setAttribute('aria-expanded', String(!list.hidden));
    }
  });
  function typed(form){
    const of = kind => form.querySelector('input[data-kind=' + kind + ']').value;
    return {host:of('host'), port:Number(of('port')), name:of('name')};
  }
  function foldersIn(form){
    const clients = {};
    form.querySelectorAll('details[data-client]').forEach(client => {
      clients[client.dataset.client] = rowsOf(client).filter(pathOf).map(row => ({
        path: pathOf(row),
        write: row.querySelector('input[data-kind=write]').checked,
        delete: row.querySelector('input[data-kind=delete]').checked}));
    });
    return clients;
  }
  // All that is ticked, without the tools of files: the folders say those.
  function toolsIn(form){
    const clients = {};
    form.querySelectorAll('details[data-client]').forEach(client => {
      clients[client.dataset.client] = toolsOf(client)
        .filter(tool => tool.checked && !tool.disabled).map(tool => tool.dataset.tool);
    });
    return clients;
  }
  // Signing out is one setting for all of a client's devices, so the other cards follow.
  function copySignOut(form){
    const name = 'input[data-tool=synology_logout]';
    form.querySelectorAll('details[data-client]').forEach(client => {
      const on = client.querySelector(name).checked;
      box.querySelectorAll('details[data-client] [data-has]').forEach(part => {
        if(part.closest('details').dataset.client !== client.dataset.client) return;
        part.querySelector(name).checked = on; sync(part.querySelector('[data-category=connection]'));
      });
    });
  }
  async function save(form){
    const nas = form.dataset.nas, clients = foldersIn(form), tools = toolsIn(form);
    const place = form.querySelector('input[data-kind=host]');
    let done;
    if(place && !place.disabled){
      const change = Object.assign({action:'edit', nas, clients, tools}, typed(form));
      done = await changeWith('/api/devices', {csrf, change}, noteOf(form), buttons());
    }else{
      // Where the devices themselves cannot be changed, what the clients may do still can.
      const each = Object.keys(clients).map(name =>
        [name, {folders:{[nas]:clients[name]}, tools:{[nas]:tools[name]}}]);
      const proposal = {clients: Object.fromEntries(each)};
      done = await changeWith('/api/settings', {csrf, proposal}, noteOf(form), buttons());
    }
    if(!done) return;
    // A client that got its first access to this device has more than what was ticked.
    const first = Array.from(form.querySelectorAll('.permissions:not([data-has])'));
    if(first.some(part => rowsOf(part).some(pathOf) || toolsOf(part).some(tool => tool.checked))){
      location.reload(); return;
    }
    if(done.names) box.querySelectorAll('[data-name-of]').forEach(text => {
      text.textContent = done.names[text.dataset.nameOf] || text.textContent;
    });
    rowsOf(form).filter(row => !pathOf(row)).forEach(row => row.remove());
    form.querySelectorAll('.category').forEach(sync);
    copySignOut(form);
  }
  async function act(form, change){
    if(await changeWith('/api/devices', {csrf, change}, noteOf(form), buttons())) location.reload();
  }
  box.querySelectorAll('form.device').forEach(form => {
    const nas = form.dataset.nas;
    form.addEventListener('submit', event => {
      event.preventDefault();
      if(nas) save(form); else act(form, Object.assign({action:'add'}, typed(form)));
    });
    form.querySelectorAll('.bar button[data-action]').forEach(button => {
      button.addEventListener('click', () => act(form, {action:button.dataset.action, nas}));
    });
  });
  // Fills the Add form in; nothing is added until the owner presses Add.
  const search = document.getElementById('device-find');
  if(search) search.addEventListener('click', async ()=>{
    const form = search.closest('form'), note = noteOf(form);
    const say = (text, bad) => sayIn(note, text, bad);
    form.querySelectorAll('.found').forEach(old => old.remove());
    search.disabled = true; say('Searching...', false);
    try{
      const reply = await post('/api/devices/find', {csrf});
      if(reply.status===401){say(SETTINGS_ENDED, true); return;}
      if(!reply.data.ok){say(reply.data.message || 'The search did not work.', true); return;}
      if(!reply.data.found.length){say('No Synology NAS answered. Type its address instead.', false); return;}
      note.hidden = true;
      const list = document.createElement('div'); list.className = 'found';
      reply.data.found.forEach(nas=>{
        const pick = document.createElement('button');
        pick.type = 'button'; pick.disabled = nas.listed;
        pick.textContent = nas.label + ', ' + nas.host + (nas.listed ? ' (already listed)' : '');
        pick.addEventListener('click', ()=>{
          form.querySelector('input[data-kind=host]').value = nas.host;
          form.querySelector('input[data-kind=port]').value = nas.port;
          form.querySelector('input[data-kind=name]').focus();
        });
        list.appendChild(pick);
      });
      form.appendChild(list);
    }catch(error){say('The search could not be sent.', true);}
    finally{search.disabled = false;}
  });
})();
"""

# Adds a passkey in three steps: ask, prove a passkey the owner already has (a check
# bound to "add a passkey" and good for nothing else), then let the device create the
# new one. `askPasskey`, `b64` and `post` are the helpers that passkey.js defines.
_PASSKEYS_JS = """
(function(){
  const form = document.getElementById('passkeys');
  if(!form) return;
  const msg = document.getElementById('passkey-msg');
  const add = document.getElementById('add-passkey');
  const name = document.getElementById('passkey-name');
  const list = document.getElementById('passkey-list');
  const csrf = form.elements.csrf.value;
  function say(text, bad){
    msg.textContent = text; msg.className = 'note' + (bad ? ' error' : ''); msg.hidden = false;
  }
  form.addEventListener('submit', async (event)=>{
    event.preventDefault();
    add.disabled = true;
    try{
      const begun = await post('/api/passkeys/begin', {csrf});
      if(begun.status===401 || (begun.status===403 && !begun.data.message)){
        say('Your passkey sign-in has ended. Reload this page and sign in again.', true); return;
      }
      if(!begun.data.ok){say(begun.data.message || 'A passkey cannot be added right now.', true); return;}
      say('First confirm with a passkey you already have.', false);
      let proof;
      try{ proof = await askPasskey(begun.data.options); }
      catch(error){say('The passkey check was cancelled. Nothing was added.', true); return;}
      const confirmed = await post('/api/passkeys/confirm', {csrf, state: begun.data.state, credential: proof});
      if(!confirmed.data.ok){say(confirmed.data.message || 'That passkey was not accepted.', true); return;}
      say('Now create the new passkey: choose where to keep it when your device asks.', false);
      const make = confirmed.data.options;
      make.challenge = b64.toBuf(make.challenge); make.user.id = b64.toBuf(make.user.id);
      (make.excludeCredentials || []).forEach(c=>c.id = b64.toBuf(c.id));
      let made;
      try{ made = await navigator.credentials.create({publicKey: make}); }
      catch(error){say('No passkey was created, so nothing was added.', true); return;}
      const done = await post('/api/passkeys/finish', {csrf, state: confirmed.data.state, label: name.value, credential:{
        id: made.id, rawId: b64.toStr(made.rawId), type: made.type,
        clientExtensionResults: made.getClientExtensionResults(),
        response:{clientDataJSON: b64.toStr(made.response.clientDataJSON),
          attestationObject: b64.toStr(made.response.attestationObject),
          transports: made.response.getTransports ? made.response.getTransports() : []}}});
      if(!done.data.ok){say(done.data.message || 'The new passkey was not added.', true); return;}
      const item = document.createElement('li');
      item.textContent = done.data.label + ' (added just now)';
      list.appendChild(item);
      say('The new passkey was added. You can sign in with it from now on.', false);
    }catch(error){say('The request could not be sent.', true);}
    finally{add.disabled = false;}
  });
})();
"""

_PASSKEY_JS = """
const b64 = {
  toBuf(s){s=s.replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';const r=atob(s),u=new Uint8Array(r.length);for(let i=0;i<r.length;i++)u[i]=r.charCodeAt(i);return u.buffer;},
  toStr(b){const u=new Uint8Array(b);let s='';for(const c of u)s+=String.fromCharCode(c);return btoa(s).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');}
};
async function post(path, body){
  const r = await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},credentials:'same-origin',body:JSON.stringify(body)});
  return {status:r.status, data: await r.json().catch(()=>({}))};
}
function say(id,text){const e=document.getElementById(id); if(e){e.textContent=text; e.hidden=false;}}
// Asks for one of the owner's passkeys and returns the answer to send to the broker.
// Where the broker knows a passkey is on this device it says so (`transports`), and
// Windows goes straight to the fingerprint. If that fails, the next try leaves it out,
// so a passkey that is now on a phone or a security key can still be chosen.
//
// Nobody may be there to answer. When the browser's own time limit runs out it shows an
// error box over the page and keeps the request open until the box is closed, and in the
// app's small sign-in card the box covers the button while its Close is out of sight. So
// this page gives up first, which takes away the prompt and any such box, and leaves the
// browser's limit well after that. Asking again also ends the request before it.
const ASK_MS = 60000, BROWSER_MS = 180000;
let anyDevice = false;
let asking = null;
async function askPasskey(o){
  if(asking) asking.abort();
  const mine = asking = new AbortController();
  const timer = setTimeout(()=>mine.abort(), ASK_MS);
  o.timeout = BROWSER_MS;
  o.challenge = b64.toBuf(o.challenge);
  (o.allowCredentials || []).forEach(c=>{c.id = b64.toBuf(c.id); if(anyDevice) delete c.transports;});
  let cred;
  try{ cred = await navigator.credentials.get({publicKey: o, signal: mine.signal}); }
  // Giving up says nothing about where the passkey is, so only a real failure counts.
  catch(error){ if(!mine.signal.aborted) anyDevice = true; throw error; }
  finally{ clearTimeout(timer); if(asking === mine) asking = null; }
  return {id: cred.id, rawId: b64.toStr(cred.rawId), type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment || null,
    clientExtensionResults: cred.getClientExtensionResults(),
    response:{clientDataJSON: b64.toStr(cred.response.clientDataJSON),
      authenticatorData: b64.toStr(cred.response.authenticatorData),
      signature: b64.toStr(cred.response.signature),
      userHandle: cred.response.userHandle ? b64.toStr(cred.response.userHandle) : null}};
}
let attempt = 0;
async function signIn(){
  const mine = ++attempt;
  try{
    const begin = await post('/auth/begin',{});
    if(begin.status!==200){say('msg','Sign-in is not available.');return;}
    const credential = await askPasskey(begin.data.options);
    const done = await post('/auth/finish',{state:begin.data.state,credential});
    if(done.status===200){location.href='/';}else{say('msg','That passkey was not accepted.');}
  }catch(e){if(mine===attempt) say('msg','Sign-in was cancelled or failed.');}
}
async function enroll(){
  try{
    const code = document.getElementById('code').value.trim();
    const begin = await post('/enroll/begin',{code});
    if(begin.status!==200){say('msg','That code was not accepted.');return;}
    const o = begin.data.options;
    o.challenge=b64.toBuf(o.challenge);o.user.id=b64.toBuf(o.user.id);
    (o.excludeCredentials||[]).forEach(c=>c.id=b64.toBuf(c.id));
    const cred = await navigator.credentials.create({publicKey:o});
    const done = await post('/enroll/finish',{state:begin.data.state,label:'passkey',credential:{
      id:cred.id,rawId:b64.toStr(cred.rawId),type:cred.type,clientExtensionResults:cred.getClientExtensionResults(),
      response:{clientDataJSON:b64.toStr(cred.response.clientDataJSON),attestationObject:b64.toStr(cred.response.attestationObject),
        transports:cred.response.getTransports?cred.response.getTransports():[]}}});
    if(done.status===200){say('msg','Passkey enrolled. You can sign in now.');}else{say('msg','Enrollment failed.');}
  }catch(e){say('msg','Enrollment was cancelled or failed.');}
}
document.addEventListener('DOMContentLoaded',()=>{
  const a=document.getElementById('signin'); if(a)a.addEventListener('click',signIn);
  // Inside the app the passkey is asked for as soon as the page is there; the button stays for a
  // retry. Not when the page came here by itself because a sign-in ended (`?m=`, from the pages
  // that refresh themselves): nobody may be at the computer, so it waits for the button.
  if(a && document.body.classList.contains('embedded') && !location.search) signIn();
  const b=document.getElementById('enroll'); if(b)b.addEventListener('click',enroll);
});
"""


_NAV = '<nav><a href="/">Clients</a><a href="/settings">Settings</a><a href="/log">Log</a></nav>'


def _page(
    title: str,
    body: str,
    status: int = 200,
    *,
    scripts: Sequence[str] = (),
    nav: bool = False,
    refresh_to: Optional[str] = None,
    bare: bool = False,
    aside: str = "",
) -> HTMLResponse:
    """A page. `title` is both the tab's title and the heading: the app reads it to know
    what it is showing. Inside the app (`_embedded`) there is no navigation, because the
    app has its own; `bare` leaves out the heading too, for a page that is one button.
    `aside` is put beside the heading."""
    # `refresh_to` is a fixed path of ours, never a value taken from the request.
    refresh = f'<meta http-equiv="refresh" content="3;url={refresh_to}">' if refresh_to else ""
    embedded = _embedded.get()
    classes = "embedded" if embedded else "web"
    if bare:
        classes += " bare"
    heading = f"<h1>{html.escape(title)}</h1>"
    if aside:
        heading = f'<div class="head">{heading}{aside}</div>'
    script_tags = "".join(
        f'<script src="/static/{name}" defer></script>' for name in ("passkey.js", *scripts)
    )
    return HTMLResponse(
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'{refresh}<title>{html.escape(title)}</title><link rel="stylesheet" href="/static/app.css">'
        f"{script_tags}</head>"
        f'<body class="{classes}">{heading}'
        f"{_NAV if nav and not embedded else ''}{body}</body></html>",
        status_code=status,
    )


def _dot(kind: str, colour: str, tip: str) -> str:
    """A coloured dot that says what it means when hovered over. `colour` is one of the
    dot classes in `_CSS` or empty (grey)."""
    shown = html.escape(tip)
    return (
        f'<span class="sdot {kind}{" " + colour if colour else ""}" role="img" '
        f'title="{shown}" aria-label="{shown}"></span>'
    )


_FOLDER_ICON = (
    '<svg aria-hidden="true" width="16" height="16" viewBox="0 0 16 16" fill="none" '
    'stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"><path d="M1.7 12.3V3.7c0-.5.4-1 '
    '1-1h3.1l1.6 1.8h5.9c.6 0 1 .4 1 1v6.8c0 .6-.4 1-1 1H2.7c-.6 0-1-.4-1-1z"/></svg>'
)
_CROSS_ICON = (
    '<svg aria-hidden="true" width="14" height="14" viewBox="0 0 14 14" stroke="currentColor" '
    'stroke-width="1.6" stroke-linecap="round"><path d="M2 2l10 10M12 2L2 12"/></svg>'
)


def _folder_cards(folders: Mapping[str, Tuple[bool, bool]]) -> str:
    """A card for each folder with its name; hovering over it gives the whole location
    and what may be done there."""
    if not folders:
        return '<span class="muted">None</span>'
    cards = []
    for path, access in folders.items():
        name = path.rstrip("/").rpartition("/")[2] or path
        allowed = access_text(*access)
        tip = html.escape(f"{path}\n{allowed[:1].upper()}{allowed[1:]}")
        cards.append(
            f'<div class="card" title="{tip}">{_FOLDER_ICON}<span>{html.escape(name)}</span></div>'
        )
    return f'<div class="cards">{"".join(cards)}</div>'


_ARROW_ICON = (
    '<svg aria-hidden="true" width="12" height="12" viewBox="0 0 12 12" fill="none" '
    'stroke="currentColor" stroke-width="1.8"><path d="M2 4l4 4 4-4"/></svg>'
)
_LEVEL_NAMES = {READ: "Read", WRITE: "Write", DELETE: "Delete"}


def _tick(label: str, attributes: str, on: bool) -> str:
    """One tick box of the permissions table."""
    label = html.escape(label)
    return (
        f'<label class="tick"><input type="checkbox" {attributes} aria-label="{label}"'
        f"{' checked' if on else ''}></label>"
    )


def _folder_row(path: str = "", write: bool = False, delete: bool = False) -> str:
    """A folder of File System Operations. Reading is what listing it gives, so its tick
    is fixed; a new one allows nothing else until something is ticked."""
    place, about = html.escape(path), path or "new folder"
    return (
        '<div class="perm folder" data-row><input type="text" data-kind="path" spellcheck="false" '
        f'autocomplete="off" aria-label="Folder location" placeholder="/share/folder" '
        f'value="{place}" title="{place}">'
        + _tick(f"Read access to {about}, always on", "disabled", True)
        + _tick(f"Write access to {about}", 'data-kind="write"', write)
        + _tick(f"Delete access to {about}", 'data-kind="delete"', delete)
        + '<span></span><div class="options"><span></span><button type="button" '
        'data-action="remove-folder" aria-label="Remove folder" title="Remove folder">'
        f"{_CROSS_ICON}</button></div></div>"
    )


def _permissions(nas: Mapping[str, Any], categories: Sequence[Mapping[str, Any]]) -> str:
    """What one client may do on one device: a row per category with a tick for reading,
    writing and deleting, its tools one by one behind the "i", and under File System
    Operations the folders. `_DEVICES_JS` keeps the ticks and the counts in step."""
    allowed, rows = set(nas["tools"]), ""
    for category in categories:
        name, files = category["name"], category["key"] == "files"
        ticks = columns = ""
        for level, title in _LEVEL_NAMES.items():
            tools = category["levels"][level]
            fixed = " disabled" if files and level == READ else ""
            ticks += (
                _tick(f"{title}, {name}", f'data-level="{level}"{fixed}', False)
                if tools
                else '<span class="none" aria-hidden="true">\u2013</span>'
            )
            # Those of files follow the folders, so they are only shown there.
            columns += "<div>" + (f"<b>{title}</b>" if tools else "")
            for tool in tools:
                on = tool["tool"] in allowed
                columns += (
                    f'<label><input type="checkbox" data-tool="{tool["tool"]}" data-of="{level}"'
                    f"{' checked' if on else ''}{' data-listed' if on else ''}"
                    f"{' disabled' if files else ''}>{html.escape(tool['title'])}</label>"
                )
            columns += "</div>"
        shown, folders = html.escape(name), ""
        arrow = "<span></span>"
        if files:
            arrow = (
                '<button type="button" data-action="folders" aria-label="Folders" title="Folders" '
                f'aria-expanded="true">{_ARROW_ICON}</button>'
            )
            folders = (
                '<div class="list"><div class="folders">'
                + "".join(_folder_row(f["path"], f["write"], f["delete"]) for f in nas["folders"])
                + '</div><button type="button" data-action="add-folder">Add folder</button>'
                f"<template>{_folder_row()}</template></div>"
            )
        rows += (
            f'<div class="category" data-category="{category["key"]}"><div class="perm">'
            f'<span class="name">{shown}</span>{ticks}<span class="count"></span>'
            '<div class="options"><button type="button" data-action="tools" '
            f'aria-label="Tools in {shown}" aria-expanded="false"><span class="info">i</span>'
            f"</button>{arrow}</div></div>"
            f'<div class="tools" role="group" aria-label="Tools in {shown}" hidden>{columns}</div>'
            f"{folders}</div>"
        )
    return (
        f'<div class="permissions"{" data-has" if nas["has"] else ""}>'
        '<div class="perm titles" aria-hidden="true"><span>Category</span><span>Read</span>'
        "<span>Write</span><span>Delete</span><span>Tools</span><span>Options</span></div>"
        f"{rows}</div>"
    )


def _login_fields(accounts: Sequence[str] = (), chosen: str = "") -> str:
    """The account, its password and its code, under each other. Without the page's
    script the field for another account is simply there, and wins when it is filled in."""
    options = "".join(
        f'<option value="{html.escape(name)}"{" selected" if name == chosen else ""}>'
        f"{html.escape(name)}</option>"
        for name in accounts
    )
    return (
        '<label for="account">Account name</label>'
        f'<select id="account" name="account">{options}<option value="">Another account...</option></select>'
        '<input class="extra" name="username" type="text" aria-label="New account name" '
        f'placeholder="New account name" autocomplete="off" spellcheck="false" maxlength="{MAX_ACCOUNT_LENGTH}">'
        '<label for="password">Account password</label>'
        '<input id="password" name="password" type="password" autocomplete="current-password" required>'
        '<label for="otp">Account verification code</label>'
        '<input id="otp" name="otp" type="text" inputmode="numeric" '
        'autocomplete="one-time-code" maxlength="10">'
    )


def _titled(field: str, label: str, tip: str) -> str:
    """The title of the field with id `field`, and beside it an "i" whose tooltip is
    `tip`. Every tooltip that explains a field is made here, so that all look the same:
    smaller than the title, and shown on pointing at the "i" or reaching it by keyboard."""
    label, tip = html.escape(label), html.escape(tip)
    return (
        f'<div class="titled"><label for="{field}">{label}</label>'
        f'<span class="info" tabindex="0" role="note" aria-label="{tip}" data-tip="{tip}">i</span>'
        "</div>"
    )


def _notice(text: str, error: bool = False) -> str:
    return f'<p class="note{" error" if error else ""}" role="status">{html.escape(text)}</p>'


def _passkey_label(value: Any) -> str:
    """The name the owner gave a new passkey, made safe to store and to show: printable
    characters only, at most 64 of them, and never empty.

    `str.isprintable` is false for every control, format, private-use and unassigned
    character and for every separator but the plain space. So the characters that could
    make a name read as something else are dropped as well: the bidirectional overrides,
    isolates and marks, zero-width characters, the no-break space and the line
    separators. Letters of any script and their combining marks are kept."""
    text = value if isinstance(value, str) else ""
    text = "".join(c for c in text if c.isprintable()).strip()[:64].strip()
    return text or "passkey"


def _hidden(csrf: str) -> str:
    return f'<input type="hidden" name="csrf" value="{html.escape(csrf)}">'


class PrivateLoginApp:
    def __init__(
        self,
        runtime: BrokerRuntime,
        login: LoginService,
        owner: OwnerAuthenticator,
        *,
        allowed_origins: Sequence[str],
        allowed_hosts: Sequence[str],
        secure_cookies: bool = True,
        sessions: Optional[OwnerSessions] = None,
        auth_limiter: Optional[RateLimiter] = None,
        enroll_limiter: Optional[RateLimiter] = None,
        begin_limiter: Optional[RateLimiter] = None,
        log_buffer: Optional[RingLogHandler] = None,
        wall_clock: Callable[[], float] = time.time,
        settings: Optional[SettingsService] = None,
        devices: Optional[DeviceService] = None,
    ):
        if not allowed_origins or not allowed_hosts:
            raise ValueError("allowed_origins and allowed_hosts are required")
        self.log_buffer = log_buffer
        self.settings = settings
        self.devices = devices
        # Calendar time, for the dates a client's grant ends. Session deadlines
        # keep using the session manager's own monotonic clock.
        self._wall_clock = wall_clock
        self.runtime = runtime
        self.login = login
        self.owner = owner
        self.allowed_origins = tuple(allowed_origins)
        # TrustedHostMiddleware compares the Host header WITHOUT its port, so a
        # name written with one ("broker.example:8444") could never match and
        # every request would be refused. Accept either spelling.
        self.allowed_hosts = sorted({re.sub(r":\d+$", "", h) for h in allowed_hosts})
        self.secure_cookies = secure_cookies
        # How long the owner stays signed in comes from the policy, which the owner can
        # change on the settings page.
        owner_limits = runtime.policy.session
        self.sessions = sessions or OwnerSessions(
            idle_seconds=owner_limits.owner_idle_seconds,
            absolute_seconds=owner_limits.owner_absolute_seconds,
        )
        # Ten failed passkey checks per address in five minutes; five wrong
        # enrollment codes in ten, and the code is long enough that this is a
        # courtesy, not the control.
        self.auth_limiter = auth_limiter or RateLimiter(10, 300, lockout_seconds=300)
        self.enroll_limiter = enroll_limiter or RateLimiter(5, 600, lockout_seconds=600)
        # /auth/begin and /enroll/begin need no sign-in and each makes a challenge
        # and reads the store, so every call counts, not only a failure. Thirty a
        # minute per address is far more than a person needs.
        self.begin_limiter = begin_limiter or RateLimiter(30, 60)

    @property
    def cookie_name(self) -> str:
        # The __Host- prefix makes a browser refuse the cookie unless it is
        # Secure, host-only and set on the root path.
        return "__Host-owner" if self.secure_cookies else "owner"

    # -- helpers -------------------------------------------------------------

    def _owner(self, request: Request, *, touch: bool = True) -> Optional[OwnerSession]:
        return self.sessions.get(request.cookies.get(self.cookie_name), touch=touch)

    def _snapshot(self) -> List[Dict[str, Any]]:
        """One row per client and NAS: its state, the time left on a live session and
        how long the client's grant lasts. Names and numbers only; no credential or
        session value is ever part of it."""
        now = self._wall_clock()
        rows: List[Dict[str, Any]] = []
        labels = self.runtime.nas_labels()
        for client in self.runtime.policy.clients.values():
            status = self.runtime.sessions.status(client.name)
            grant_left = None if client.expires_at is None else int(client.expires_at - now)
            for nas in sorted(client.nas):
                live = status.get(nas)
                pending = self.runtime.sessions.pending(client.name, nas)
                idle_left = absolute_left = None
                if live is not None:
                    state = "connected"
                    idle_left = int(live["idle_seconds_left"])  # type: ignore[call-overload]
                    absolute_left = int(live["absolute_seconds_left"])  # type: ignore[call-overload]
                    state_text = f"connected (idle limit in about {idle_left // 60} min)"
                elif pending is not None:
                    state = "waiting"
                    state_text = "waiting for you to sign in"
                else:
                    state = "not connected"
                    state_text = "not connected"
                grant_text = _grant_text(grant_left, client.expires_at)
                if grant_left is None:
                    grant_dot, grant_title = "", "No expiry date"
                elif grant_left <= 0:
                    grant_dot, grant_title = "bad", grant_text[:1].upper() + grant_text[1:]
                elif grant_left <= GRANT_WARN_SECONDS:
                    grant_dot, grant_title = "warn", grant_text[:1].upper() + grant_text[1:]
                else:
                    grant_dot, grant_title = "ok", grant_text[:1].upper() + grant_text[1:]
                account = self.login.account_for(client.name, nas)
                if state == "connected":
                    shown = said = account or "Signed in"
                    title = f"Signed in. Session ends in {_span(absolute_left)}."
                else:
                    shown, said = "\u2013", "Not signed in"
                    title = said
                rows.append(
                    {
                        "client": client.name,
                        "nas": nas,
                        "nas_name": labels.get(nas, nas),
                        # The account to offer at a sign-in, whether signed in or not.
                        "account": account,
                        "state": state,
                        # The account's cell: only what a client is signed in as now.
                        "account_shown": shown,
                        "account_said": said,
                        "account_title": title,
                        # What the dot shows, and what it says when hovered over.
                        "grant_dot": grant_dot,
                        "grant_title": grant_title,
                        # The sentence the table shows for it. It carries the idle clock,
                        # so the page refreshes it with the other clocks (`_DASHBOARD_JS`).
                        "state_text": state_text,
                        "idle_left": idle_left,
                        "absolute_left": absolute_left,
                        "left": (
                            f"ends in {_span(absolute_left)}" if absolute_left is not None else ""
                        ),
                        "request_id": pending.request_id if pending is not None else None,
                        "grant": _grant_text(grant_left, client.expires_at),
                        "grant_soon": grant_left is not None and grant_left <= GRANT_WARN_SECONDS,
                    }
                )
        # The page has one list per NAS, so the rows come in that order; the sort is
        # stable, which keeps the clients in the policy's order within each.
        order = list(labels)
        return sorted(rows, key=lambda row: order.index(row["nas"]))

    def _devices_shown(self, rows: Sequence[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
        """For each NAS, by id: what its tab says, the accounts to choose from there, and
        whether a client there is waiting for a sign-in."""
        return {
            nas: {
                "name": label,
                "accounts": self.login.accounts_on(nas),
                "waiting": any(r["nas"] == nas and r["state"] == "waiting" for r in rows),
            }
            for nas, label in self.runtime.nas_labels().items()
        }

    @staticmethod
    def _signature(rows: Sequence[Dict[str, Any]]) -> str:
        """What the dashboard shows apart from its running clocks: when this changes,
        the page reloads."""
        return ";".join(f"{r['client']}|{r['nas']}|{r['state']}" for r in rows)

    @staticmethod
    def _client_address(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    def _origin_ok(self, request: Request) -> bool:
        return origin_allowed(request.headers.get("origin"), self.allowed_origins)

    async def _form(self, request: Request) -> Optional[Dict[str, str]]:
        """The urlencoded body as a dict, or None if it is too large or not valid.
        Read as bytes with a size limit; never logged."""
        body = bytearray()
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_FORM_BYTES:
                return None
        try:
            parsed = urllib.parse.parse_qs(
                body.decode("utf-8"), keep_blank_values=True, strict_parsing=False
            )
        except (UnicodeDecodeError, ValueError):
            return None
        finally:
            body.clear()
        return {key: values[-1] for key, values in parsed.items()}

    async def _json(self, request: Request) -> Optional[Dict[str, Any]]:
        body = bytearray()
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_JSON_BYTES:
                return None
        try:
            data = json.loads(bytes(body) or b"{}")
        except ValueError:
            return None
        return data if isinstance(data, dict) else None

    def _authorize(self, request: Request) -> Tuple[Optional[OwnerSession], Optional[Response]]:
        """The owner session for a state-changing request, or the refusal: the
        wrong Origin is 403 and no owner session is 401. Decided before the body
        is read, so an unauthenticated request costs nothing to refuse."""
        if not self._origin_ok(request):
            return None, PlainTextResponse("Forbidden", status_code=403)
        session = self._owner(request)
        if session is None:
            return None, PlainTextResponse("Sign in first", status_code=401)
        return session, None

    async def _authorized_form(
        self, request: Request
    ) -> Tuple[Optional[OwnerSession], Optional[Dict[str, str]], Optional[Response]]:
        """Origin, then owner session, then the body (bounded), then the CSRF
        token, in that order. Returns the session and the form, or the refusal."""
        session, refusal = self._authorize(request)
        if refusal is not None:
            return None, None, refusal
        form = await self._form(request)
        if form is None:
            return None, None, PlainTextResponse("Bad request", status_code=400)
        if not constant_time_equal(form.get("csrf", ""), session.csrf_token):
            return None, None, PlainTextResponse("Forbidden", status_code=403)
        return session, form, None

    async def _authorized_json(
        self, request: Request
    ) -> Tuple[Optional[OwnerSession], Optional[Dict[str, Any]], Optional[Response]]:
        """As `_authorized_form`, for a JSON body: Origin, then the owner session, then
        the bounded body, then the CSRF token carried in it as `csrf`."""
        session, refusal = self._authorize(request)
        if refusal is not None:
            return None, None, refusal
        data = await self._json(request)
        if data is None:
            return None, None, JSONResponse({"ok": False, "code": "bad_request"}, status_code=400)
        csrf_value = data.get("csrf")
        if not isinstance(csrf_value, str) or not constant_time_equal(
            csrf_value, session.csrf_token
        ):
            return None, None, PlainTextResponse("Forbidden", status_code=403)
        return session, data, None

    def _require_owner(self, request: Request) -> Tuple[Optional[OwnerSession], Optional[Response]]:
        session = self._owner(request)
        if session is None:
            return None, RedirectResponse("/", status_code=303)
        return session, None

    def _set_session_cookie(self, response: Response, token: str) -> None:
        response.set_cookie(
            self.cookie_name,
            token,
            httponly=True,
            secure=self.secure_cookies,
            samesite="strict",
            path="/",
            # Fixed when the cookie is issued: if the owner later changes the limit in
            # Settings, a cookie already in the browser keeps the old lifetime. Harmless,
            # because the server's own check (`OwnerSessions`) is the one that decides.
            max_age=int(self.sessions.absolute_seconds),
        )

    # -- pages ---------------------------------------------------------------

    async def home(self, request: Request) -> Response:
        session = self._owner(request)
        if session is None:
            if not self.owner.has_owner():
                return _page(
                    "No owner enrolled",
                    _notice(
                        "Nobody can sign in yet. On the broker host, run the enroll command, then open /enroll here."
                    )
                    + '<p><a href="/enroll">Enroll a passkey</a></p>',
                    bare=True,
                )
            # The app reads this title to know the passkey is still to be given.
            return _page(
                "Sign in",
                '<button id="signin" class="primary" type="button">Sign in with passkey</button>'
                '<p id="msg" class="note error" role="status" hidden></p>',
                bare=True,
            )

        snapshot = self._snapshot()
        progress = request.query_params.get("m") == "progress"
        running = progress and any(
            self.runtime.sessions.attempt_running(client.name, nas)
            for client in self.runtime.policy.clients.values()
            for nas in client.nas
        )
        # "In progress" is only worth saying while one is: afterwards the table itself
        # shows the result, and a notice asked for by hand has nothing to report.
        notice = (
            None if progress and not running else _NOTICES.get(request.query_params.get("m", ""))
        )
        devices = self._devices_shown(snapshot)
        lists: Dict[str, List[str]] = {nas: [] for nas in devices}
        for entry in snapshot:
            client = self.runtime.policy.clients[entry["client"]]
            name, nas_id = html.escape(entry["client"]), html.escape(entry["nas"])
            account, on = html.escape(entry["account"]), entry["state"] == "connected"
            box = (
                f'<input type="checkbox" class="pair" data-client="{name}" data-nas="{nas_id}" '
                f'data-state="{html.escape(entry["state"])}" data-account="{account}" '
                f'aria-label="Select {name}">'
            )
            lists[entry["nas"]].append(
                f'<tr data-client="{name}" data-nas="{nas_id}"><td class="sel">{box}</td>'
                f'<th scope="row" class="name">{name}</th>'
                f'<td class="c account"><span class="{"on" if on else "muted"}" '
                f'title="{html.escape(entry["account_title"])}" '
                f'aria-label="{html.escape(entry["account_said"])}">'
                f'{html.escape(entry["account_shown"])}</span></td>'
                f"<td>{_folder_cards(client_folders(client, entry['nas']))}</td>"
                f'<td class="c">{_dot("expiry", entry["grant_dot"], entry["grant_title"])}</td></tr>'
            )
        tabs, panels = [], []
        for number, (nas, device) in enumerate(devices.items()):
            nas_id, label = html.escape(nas), html.escape(device["name"])
            shown = number == 0
            tabs.append(
                f'<button type="button" role="tab" id="tab-{nas_id}" aria-controls="list-{nas_id}" '
                f'aria-selected="{"true" if shown else "false"}" tabindex="{0 if shown else -1}" '
                f'data-nas="{nas_id}"{" class=waiting" if device["waiting"] else ""}>{label}</button>'
            )
            table = (
                '<div class="scroll"><table class="clients"><thead><tr><th scope="col" class="sel">'
                '<input type="checkbox" class="all" aria-label="Select all"></th>'
                '<th scope="col">Client</th><th scope="col" class="c">NAS account</th>'
                '<th scope="col" class="wide">Folders</th>'
                '<th scope="col" class="c">Expiry date</th>'
                f"</tr></thead><tbody>{''.join(lists[nas])}</tbody></table></div>"
                if lists[nas]
                else '<p class="muted">No client uses this device yet. Give one a folder on it '
                "in Settings.</p>"
            )
            panels.append(
                f'<div role="tabpanel" id="list-{nas_id}" aria-labelledby="tab-{nas_id}" '
                f'data-nas-name="{label}" '
                f'data-accounts="{html.escape(json.dumps(device["accounts"]))}"'
                f"{'' if shown else ' hidden'}>{table}</div>"
            )
        # A browser has no app around it, so it keeps a way to end the owner's session.
        end_session = (
            ""
            if _embedded.get()
            else f'<form method="post" action="/logout" class="inline">{_hidden(session.csrf_token)}'
            '<button type="submit">End this session</button></form>'
        )
        body = (
            (_notice(notice) if notice else "")
            + '<div id="clients"><div id="requests" role="status"></div>'
            f'<div id="rows" data-signature="{html.escape(self._signature(snapshot))}">'
            f'<div class="tabs" role="tablist" aria-label="Synology devices">{"".join(tabs)}</div>'
            + "".join(panels)
            + '</div><div class="bar"><button id="go" type="button" class="primary" disabled>Sign in'
            '</button><button id="drop" type="button" disabled>Disconnect</button></div>'
            '<p id="msg" class="note" role="alert" hidden></p></div>'
            '<dialog id="signin-window" aria-labelledby="signin-title">'
            '<form method="post" action="/login-all" autocomplete="off">'
            + _hidden(session.csrf_token)
            + '<div class="top"><h2 id="signin-title">Sign in</h2>'
            f'<button type="button" class="icon closes" aria-label="Close">{_CROSS_ICON}</button></div>'
            '<div class="in"><ol id="steps" class="steps" aria-label="Clients to sign in" hidden></ol>'
            '<div id="one" class="one"><span class="muted">Client</span><b></b></div>'
            + _login_fields()
            + '<p id="signin-msg" class="note" role="alert" hidden></p>'
            '<div class="bar"><button type="button" class="closes">Cancel</button>'
            '<button id="signin-go" type="submit" class="primary">Sign in</button></div>'
            "</div></form></dialog>" + (f"<p>{end_session}</p>" if end_session else "")
        )
        # After a duplicate submission, look again in a moment for as long as the first
        # one is running; the table says Connected once it has finished, and then the
        # refreshing stops because there is nothing left to wait for.
        return _page(
            "Clients",
            body,
            scripts=("tabs.js", "account.js", "login_all.js", "dashboard.js"),
            nav=True,
            refresh_to="/?m=progress" if running else None,
        )

    async def login_page(self, request: Request) -> Response:
        session, refusal = self._require_owner(request)
        if refusal:
            return refusal
        return self._render_login(request.path_params["request_id"], session, message=None)

    def _render_login(
        self,
        request_id: str,
        session: OwnerSession,
        message: Optional[Tuple[str, bool]],
        status: int = 200,
        chosen: str = "",
    ) -> Response:
        pending = self.runtime.sessions.find_pending(request_id)
        if pending is None:
            return _page(
                "Request expired",
                _notice(_NOTICES["expired"], True) + '<p><a href="/">Back</a></p>',
                404,
            )
        client = self.runtime.policy.clients[pending.owner]
        accounts = self.login.accounts_on(pending.nas)
        account = chosen or self.login.account_for(client.name, pending.nas)
        if account and account not in accounts:
            accounts = [*accounts, account]
        facts = (
            '<dl class="facts">'
            f"<dt>Device</dt><dd>{html.escape(self.runtime.nas_label(pending.nas))}</dd>"
            f"<dt>Client</dt><dd>{html.escape(client.name)}</dd>"
            f"<dt>Folders</dt><dd>{_folder_cards(client_folders(client, pending.nas))}</dd>"
            "</dl>"
        )
        form = (
            f'<form id="login" class="narrow" method="post" action="/login/{html.escape(request_id)}" '
            f'autocomplete="off">{_hidden(session.csrf_token)}{_login_fields(accounts, account)}'
            '<div class="bar"><button type="submit" class="primary">Sign in</button></div></form>'
            '<p><a href="/">Cancel</a></p>'
        )
        note = _notice(message[0], message[1]) if message else ""
        return _page("Sign in to the NAS", note + facts + form, status, scripts=("account.js",))

    # -- actions -------------------------------------------------------------

    async def login_submit(self, request: Request) -> Response:
        session, form, refusal = await self._authorized_form(request)
        if refusal is not None:
            return refusal
        request_id = request.path_params["request_id"]
        pending = self.runtime.sessions.find_pending(request_id)
        if pending is None:
            return RedirectResponse("/?m=expired", status_code=303)

        account = clean_account(form.get("username")) or clean_account(form.get("account"))
        if "account" in form and not account:
            return self._render_login(
                request_id, session, ("Enter the NAS account name.", True), status=200
            )
        outcome = await self.login.attempt(
            pending, password=form.get("password", ""), otp=form.get("otp"), username=account
        )
        form.clear()
        self._note_sign_in(pending.owner, pending.nas, account, outcome)
        if outcome.ok:
            return RedirectResponse("/?m=connected", status_code=303)
        if outcome.code == "request_withdrawn":
            # Cancelled, expired or disconnected while the worker ran: the page for
            # that request is gone, so go back to the start.
            return RedirectResponse("/?m=withdrawn", status_code=303)
        if outcome.code == "in_progress":
            # A second submission (a double click, or a password manager that submits
            # as well) while the first is running. A browser shows the answer to the
            # last submission, so re-showing the form here made a sign-in that had
            # worked look as though nothing happened. Show the table instead.
            return RedirectResponse("/?m=progress", status_code=303)
        status = {"locked": 429}.get(outcome.code, 200)
        return self._render_login(request_id, session, (outcome.message, True), status, account)

    def _note_sign_in(self, client: str, nas: str, account: str, outcome: LoginOutcome) -> None:
        """Add a sign-in, or why there was none, to the owner's log."""
        label = self.runtime.nas_label(nas)
        if outcome.ok:
            account = account or self.login.account_for(client, nas)
            activity.record(OWNER, f"Signed {client} in to {label} as {account}")
        elif outcome.code == "request_withdrawn":
            activity.record(OWNER, f"Cancelled signing {client} in to {label}")
        elif outcome.code != "in_progress":  # that one gets a line when it ends
            text = f"Signing {client} in to {label} did not work: {outcome.message}"
            detail = f"sign-in code: {outcome.code}"
            activity.record(OWNER, text, detail=detail, problem=True)

    async def _pair_action(self, request: Request, action: str) -> Response:
        _, form, refusal = await self._authorized_form(request)
        if refusal is not None:
            return refusal
        client_name, nas = form.get("client", ""), form.get("nas", "")
        client = self.runtime.policy.clients.get(client_name)
        if client is None or nas not in client.nas:
            return PlainTextResponse("Not found", status_code=404)
        label = self.runtime.nas_label(nas)
        if action == "new":
            pending = self.runtime.sessions.begin_pending(client_name, nas)
            return RedirectResponse(f"/login/{pending.request_id}", status_code=303)
        if action == "cancel":
            if self.runtime.sessions.cancel_pending(client_name, nas):
                activity.record(OWNER, f"Cancelled the request to sign {client_name} in to {label}")
            return RedirectResponse("/?m=cancelled", status_code=303)
        if self.runtime.revoke(client_name, nas):
            activity.record(OWNER, f"Disconnected {client_name} from {label}")
        return RedirectResponse("/?m=disconnected", status_code=303)

    async def pending_new(self, request: Request) -> Response:
        return await self._pair_action(request, "new")

    async def pending_cancel(self, request: Request) -> Response:
        return await self._pair_action(request, "cancel")

    async def disconnect(self, request: Request) -> Response:
        return await self._pair_action(request, "disconnect")

    async def logout(self, request: Request) -> Response:
        _, _, refusal = await self._authorized_form(request)
        if refusal is not None:
            return refusal
        self.sessions.end(request.cookies.get(self.cookie_name))
        activity.record(OWNER, "Signed out of this app")
        response = RedirectResponse("/", status_code=303)
        response.delete_cookie(
            self.cookie_name, path="/", secure=self.secure_cookies, httponly=True, samesite="strict"
        )
        return response

    async def disconnect_all(self, request: Request) -> Response:
        _, _, refusal = await self._authorized_form(request)
        if refusal is not None:
            return refusal
        for name in list(self.runtime.policy.clients):
            self.runtime.revoke(name)
        activity.record(OWNER, "Disconnected every client")
        return RedirectResponse("/?m=all_disconnected", status_code=303)

    # -- status, for the page and for the desktop app ------------------------

    async def attention(self, request: Request) -> Response:
        """Counts, and nothing else, for a tray icon to turn into a notification: how
        many sign-ins are waiting, how many sessions are live, how many of those reach
        their absolute deadline soon, and how many client grants have ended or end
        within two weeks. It needs no owner session, so it still answers after the
        owner has been signed out, and for that reason it names no client, NAS or
        session and says nothing a stranger on this machine could use.

        It also finishes off sessions that already reached a deadline (each once: logged,
        and logged out on the NAS). Asking cannot end a session that still has time left."""
        # The app asks every few seconds, so this happens when the deadline is reached and
        # not at the client's next call.
        self.runtime.reap_expired()
        counts = self.runtime.sessions.counts(ENDING_SOON_SECONDS)
        now = self._wall_clock()
        counts["grants_ending_soon"] = sum(
            1
            for client in self.runtime.policy.clients.values()
            if client.expires_at is not None and client.expires_at - now <= GRANT_WARN_SECONDS
        )
        return JSONResponse(counts)

    async def api_state(self, request: Request) -> Response:
        # Not touching the owner session: a window left open must not keep it alive.
        if self._owner(request, touch=False) is None:
            return PlainTextResponse("Sign in first", status_code=401)
        rows = self._snapshot()
        return JSONResponse(
            {
                "rows": rows,
                "nas": self._devices_shown(rows),
                "signature": self._signature(rows),
            }
        )

    async def log_page(self, request: Request) -> Response:
        _, refusal = self._require_owner(request)
        if refusal:
            return refusal
        if self.log_buffer is None:
            return _page("Log", _notice("This broker keeps no log to show here."), nav=True)
        body = (
            '<div id="log" class="log" tabindex="0"><table><thead><tr><th scope="col">Time</th>'
            '<th scope="col">Who</th><th scope="col">What happened</th></tr></thead>'
            "<tbody></tbody></table></div>"
        )
        tick = (
            '<label class="check"><input id="technical" type="checkbox" autocomplete="off">'
            "Show technical lines</label>"
        )
        return _page("Log", body, scripts=("log.js",), nav=True, aside=tick)

    async def api_log(self, request: Request) -> Response:
        if self._owner(request, touch=False) is None:
            return PlainTextResponse("Sign in first", status_code=401)
        if self.log_buffer is None:
            # Signed in, but there is no log to show: not a sign-in problem, so not 401
            # (the page's script sends a 401 back to the sign-in page).
            return PlainTextResponse("This broker keeps no log", status_code=404)
        after = request.query_params.get("after", "")
        known = int(after) if re.fullmatch(r"[0-9]{1,15}", after) else 0
        return JSONResponse({"entries": self.log_buffer.entries(known)})

    # -- sign in several clients at once -------------------------------------

    async def login_all_page(self, request: Request) -> Response:
        """Signing in several clients at once is the Clients page now: this address is
        kept so an old link or bookmark still ends up there."""
        return RedirectResponse("/", status_code=303)

    async def login_all_fallback(self, request: Request) -> Response:
        """The form was posted without the page's script. The body is never read, so
        no password is kept, logged or echoed."""
        return PlainTextResponse(
            "This page needs JavaScript to sign in several clients. Use the dashboard's "
            "Sign in button for one at a time.",
            status_code=400,
        )

    async def login_all_step(self, request: Request) -> Response:
        """One client and NAS of a sign-in-all run. The password arrives in the JSON
        body and is handed straight to the login service. The request's own copy is
        cleared afterwards; Python gives no way to wipe the string itself, which goes when
        the local variable does, as this function returns. Outcomes are the login
        service's stable codes and fixed sentences.

        Every call counts against a per-address limit, as the settings calls do, on top of
        the login service's own lockout after repeated wrong answers: a run signs a handful
        of clients in, so the limit is far above what a person needs."""
        _, data, refusal = await self._authorized_json(request)
        if refusal is not None:
            return refusal
        throttle = f"login-all:{self._client_address(request)}"
        if not self.begin_limiter.allow(throttle):
            return JSONResponse(
                {
                    "ok": False,
                    "code": "rate_limited",
                    "message": "Too many sign-in attempts at once. Wait a minute and try again.",
                },
                status_code=429,
            )
        self.begin_limiter.record(throttle)
        client_name, nas = data.get("client"), data.get("nas")
        password, otp, username = data.get("password"), data.get("otp"), data.get("username")
        if (
            not isinstance(client_name, str)
            or not isinstance(nas, str)
            or not isinstance(password, str)
            or not password
        ):
            return JSONResponse({"ok": False, "code": "bad_request"}, status_code=400)
        client = self.runtime.policy.clients.get(client_name)
        if client is None or nas not in client.nas:
            return JSONResponse({"ok": False, "code": "not_found"}, status_code=404)
        pending = self.runtime.sessions.begin_pending(client_name, nas)
        outcome = await self.login.attempt(
            pending,
            password=password,
            otp=otp if isinstance(otp, str) else None,
            username=username if isinstance(username, str) else None,
        )
        data.clear()
        account = clean_account(username) if isinstance(username, str) else ""
        self._note_sign_in(client_name, nas, account, outcome)
        status = {"locked": 429, "in_progress": 409}.get(outcome.code, 200)
        return JSONResponse(
            {"ok": outcome.ok, "code": outcome.code, "message": outcome.message}, status_code=status
        )

    # -- settings ------------------------------------------------------------

    async def settings_page(self, request: Request) -> Response:
        session, refusal = self._require_owner(request)
        if refusal:
            return refusal
        if self.settings is None:
            return _page(
                "Settings",
                _notice("This broker has no settings that can be changed here.")
                + self._passkeys_section(session),
                scripts=("passkeys.js",),
                nav=True,
            )
        view = self.settings.view()

        def number(
            label: str, field: str, step: str, value: float, nas: str = "", tip: str = ""
        ) -> str:
            id_ = html.escape(f"{field}-{nas}" if nas else field)
            title = f'<label for="{id_}">{html.escape(label)}</label>'
            return (
                f"{_titled(id_, label, tip) if tip else title}"
                f'<input id="{id_}" type="number" min="0" step="{step}" '
                f'data-field="{field}" value="{_number_text(value)}">'
            )

        def nas_card(nas: str, about: Dict[str, Any]) -> str:
            """One NAS's session times. How long a session may be unused is the NAS's own
            Logout timer as read at the last sign-in: empty before there was one, and set
            in DSM only."""
            name, minutes = about["label"], about["logout_minutes"]
            tip = f"This fills in once a client has signed in to the {name}."
            if minutes is not None:
                tip = (
                    f"To change this value please go on the {name}, open the Control Panel > "
                    "Security and change the value of the Logout timer."
                )
            alias = html.escape(nas)
            return (
                f'<details class="client" data-nas="{alias}" open>'
                f'<summary>{html.escape(name)}</summary><div class="body">'
                + _titled(f"logout-{alias}", "End when unused for (minutes)", tip)
                + f'<input id="logout-{alias}" type="number" '
                f'value="{"" if minutes is None else minutes}" disabled>'
                + number("End after (hours)", "absolute_hours", "0.5", about["absolute_hours"], nas)
                + number(
                    "Keep sign-in request banner for (minutes)",
                    "pending_minutes",
                    "1",
                    about["pending_minutes"],
                    nas,
                    "The banner shows as soon as a client needs you. If you do not sign in within "
                    "this time it goes away, and it comes back when the client tries again.",
                )
                + "</div></details>"
            )

        note = (
            ""
            if self.settings.writable()
            else _notice(
                "The policy file is read-only here, so changes cannot be saved from this page.",
                True,
            )
        )
        security = (
            f'<form id="settings" class="narrow" method="post" action="/settings">'
            f"{_hidden(session.csrf_token)}<h2>This app</h2>"
            + number(
                "Sign out when unused for (minutes)",
                "owner_idle_minutes",
                "1",
                view["owner_idle_minutes"],
            )
            + number(
                "Sign out after (hours)",
                "owner_absolute_hours",
                "0.5",
                view["owner_absolute_hours"],
            )
            + "<h2>NAS sessions</h2>"
            + "".join(nas_card(nas, about) for nas, about in view["nas_sessions"].items())
            + '<div class="bar"><button id="save" type="submit" class="primary">Save</button></div>'
            '<div id="msg" class="note" role="status" hidden></div></form>'
            + self._passkeys_section(session)
        )
        tabs, panels = [], []
        for name, title, content in (
            ("devices", "Devices", self._devices_section(session, view)),
            ("security", "Security", security),
        ):
            shown = not tabs
            tabs.append(
                f'<button type="button" role="tab" id="tab-{name}" aria-controls="panel-{name}" '
                f'aria-selected="{"true" if shown else "false"}" tabindex="{0 if shown else -1}">'
                f"{title}</button>"
            )
            panels.append(
                f'<div role="tabpanel" id="panel-{name}" aria-labelledby="tab-{name}"'
                f"{'' if shown else ' hidden'}>{content}</div>"
            )
        return _page(
            "Settings",
            f'{note}<div id="settings-tabs" class="tabs" role="tablist" aria-label="Settings">'
            f"{''.join(tabs)}</div>{''.join(panels)}",
            scripts=("tabs.js", "settings.js", "devices.js", "passkeys.js"),
            nav=True,
        )

    def _devices_section(self, session: OwnerSession, settings: Mapping[str, Any]) -> str:
        """A card for each NAS in use, with what can be changed about it and what each
        client may do there, and the form that adds one. `settings` is what
        `SettingsService.view` gives."""
        clients, categories = settings["clients"], settings["categories"]
        if self.devices is not None:
            view = self.devices.view()
        else:  # only the clients' part can be changed then
            names = self.runtime.nas_labels().items()
            view = {"devices": [{"nas": n, "label": t} for n, t in names], "writable": False}
        off = "" if view["writable"] else " disabled"

        def fields(key: str, device: Dict[str, Any]) -> str:
            def field(kind: str, label: str, value: Any, extra: str) -> str:
                return (
                    f'<div{" class=port" if kind == "port" else ""}>'
                    f'<label for="device-{key}-{kind}">{label}</label>'
                    f'<input id="device-{key}-{kind}" data-kind="{kind}" '
                    f'type="{"number" if kind == "port" else "text"}" '
                    f'value="{html.escape(str(value))}" autocomplete="off" {extra}{off}></div>'
                )

            name = f'placeholder="{UNNAMED}" maxlength="{MAX_NAME_LENGTH}"'
            return (
                '<div class="row">'
                + field("name", "Name", device.get("name", ""), name)
                + field("host", "Address", device.get("host", ""), 'spellcheck="false" required')
                + field("port", "Port", device.get("port", 5001), 'min="1" max="65535" required')
                + "</div>"
            )

        def card(nas: str, title: str, inside: str, buttons: str, opened: bool) -> str:
            return (
                f'<details class="client"{" open" if opened else ""}><summary>{title}</summary>'
                f'<form class="device body" method="post" action="/settings" data-nas="{nas}">'
                f'{inside}<div class="bar">{buttons}</div>'
                '<div class="note" role="status" hidden></div></form></details>'
            )

        def access(client: Dict[str, Any], nas: str) -> str:
            name = html.escape(client["name"])
            there = next(entry for entry in client["nas"] if entry["alias"] == nas)
            return (
                f'<details class="client" data-client="{name}"><summary>{name}</summary>'
                f"{_permissions(there, categories)}</details>"
            )

        cards = []
        for device in view["devices"]:
            nas = html.escape(device["nas"])
            called = f'<span data-name-of="{nas}">{html.escape(device["label"])}</span>'
            inside = fields(nas, device) if self.devices is not None else ""
            inside += f"<h2>Clients on {called}</h2>"
            inside += "".join(access(client, device["nas"]) for client in clients)
            buttons = '<button type="submit" class="primary">Save</button>'
            if self.devices is not None:
                buttons += f'<button type="button" data-action="certificate"{off}>Check certificate</button>'
            if len(view["devices"]) > 1 and self.devices is not None:
                buttons += f'<button type="button" data-action="remove"{off}>Remove device</button>'
            cards.append(card(nas, called, inside, buttons, not cards))
        note = ""
        if self.devices is not None:
            add = (
                f'<button type="submit" class="primary"{off}>Add</button>'
                f'<button id="device-find" type="button"{off}>Find on my network</button>'
            )
            cards.append(card("", "Add a device", fields("new", {}), add, False))
            if not view["writable"] and self.settings is not None and self.settings.writable():
                note = _notice(
                    "settings.json is read-only here, so a device's name and address cannot be "
                    "changed. What its clients may do can."
                )
        return (
            f'<div id="devices" class="wide" data-csrf="{html.escape(session.csrf_token)}">'
            f"{note}{''.join(cards)}</div>"
        )

    def _passkeys_section(self, session: OwnerSession) -> str:
        """The passkeys that sign in to this page, and the form that adds one."""
        items = "".join(
            f"<li>{html.escape(label)}"
            + (f" (added {html.escape(created)})" if created else "")
            + "</li>"
            for label, created in self.owner.passkeys()
        )
        return (
            '<div class="narrow"><h2>Passkeys</h2>'
            f'<ul id="passkey-list" class="keys">{items}</ul>'
            f'<form id="passkeys" method="post" action="/settings">{_hidden(session.csrf_token)}'
            '<label for="passkey-name">Name for a new passkey</label>'
            '<input id="passkey-name" type="text" maxlength="64" value="Windows Hello" '
            'autocomplete="off">'
            '<div class="bar"><button id="add-passkey" type="submit" '
            'title="Adding a passkey makes a one-time code from the broker host that has '
            'not been used yet stop working.">Add a passkey</button></div></form>'
            '<div id="passkey-msg" class="note" role="status" hidden></div></div>'
        )

    async def settings_fallback(self, request: Request) -> Response:
        return PlainTextResponse("This page needs JavaScript to save settings.", status_code=400)

    async def settings_begin(self, request: Request) -> Response:
        return await self._begin_change(request, self.settings, "proposal")

    async def settings_commit(self, request: Request) -> Response:
        reply = await self._commit_change(request, self.settings)
        limits = self.runtime.policy.session
        self.sessions.set_limits(limits.owner_idle_seconds, limits.owner_absolute_seconds)
        return reply

    async def devices_begin(self, request: Request) -> Response:
        return await self._begin_change(request, self.devices, "change")

    async def devices_commit(self, request: Request) -> Response:
        # What the devices are called now, for the page to show without loading again.
        return await self._commit_change(request, self.devices, self.runtime.nas_labels)

    async def devices_find(self, request: Request) -> Response:
        """Look for Synology units on the local network, for the Add form. It changes
        nothing, so it needs the owner's session and no passkey."""
        _, _, refusal = await self._authorized_json(request)
        if refusal is not None:
            return refusal
        if self.devices is None:
            return JSONResponse({"ok": False, "message": "Settings are not available."}, 404)
        throttle = f"find:{self._client_address(request)}"
        if not self.begin_limiter.allow(throttle):
            return JSONResponse({"ok": False, "message": "Too many requests."}, 429)
        self.begin_limiter.record(throttle)
        try:
            found = await asyncio.to_thread(self.devices.find)
        except SettingsError as error:
            return JSONResponse({"ok": False, "message": str(error)}, 409)
        return JSONResponse({"ok": True, "found": found})

    async def _begin_change(
        self, request: Request, service: Union[SettingsService, DeviceService, None], key: str
    ) -> Response:
        """Check a proposed change and, if it changes something, start the passkey
        confirmation for exactly that change. Nothing is written here."""
        _, data, refusal = await self._authorized_json(request)
        if refusal is not None:
            return refusal
        if service is None:
            return JSONResponse({"ok": False, "message": "Settings are not available."}, 404)
        throttle = f"settings:{self._client_address(request)}"
        if not self.begin_limiter.allow(throttle):
            return JSONResponse({"ok": False, "message": "Too many requests."}, 429)
        self.begin_limiter.record(throttle)
        try:
            # In a thread: trying a new device's address can take some seconds.
            prepared = await asyncio.to_thread(service.prepare, data.get(key))
        except SettingsError as error:
            return JSONResponse({"ok": False, "message": str(error)}, 400)
        if not prepared.digest:
            return JSONResponse({"ok": True, "changes": [], "note": prepared.note})
        begun = self.owner.begin_confirmation(prepared.digest)
        if begun is None:
            return JSONResponse({"ok": False, "message": "No passkey is enrolled."}, 409)
        state, options = begun
        return JSONResponse(
            {"ok": True, "changes": prepared.changes, "state": state, "options": options}
        )

    async def _commit_change(
        self,
        request: Request,
        service: Union[SettingsService, DeviceService, None],
        names: Callable[[], Mapping[str, str]] = dict,
    ) -> Response:
        """Apply the change the passkey just confirmed.

        A confirmation that fails counts against the same per-address limit as a failed
        passkey sign-in (`auth_limiter`), on purpose: it is the same proof, and the same
        address trying it."""
        _, data, refusal = await self._authorized_json(request)
        if refusal is not None:
            return refusal
        if service is None:
            return JSONResponse({"ok": False, "message": "Settings are not available."}, 404)
        address = self._client_address(request)
        if not self.auth_limiter.allow(address):
            return JSONResponse({"ok": False, "message": "Too many attempts."}, 429)
        state, credential = data.get("state"), data.get("credential")
        digest = (
            self.owner.finish_confirmation(state, credential)
            if isinstance(state, str) and isinstance(credential, dict)
            else None
        )
        if not digest:
            self.auth_limiter.record(address)
            return JSONResponse({"ok": False, "message": "That passkey was not accepted."}, 401)
        title = service.title_of(digest)
        try:
            changes = await asyncio.to_thread(service.commit, digest)
        except SettingsError as error:
            text = f"A change to the settings was not saved: {error}"
            activity.record(OWNER, text, problem=True)
            return JSONResponse({"ok": False, "message": str(error)}, 409)
        activity.record(OWNER, title, detail="\n".join(changes))
        return JSONResponse({"ok": True, "changes": changes, "names": dict(names())})

    # -- adding a passkey ----------------------------------------------------

    async def passkeys_begin(self, request: Request) -> Response:
        """Start the passkey check that approves adding another passkey. Nothing is
        added here, and the check is good for nothing else."""
        _, _, refusal = await self._authorized_json(request)
        if refusal is not None:
            return refusal
        throttle = f"passkeys:{self._client_address(request)}"
        if not self.begin_limiter.allow(throttle):
            return JSONResponse({"ok": False, "message": "Too many requests."}, 429)
        self.begin_limiter.record(throttle)
        begun = self.owner.begin_confirmation(ADD_PASSKEY_BINDING)
        if begun is None:
            return JSONResponse({"ok": False, "message": "No passkey is enrolled."}, 409)
        state, options = begun
        return JSONResponse({"ok": True, "state": state, "options": options})

    async def passkeys_confirm(self, request: Request) -> Response:
        """Check the passkey that approves the addition and, if it is good and was
        begun for exactly this, hand the browser what it needs to create the new one.

        A check that fails counts against the same per-address limit as a failed
        passkey sign-in (`auth_limiter`), as a failed settings confirmation does."""
        _, data, refusal = await self._authorized_json(request)
        if refusal is not None:
            return refusal
        address = self._client_address(request)
        if not self.auth_limiter.allow(address):
            return JSONResponse({"ok": False, "message": "Too many attempts."}, 429)
        state, credential = data.get("state"), data.get("credential")
        binding = (
            self.owner.finish_confirmation(state, credential)
            if isinstance(state, str) and isinstance(credential, dict)
            else None
        )
        # A confirmation begun for something else (a settings change) proves the owner
        # is here, but not that this is what they approved.
        if binding != ADD_PASSKEY_BINDING:
            self.auth_limiter.record(address)
            return JSONResponse({"ok": False, "message": "That passkey was not accepted."}, 401)
        begun = self.owner.begin_additional_enrollment()
        if begun is None:
            return JSONResponse({"ok": False, "message": "No passkey is enrolled."}, 409)
        new_state, options = begun
        return JSONResponse({"ok": True, "state": new_state, "options": options})

    async def passkeys_finish(self, request: Request) -> Response:
        """Store the passkey the device has just created, if it answers the challenge
        that `passkeys_confirm` handed out.

        There is no limiter here, on purpose. A request gets this far only with the
        owner's session and CSRF token, and does anything only with a `state` that
        `passkeys_confirm` gave out after a good passkey check. That state is single-use
        and short-lived: a request without one costs a dictionary lookup, and one with
        one can be made exactly once. The two steps before this one are the ones that
        are limited (`begin_limiter`, `auth_limiter`)."""
        _, data, refusal = await self._authorized_json(request)
        if refusal is not None:
            return refusal
        state, credential = data.get("state"), data.get("credential")
        label = _passkey_label(data.get("label"))
        if (
            not isinstance(state, str)
            or not isinstance(credential, dict)
            or not self.owner.finish_enrollment(state, credential, label)
        ):
            # Which cause it was is not said (the owner's side answers yes or no, here
            # as everywhere), so the message names the ordinary ones: the challenge ran
            # out of time, or a newer addition (in another tab, say) replaced this one.
            return JSONResponse(
                {
                    "ok": False,
                    "message": (
                        "The new passkey was not added. The request ran out of time, or "
                        "another one was started after it. Press Add a passkey to start again."
                    ),
                },
                400,
            )
        activity.record(OWNER, "Added a passkey", detail=label)
        return JSONResponse({"ok": True, "label": label})

    # -- passkey ceremonies --------------------------------------------------

    async def auth_begin(self, request: Request) -> Response:
        if not self._origin_ok(request):
            return JSONResponse({"ok": False}, status_code=403)
        throttle = f"auth:{self._client_address(request)}"
        if not self.begin_limiter.allow(throttle):
            return JSONResponse({"ok": False}, status_code=429)
        self.begin_limiter.record(throttle)
        begun = self.owner.begin_authentication()
        if begun is None:
            return JSONResponse({"ok": False, "error": "not_enrolled"}, status_code=409)
        state, options = begun
        return JSONResponse({"state": state, "options": options})

    async def auth_finish(self, request: Request) -> Response:
        if not self._origin_ok(request):
            return JSONResponse({"ok": False}, status_code=403)
        address = self._client_address(request)
        if not self.auth_limiter.allow(address):
            return JSONResponse({"ok": False}, status_code=429)
        data = await self._json(request)
        state, credential = (data or {}).get("state"), (data or {}).get("credential")
        if (
            not isinstance(state, str)
            or not isinstance(credential, dict)
            or not self.owner.finish_authentication(state, credential)
        ):
            self.auth_limiter.record(address)
            activity.record(OWNER, "A passkey sign-in to this app was not accepted", problem=True)
            return JSONResponse({"ok": False}, status_code=401)
        self.auth_limiter.reset(address)
        activity.record(OWNER, "Signed in to this app with your passkey")
        token, _ = self.sessions.create()
        response = JSONResponse({"ok": True})
        self._set_session_cookie(response, token)
        return response

    async def enroll_page(self, request: Request) -> Response:
        return _page(
            "Enroll a passkey",
            _notice(
                "Run the enroll command on the broker host, then type the one-time code it prints."
            )
            + '<label for="code">One-time code</label><input id="code" type="text" autocomplete="off">'
            '<p><button id="enroll" type="button">Create passkey</button></p>'
            '<p id="msg" class="note" role="status" hidden></p>',
        )

    async def enroll_begin(self, request: Request) -> Response:
        if not self._origin_ok(request):
            return JSONResponse({"ok": False}, status_code=403)
        address = self._client_address(request)
        if not self.enroll_limiter.allow(address):
            return JSONResponse({"ok": False}, status_code=429)
        throttle = f"enroll:{address}"
        if not self.begin_limiter.allow(throttle):
            return JSONResponse({"ok": False}, status_code=429)
        self.begin_limiter.record(throttle)
        data = await self._json(request)
        code = (data or {}).get("code")
        begun = self.owner.begin_enrollment(code) if isinstance(code, str) and code else None
        if begun is None:
            self.enroll_limiter.record(address)
            return JSONResponse({"ok": False}, status_code=403)
        state, options = begun
        return JSONResponse({"state": state, "options": options})

    async def enroll_finish(self, request: Request) -> Response:
        if not self._origin_ok(request):
            return JSONResponse({"ok": False}, status_code=403)
        data = await self._json(request)
        state, credential = (data or {}).get("state"), (data or {}).get("credential")
        label = (
            (data or {}).get("label") if isinstance((data or {}).get("label"), str) else "passkey"
        )
        if (
            not isinstance(state, str)
            or not isinstance(credential, dict)
            or not self.owner.finish_enrollment(state, credential, label)
        ):
            return JSONResponse({"ok": False}, status_code=403)
        activity.record(OWNER, "Added a passkey with the code from the broker's computer")
        return JSONResponse({"ok": True})

    # -- static --------------------------------------------------------------

    async def css(self, request: Request) -> Response:
        return Response(_CSS, media_type="text/css")

    async def js(self, request: Request) -> Response:
        return Response(_PASSKEY_JS, media_type="text/javascript")

    async def dashboard_js(self, request: Request) -> Response:
        return Response(_DASHBOARD_JS, media_type="text/javascript")

    async def tabs_js(self, request: Request) -> Response:
        return Response(_TABS_JS, media_type="text/javascript")

    async def log_js(self, request: Request) -> Response:
        return Response(_LOG_JS, media_type="text/javascript")

    async def account_js(self, request: Request) -> Response:
        return Response(_ACCOUNT_JS, media_type="text/javascript")

    async def login_all_js(self, request: Request) -> Response:
        return Response(_LOGIN_ALL_JS, media_type="text/javascript")

    async def settings_js(self, request: Request) -> Response:
        return Response(_SETTINGS_JS, media_type="text/javascript")

    async def devices_js(self, request: Request) -> Response:
        return Response(_DEVICES_JS, media_type="text/javascript")

    async def passkeys_js(self, request: Request) -> Response:
        return Response(_PASSKEYS_JS, media_type="text/javascript")

    async def healthz(self, request: Request) -> Response:
        return JSONResponse({"status": "ok", "level": PRIVATE_PAGE_LEVEL})

    def build(self) -> Starlette:
        post = ["POST"]
        return Starlette(
            routes=[
                Route("/", self.home, methods=["GET"]),
                Route("/login/{request_id}", self.login_page, methods=["GET"]),
                Route("/login/{request_id}", self.login_submit, methods=post),
                Route("/pending/new", self.pending_new, methods=post),
                Route("/pending/cancel", self.pending_cancel, methods=post),
                Route("/disconnect", self.disconnect, methods=post),
                Route("/logout", self.logout, methods=post),
                Route("/disconnect-all", self.disconnect_all, methods=post),
                Route("/login-all", self.login_all_page, methods=["GET"]),
                Route("/login-all", self.login_all_fallback, methods=post),
                Route("/api/login-all/step", self.login_all_step, methods=post),
                Route("/api/state", self.api_state, methods=["GET"]),
                Route("/api/log", self.api_log, methods=["GET"]),
                Route("/log", self.log_page, methods=["GET"]),
                Route("/attention", self.attention, methods=["GET"]),
                Route("/settings", self.settings_page, methods=["GET"]),
                Route("/settings", self.settings_fallback, methods=post),
                Route("/api/settings/begin", self.settings_begin, methods=post),
                Route("/api/settings/commit", self.settings_commit, methods=post),
                Route("/api/devices/find", self.devices_find, methods=post),
                Route("/api/devices/begin", self.devices_begin, methods=post),
                Route("/api/devices/commit", self.devices_commit, methods=post),
                Route("/api/passkeys/begin", self.passkeys_begin, methods=post),
                Route("/api/passkeys/confirm", self.passkeys_confirm, methods=post),
                Route("/api/passkeys/finish", self.passkeys_finish, methods=post),
                Route("/auth/begin", self.auth_begin, methods=post),
                Route("/auth/finish", self.auth_finish, methods=post),
                Route("/enroll", self.enroll_page, methods=["GET"]),
                Route("/enroll/begin", self.enroll_begin, methods=post),
                Route("/enroll/finish", self.enroll_finish, methods=post),
                Route("/static/app.css", self.css, methods=["GET"]),
                Route("/static/passkey.js", self.js, methods=["GET"]),
                Route("/static/tabs.js", self.tabs_js, methods=["GET"]),
                Route("/static/dashboard.js", self.dashboard_js, methods=["GET"]),
                Route("/static/log.js", self.log_js, methods=["GET"]),
                Route("/static/account.js", self.account_js, methods=["GET"]),
                Route("/static/login_all.js", self.login_all_js, methods=["GET"]),
                Route("/static/settings.js", self.settings_js, methods=["GET"]),
                Route("/static/devices.js", self.devices_js, methods=["GET"]),
                Route("/static/passkeys.js", self.passkeys_js, methods=["GET"]),
                Route("/healthz", self.healthz, methods=["GET"]),
            ],
            middleware=[
                # Outermost, so that even a refusal for a wrong Host header
                # carries the security headers.
                Middleware(SecurityHeadersMiddleware),
                Middleware(TrustedHostMiddleware, allowed_hosts=self.allowed_hosts),
                Middleware(EmbeddedMiddleware),
            ],
        )


def create_private_app(
    runtime: BrokerRuntime,
    login: LoginService,
    owner: OwnerAuthenticator,
    *,
    allowed_origins: Sequence[str],
    allowed_hosts: Sequence[str],
    **kwargs: Any,
) -> Starlette:
    return PrivateLoginApp(
        runtime,
        login,
        owner,
        allowed_origins=allowed_origins,
        allowed_hosts=allowed_hosts,
        **kwargs,
    ).build()
