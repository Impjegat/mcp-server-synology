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
import logging
import re
import time
import urllib.parse
from typing import Any, Callable, Dict, List, Optional, Protocol, Sequence, Tuple, Union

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

from broker.policy import GRANT_WARN_SECONDS
from broker.runtime import BrokerRuntime
from private_auth.devices import DeviceService
from private_auth.logbuffer import RingLogHandler
from private_auth.login import LoginService
from private_auth.owner import ADD_PASSKEY_BINDING
from private_auth.security import (
    SECURITY_HEADERS,
    OwnerSession,
    OwnerSessions,
    RateLimiter,
    constant_time_equal,
    origin_allowed,
)
from private_auth.settings import SettingsError, SettingsService

logger = logging.getLogger("synology-private-login")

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
PRIVATE_PAGE_LEVEL = 9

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
h2.nas{font-size:1rem;letter-spacing:0;text-transform:none;color:var(--fg);margin:1.4rem 0 .3rem}
h2.nas:first-child{margin-top:0}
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
.bar{display:flex;gap:.5rem;margin-top:1rem}
.row{display:flex;gap:.5rem}
.row select,.row>div:first-child{flex:1}
.row>div.port{width:6.5rem}
.found{display:grid;gap:.4rem;margin-top:.8rem}
.found button{text-align:left}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:.5rem .4rem;border-bottom:1px solid var(--line);vertical-align:middle}
th{font-size:.8rem;color:var(--muted);font-weight:600}
td.num{white-space:nowrap}
td.sel,th.sel{width:2rem;padding-right:0}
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
.note{overflow-wrap:anywhere;margin:1rem 0 0;padding:.55rem .8rem;border:1px solid var(--line);border-radius:6px;background:var(--panel);font-size:.9rem}
.note.error,.error{border-color:var(--bad);color:var(--bad)}
body.bare .note{margin:.6rem 0 0}
details.client{margin:.6rem 0 0;border:1px solid var(--line);border-radius:8px}
details.client>summary{display:flex;align-items:center;gap:.5rem;padding:.55rem .9rem;font-weight:600;cursor:pointer;list-style:none;border-radius:8px}
details.client>summary::-webkit-details-marker{display:none}
details.client>summary::before{content:"";width:.45rem;height:.45rem;border-right:2px solid var(--muted);border-bottom:2px solid var(--muted);transform:rotate(-45deg);transition:transform .15s}
details.client[open]>summary::before{transform:rotate(45deg)}
details.client>summary:hover{background:var(--panel)}
details.client .body{padding:0 1rem 1rem}
ul.keys{list-style:none;margin:.6rem 0 0;padding:0}
ul.keys li{padding:.45rem 0;border-bottom:1px solid var(--line)}
pre.log{margin:0;white-space:pre-wrap;word-break:break-word;font:.8rem/1.5 ui-monospace,Consolas,monospace;background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:.7rem;max-height:75vh;overflow:auto}
"""

# Keeps the Clients table current: the dots for the state and the expiry date and what
# a tick box may do. It asks /api/state without touching the owner session's idle clock,
# so a window left open cannot keep the owner signed in. A row that appeared or went
# away reloads the page; anything else is changed in place, so a password being typed
# and the ticks are never lost.
_DASHBOARD_JS = """
(function(){
  const table = document.getElementById('rows');
  if(!table) return;
  let busy = false;
  function paint(tr, row){
    const state = tr.querySelector('.sdot.state'), expiry = tr.querySelector('.sdot.expiry');
    const box = tr.querySelector('input.pair');
    if(state){
      state.className = 'sdot state ' + row.state_dot;
      state.title = row.state_title; state.setAttribute('aria-label', row.state_title);
    }
    if(expiry){
      expiry.className = 'sdot expiry ' + row.grant_dot;
      expiry.title = row.grant_title; expiry.setAttribute('aria-label', row.grant_title);
    }
    if(box){box.dataset.state = row.state;}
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
        shown[i].dataset.client === row.client && shown[i].dataset.nas === row.nas);
      if(!same){location.reload();return;}
      data.rows.forEach((row, i) => paint(shown[i], row));
      // The model is read just after the first sign-in, so the name can change here.
      table.querySelectorAll('h2[data-nas]').forEach(h => {
        const nas = data.nas[h.dataset.nas];
        if(!nas) return;
        h.textContent = nas.heading;
        table.querySelectorAll('input.pair').forEach(box => {
          if(box.dataset.nas === h.dataset.nas){
            box.dataset.nasName = nas.name;
            box.setAttribute('aria-label', 'Select ' + box.dataset.client + ' on ' + nas.name);
          }
        });
      });
      table.dataset.signature = data.signature;
      const form = table.closest('form');
      if(form){form.dispatchEvent(new Event('change',{bubbles:true}));}
    }catch(e){}finally{busy=false;}
  }
  document.addEventListener('clients:refresh', () => tick(true));
  setInterval(tick, 5000);
})();
"""

_LOG_JS = """
(function(){
  const box = document.getElementById('log');
  if(!box) return;
  async function tick(){
    if(document.hidden) return;
    try{
      const r = await fetch('/api/log',{credentials:'same-origin',cache:'no-store'});
      if(r.status===401){location.href='/?m=ended';return;}
      if(!r.ok) return;
      const data = await r.json();
      const atEnd = box.scrollTop + box.clientHeight >= box.scrollHeight - 20;
      box.textContent = data.lines.join('\\n');
      if(atEnd) box.scrollTop = box.scrollHeight;
    }catch(e){}
  }
  box.scrollTop = box.scrollHeight;
  setInterval(tick, 3000);
})();
"""

# The Clients table's form. Tick some clients or all of them, type the NAS password
# once, and it signs in every ticked client that is not connected, one pair at a time,
# or disconnects the ticked ones that are. The password lives only in the page's field:
# it is sent with each step, never stored, and the field is cleared as soon as the run
# ends, wrongly or not. It stops at the first failure, so a typo costs one attempt on
# one pair and not one on every pair.
_LOGIN_ALL_JS = """
(function(){
  const form = document.getElementById('clients');
  if(!form) return;
  const msg = document.getElementById('msg');
  const go = document.getElementById('go');
  const drop = document.getElementById('drop');
  const alls = Array.from(form.querySelectorAll('input.all'));
  const csrf = form.elements.csrf.value;
  let running = false;
  const boxes = (within) => Array.from((within || form).querySelectorAll('input.pair'));
  function say(text, bad){msg.textContent = text; msg.className = 'note' + (bad ? ' error' : ''); msg.hidden = false;}
  function sync(){
    const on = boxes().filter(box => box.checked);
    // One box in the heading of each NAS's list, for that list.
    alls.forEach(all => {
      const list = boxes(all.closest('table')), ticked = list.filter(box => box.checked);
      all.checked = ticked.length > 0 && ticked.length === list.length;
      all.indeterminate = ticked.length > 0 && ticked.length < list.length;
    });
    go.disabled = running || !on.some(box => box.dataset.state !== 'connected');
    drop.disabled = running || !on.some(box => box.dataset.state !== 'not connected');
  }
  form.addEventListener('change', (event)=>{
    const all = event.target;
    if(alls.includes(all)){boxes(all.closest('table')).forEach(box => {box.checked = all.checked;});}
    sync();
  });
  sync();
  form.addEventListener('submit', async (event)=>{
    event.preventDefault();
    const password = form.elements.password, otp = form.elements.otp, user = form.elements.username;
    const todo = boxes().filter(box => box.checked && box.dataset.state !== 'connected');
    if(!todo.length) return;
    if(!password.value){say('Enter the NAS password.', true); password.focus(); return;}
    running = true; sync();
    try{
      for(const box of todo){
        const label = box.dataset.client + ' on ' + box.dataset.nasName;
        say('Signing in ' + label + '...', false);
        let response, answer = {};
        try{
          response = await fetch('/api/login-all/step',{
            method:'POST', headers:{'Content-Type':'application/json'}, credentials:'same-origin',
            body: JSON.stringify({csrf:csrf, client:box.dataset.client, nas:box.dataset.nas,
              password:password.value, otp:otp.value, username:user ? user.value : ''})});
          answer = await response.json().catch(()=>({}));
        }catch(error){say('The broker could not be reached.', true); return;}
        if(response.status===401 || (response.status===403 && !answer.code)){
          say('Your passkey sign-in has ended. Reload this page and sign in again.', true); return;
        }
        if(answer.ok){
          box.checked = false; box.dataset.state = 'connected';
          continue;
        }
        const code = answer.code, text = answer.message || 'The sign-in did not complete.';
        if(code==='403' || code==='404'){
          otp.value = ''; otp.focus();
          say(label + ': ' + text + ' Enter a code, then press the button again to carry on with the rest.', true);
        }else if(code==='400'){
          password.value = ''; otp.value = ''; password.focus();
          say(label + ': ' + text + ' Nothing else was tried. Retype the password and press the button again.', true);
        }else{
          say(label + ': ' + text, true);
        }
        return;
      }
      password.value = ''; otp.value = '';
      msg.hidden = true;
    }finally{
      running = false; sync();
      document.dispatchEvent(new Event('clients:refresh'));
    }
  });
  drop.addEventListener('click', async ()=>{
    const todo = boxes().filter(box => box.checked && box.dataset.state !== 'not connected');
    if(!todo.length) return;
    running = true; sync();
    try{
      for(const box of todo){
        const path = box.dataset.state === 'connected' ? '/disconnect' : '/pending/cancel';
        const body = new URLSearchParams({csrf:csrf, client:box.dataset.client, nas:box.dataset.nas});
        const r = await fetch(path,{method:'POST', credentials:'same-origin', redirect:'manual',
          headers:{'Content-Type':'application/x-www-form-urlencoded'}, body: body});
        if(r.status===401 || r.status===403){
          say('Your passkey sign-in has ended. Reload this page and sign in again.', true); return;
        }
        if(!r.ok && r.type !== 'opaqueredirect'){say('That client could not be disconnected.', true); return;}
        box.checked = false;
      }
      msg.hidden = true;
    }catch(error){say('The broker could not be reached.', true);}
    finally{
      running = false; sync();
      document.dispatchEvent(new Event('clients:refresh'));
    }
  });
})();
"""

# Saves settings in two steps: the server checks the change and says what it would do
# and asks for a passkey bound to exactly that change; only the passkey's answer lets
# the server apply it. `askPasskey` is the helper that passkey.js defines.
_SETTINGS_JS = """
(function(){
  const form = document.getElementById('settings');
  if(!form) return;
  const msg = document.getElementById('msg');
  const save = document.getElementById('save');
  const csrf = form.elements.csrf.value;
  function say(lines, bad){
    msg.textContent = '';
    (Array.isArray(lines) ? lines : [lines]).forEach((line, i)=>{
      if(i) msg.appendChild(document.createElement('br'));
      msg.appendChild(document.createTextNode(line));
    });
    msg.className = 'note' + (bad ? ' error' : ''); msg.hidden = false;
  }
  function syncDelete(){
    form.querySelectorAll('details[data-client]').forEach(box=>{
      const write = box.querySelector('input[data-kind=write]'), del = box.querySelector('input[data-kind=delete]');
      del.disabled = !write.checked; if(!write.checked) del.checked = false;
    });
  }
  form.addEventListener('change', syncDelete); syncDelete();
  function collect(){
    const session = {};
    form.querySelectorAll('input[data-field]').forEach(input=>{
      session[input.dataset.field] = input.value === '' ? null : Number(input.value);
    });
    const clients = {};
    form.querySelectorAll('details[data-client]').forEach(box=>{
      const folders = {};
      box.querySelectorAll('textarea[data-nas]').forEach(area=>{folders[area.dataset.nas] = area.value.split('\\n');});
      clients[box.dataset.client] = {
        write: box.querySelector('input[data-kind=write]').checked,
        delete: box.querySelector('input[data-kind=delete]').checked,
        folders: folders};
    });
    return {session, clients};
  }
  async function post(path, body){
    const response = await fetch(path,{method:'POST', headers:{'Content-Type':'application/json'},
      credentials:'same-origin', body: JSON.stringify(body)});
    return {status: response.status, data: await response.json().catch(()=>({}))};
  }
  form.addEventListener('submit', async (event)=>{
    event.preventDefault();
    save.disabled = true;
    try{
      const begun = await post('/api/settings/begin', {csrf, proposal: collect()});
      if(begun.status===401 || (begun.status===403 && !begun.data.message)){
        say('Your passkey sign-in has ended. Reload this page and sign in again.', true); return;
      }
      if(!begun.data.ok){say(begun.data.message || 'The change was not accepted.', true); return;}
      if(!begun.data.changes.length){say('Nothing has changed.', false); return;}
      say(['Confirm with your passkey to apply:'].concat(begun.data.changes.map(line=>'- ' + line)), false);
      let credential;
      try{ credential = await askPasskey(begun.data.options); }
      catch(error){say('The passkey check was cancelled. Nothing was changed.', true); return;}
      const done = await post('/api/settings/commit', {csrf, state: begun.data.state, credential});
      if(done.data.ok){say(['Saved and active now:'].concat(done.data.changes.map(line=>'- ' + line)), false);}
      else{say(done.data.message || 'The change was not saved.', true);}
    }catch(error){say('The change could not be sent.', true);}
    finally{save.disabled = false;}
  });
})();
"""

# Adds a passkey in three steps: ask, prove a passkey the owner already has (a check
# bound to "add a passkey" and good for nothing else), then let the device create the
# new one. `askPasskey`, `b64` and `post` are the helpers that passkey.js defines.
_DEVICES_JS = """
(function(){
  const box = document.getElementById('devices');
  if(!box) return;
  const msg = document.getElementById('device-msg');
  const csrf = box.dataset.csrf;
  const buttons = () => Array.from(box.querySelectorAll('button'));
  function say(lines, bad){
    msg.textContent = '';
    (Array.isArray(lines) ? lines : [lines]).forEach((line, i)=>{
      if(i) msg.appendChild(document.createElement('br'));
      msg.appendChild(document.createTextNode(line));
    });
    msg.className = 'note' + (bad ? ' error' : ''); msg.hidden = false;
    msg.scrollIntoView({block:'nearest'});
  }
  // The same two steps as the other settings: say what it would do, then a passkey for
  // exactly that.
  async function run(change, next){
    const off = buttons().filter(button => !button.disabled);
    off.forEach(button => {button.disabled = true;});
    try{
      if(change.action !== 'connect' && change.action !== 'remove') say('Checking...', false);
      const begun = await post('/api/devices/begin', {csrf, change});
      if(begun.status===401 || (begun.status===403 && !begun.data.message)){
        say('Your passkey sign-in has ended. Reload this page and sign in again.', true); return;
      }
      if(!begun.data.ok){say(begun.data.message || 'The change was not accepted.', true); return;}
      if(!begun.data.changes.length){
        say(change.action === 'certificate' ? 'The certificate is trusted. Nothing to change.' : 'Nothing has changed.', false);
        return;
      }
      say(['Confirm with your passkey to apply:'].concat(begun.data.changes.map(line=>'- ' + line)), false);
      let credential;
      try{ credential = await askPasskey(begun.data.options); }
      catch(error){say('The passkey check was cancelled. Nothing was changed.', true); return;}
      const done = await post('/api/devices/commit', {csrf, state: begun.data.state, credential});
      if(!done.data.ok){say(done.data.message || 'The change was not saved.', true); return;}
      location.href = next;
    }catch(error){say('The change could not be sent.', true);}
    finally{off.forEach(button => {button.disabled = false;}); sync();}
  }
  const choice = document.getElementById('device-choice'), connect = document.getElementById('device-connect');
  function sync(){connect.disabled = !choice.value || choice.value === choice.dataset.now;}
  choice.addEventListener('change', sync); sync();
  connect.addEventListener('click', ()=>run({action:'connect', nas:choice.value}, '/'));
  function typed(form){
    const of = kind => form.querySelector('input[data-kind=' + kind + ']').value;
    return {host:of('host'), port:Number(of('port')), username:of('username'), name:of('name')};
  }
  // Fills the Add form in; nothing is added until the owner presses Add.
  const search = document.getElementById('device-find');
  search.addEventListener('click', async ()=>{
    const form = search.closest('form');
    form.querySelectorAll('.found').forEach(old => old.remove());
    search.disabled = true; say('Searching...', false);
    try{
      const reply = await post('/api/devices/find', {csrf});
      if(reply.status===401){say('Your passkey sign-in has ended. Reload this page and sign in again.', true); return;}
      if(!reply.data.ok){say(reply.data.message || 'The search did not work.', true); return;}
      if(!reply.data.found.length){say('No Synology NAS answered. Type its address instead.', false); return;}
      msg.hidden = true;
      const list = document.createElement('div'); list.className = 'found';
      reply.data.found.forEach(nas=>{
        const pick = document.createElement('button');
        pick.type = 'button'; pick.disabled = nas.listed;
        pick.textContent = nas.label + ', ' + nas.host + (nas.listed ? ' (already listed)' : '');
        pick.addEventListener('click', ()=>{
          form.querySelector('input[data-kind=host]').value = nas.host;
          form.querySelector('input[data-kind=port]').value = nas.port;
          form.querySelector('input[data-kind=username]').focus();
        });
        list.appendChild(pick);
      });
      form.appendChild(list);
    }catch(error){say('The search could not be sent.', true);}
    finally{search.disabled = false;}
  });
  box.querySelectorAll('form.device').forEach(form=>{
    const nas = form.dataset.nas;
    form.addEventListener('submit', event=>{
      event.preventDefault();
      run(Object.assign(nas ? {action:'edit', nas} : {action:'add'}, typed(form)), '/settings');
    });
    form.querySelectorAll('button[data-action]').forEach(button=>{
      button.addEventListener('click', ()=>run({action:button.dataset.action, nas}, '/settings'));
    });
  });
})();
"""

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
) -> HTMLResponse:
    """A page. `title` is both the tab's title and the heading: the app reads it to know
    what it is showing. Inside the app (`_embedded`) there is no navigation, because the
    app has its own; `bare` leaves out the heading too, for a page that is one button."""
    # `refresh_to` is a fixed path of ours, never a value taken from the request.
    refresh = f'<meta http-equiv="refresh" content="3;url={refresh_to}">' if refresh_to else ""
    embedded = _embedded.get()
    classes = "embedded" if embedded else "web"
    if bare:
        classes += " bare"
    script_tags = "".join(
        f'<script src="/static/{name}" defer></script>' for name in ("passkey.js", *scripts)
    )
    return HTMLResponse(
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'{refresh}<title>{html.escape(title)}</title><link rel="stylesheet" href="/static/app.css">'
        f"{script_tags}</head>"
        f'<body class="{classes}"><h1>{html.escape(title)}</h1>'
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
                if state == "connected":
                    state_dot = "ok"
                    state_title = f"Connected. Session ends in {_span(absolute_left)}."
                elif state == "waiting":
                    state_dot, state_title = (
                        "warn",
                        "Waiting for you: this client asked to sign in.",
                    )
                else:
                    state_dot, state_title = "", "Not connected: this client has no NAS session."
                rows.append(
                    {
                        "client": client.name,
                        "nas": nas,
                        "nas_name": labels.get(nas, nas),
                        "state": state,
                        # What the dots show, and what they say when hovered over.
                        "state_dot": state_dot,
                        "state_title": state_title,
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
        return sorted(rows, key=lambda row: row["nas"])

    def _nas_headings(self, rows: Sequence[Dict[str, Any]]) -> Dict[str, Dict[str, str]]:
        """For each NAS in `rows`, by id: its name, and the heading of its client list,
        which also says the account every client there signs in as."""
        headings = {}
        for row in rows:
            account = self.login.account_for(row["nas"])
            headings[row["nas"]] = {
                "name": row["nas_name"],
                "heading": f"{row['nas_name']}, "
                + (f"account {account}" if account else "you type the account"),
            }
        return headings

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
        headings = self._nas_headings(snapshot)
        lists: Dict[str, List[str]] = {nas: [] for nas in headings}
        needs_account = False
        for entry in snapshot:
            client = self.runtime.policy.clients[entry["client"]]
            needs_account = needs_account or not self.login.account_for(entry["nas"])
            name, nas_id = html.escape(entry["client"]), html.escape(entry["nas"])
            nas_name = html.escape(entry["nas_name"])
            roots = ", ".join(client.folders.get(entry["nas"], ())) or "none"
            box = (
                f'<input type="checkbox" class="pair" data-client="{name}" data-nas="{nas_id}" '
                f'data-state="{html.escape(entry["state"])}" data-nas-name="{nas_name}" '
                f'aria-label="Select {name} on {nas_name}">'
            )
            lists[entry["nas"]].append(
                f'<tr data-client="{name}" data-nas="{nas_id}"><td class="sel">{box}</td>'
                f"<td>{name}</td>"
                f"<td>{len(client.allowed_tools())}</td><td>{html.escape(roots)}</td>"
                f'<td class="c">{_dot("expiry", entry["grant_dot"], entry["grant_title"])}</td>'
                f'<td class="c">{_dot("state", entry["state_dot"], entry["state_title"])}</td></tr>'
            )
        username_field = (
            '<label for="username">NAS account name (for units with no configured account)</label>'
            '<input id="username" name="username" type="text" autocomplete="username">'
            if needs_account
            else ""
        )
        tables = "".join(
            f'<h2 class="nas" data-nas="{html.escape(nas)}">{html.escape(headings[nas]["heading"])}</h2>'
            '<table class="clients"><thead><tr><th class="sel">'
            '<input type="checkbox" class="all" aria-label="Select all"></th>'
            "<th>Client</th><th>Tools</th><th>Folders</th>"
            '<th class="c">Expiry date</th><th class="c">State</th></tr></thead><tbody>'
            + "".join(rows)
            + "</tbody></table>"
            for nas, rows in lists.items()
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
            + '<form id="clients" method="post" action="/login-all" autocomplete="off">'
            + _hidden(session.csrf_token)
            + f'<div id="rows" data-signature="{html.escape(self._signature(snapshot))}">'
            + tables
            + "</div>"
            + '<div class="narrow">'
            + username_field
            + '<label for="password">NAS password</label>'
            '<input id="password" name="password" type="password" autocomplete="current-password">'
            '<label for="otp">Verification code</label>'
            '<input id="otp" name="otp" type="text" inputmode="numeric" '
            'autocomplete="one-time-code" maxlength="10">'
            '<div class="bar"><button id="go" type="submit" class="primary" disabled>Sign in</button>'
            '<button id="drop" type="button" disabled>Disconnect</button></div>'
            '<p id="msg" class="note" role="status" hidden></p></div></form>'
            + (f"<p>{end_session}</p>" if end_session else "")
        )
        # After a duplicate submission, look again in a moment for as long as the first
        # one is running; the table says Connected once it has finished, and then the
        # refreshing stops because there is nothing left to wait for.
        return _page(
            "Clients",
            body,
            scripts=("login_all.js", "dashboard.js"),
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
    ) -> Response:
        pending = self.runtime.sessions.find_pending(request_id)
        if pending is None:
            return _page(
                "Request expired",
                _notice(_NOTICES["expired"], True) + '<p><a href="/">Back</a></p>',
                404,
            )
        client = self.runtime.policy.clients[pending.owner]
        account = self.login.account_for(pending.nas)
        roots = client.folders.get(pending.nas, ())
        facts = (
            '<dl class="facts">'
            f"<dt>NAS</dt><dd>{html.escape(self.runtime.nas_label(pending.nas))}</dd>"
            f"<dt>Account</dt><dd>{html.escape(account) if account else 'not set; you will type it'}</dd>"
            f"<dt>Requested by</dt><dd>{html.escape(client.name)}</dd>"
            f"<dt>Tools it may use</dt><dd>{len(client.allowed_tools())}</dd>"
            f"<dt>Folders it may reach</dt><dd>{html.escape(', '.join(roots)) if roots else 'none'}</dd>"
            "</dl>"
        )
        username_field = (
            ""
            if account
            else '<label for="username">NAS account name</label><input id="username" name="username" type="text" autocomplete="username">'
        )
        form = (
            f'<form method="post" action="/login/{html.escape(request_id)}" autocomplete="off">{_hidden(session.csrf_token)}'
            f"{username_field}"
            '<label for="password">NAS password</label>'
            '<input id="password" name="password" type="password" autocomplete="current-password" required>'
            '<label for="otp">Verification code (only if the account uses one)</label>'
            '<input id="otp" name="otp" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="10">'
            '<p><button type="submit">Sign in</button> <a href="/">Cancel</a></p></form>'
        )
        note = _notice(message[0], message[1]) if message else ""
        return _page("Sign in to the NAS", note + facts + form, status)

    # -- actions -------------------------------------------------------------

    async def login_submit(self, request: Request) -> Response:
        session, form, refusal = await self._authorized_form(request)
        if refusal is not None:
            return refusal
        request_id = request.path_params["request_id"]
        pending = self.runtime.sessions.find_pending(request_id)
        if pending is None:
            return RedirectResponse("/?m=expired", status_code=303)

        outcome = await self.login.attempt(
            pending,
            password=form.get("password", ""),
            otp=form.get("otp"),
            username=form.get("username"),
        )
        form.clear()
        if outcome.ok:
            logger.info(
                "A private sign-in succeeded for %s on %s",
                pending.owner,
                self.runtime.nas_label(pending.nas),
            )
            return RedirectResponse("/?m=connected", status_code=303)
        logger.info("A private sign-in did not complete (%s)", outcome.code)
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
        return self._render_login(request_id, session, (outcome.message, True), status=status)

    async def _pair_action(self, request: Request, action: str) -> Response:
        _, form, refusal = await self._authorized_form(request)
        if refusal is not None:
            return refusal
        client_name, nas = form.get("client", ""), form.get("nas", "")
        client = self.runtime.policy.clients.get(client_name)
        if client is None or nas not in client.nas:
            return PlainTextResponse("Not found", status_code=404)
        if action == "new":
            pending = self.runtime.sessions.begin_pending(client_name, nas)
            return RedirectResponse(f"/login/{pending.request_id}", status_code=303)
        if action == "cancel":
            self.runtime.sessions.cancel_pending(client_name, nas)
            return RedirectResponse("/?m=cancelled", status_code=303)
        self.runtime.revoke(client_name, nas)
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
        return RedirectResponse("/?m=all_disconnected", status_code=303)

    # -- status, for the page and for the desktop app ------------------------

    async def attention(self, request: Request) -> Response:
        """Counts, and nothing else, for a tray icon to turn into a notification: how
        many sign-ins are waiting, how many sessions are live, how many of those reach
        their absolute deadline soon, and how many client grants have ended or end
        within two weeks. It needs no owner session, so it still answers after the
        owner has been signed out, and for that reason it names no client, NAS or
        session and says nothing a stranger on this machine could use."""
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
                "nas": self._nas_headings(rows),
                "signature": self._signature(rows),
            }
        )

    async def log_page(self, request: Request) -> Response:
        _, refusal = self._require_owner(request)
        if refusal:
            return refusal
        if self.log_buffer is None:
            return _page("Log", _notice("This broker keeps no log to show here."), nav=True)
        lines = html.escape("\n".join(self.log_buffer.lines()))
        body = f'<pre id="log" class="log">{lines}</pre>'
        return _page("Log", body, scripts=("log.js",), nav=True)

    async def api_log(self, request: Request) -> Response:
        if self._owner(request, touch=False) is None:
            return PlainTextResponse("Sign in first", status_code=401)
        if self.log_buffer is None:
            # Signed in, but there is no log to show: not a sign-in problem, so not 401
            # (the page's script sends a 401 back to the sign-in page).
            return PlainTextResponse("This broker keeps no log", status_code=404)
        return JSONResponse({"lines": self.log_buffer.lines()})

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
        if outcome.ok:
            logger.info(
                "A private sign-in succeeded for %s on %s", client_name, self.runtime.nas_label(nas)
            )
        else:
            logger.info("A private sign-in did not complete (%s)", outcome.code)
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

        def number(label: str, field: str, step: str) -> str:
            return (
                f'<label for="{field}">{html.escape(label)}</label>'
                f'<input id="{field}" type="number" min="0" step="{step}" '
                f'data-field="{field}" value="{_number_text(view[field])}">'
            )

        parts: List[str] = []
        if not self.settings.writable():
            parts.append(
                _notice(
                    "The policy file is read-only here, so changes cannot be saved from this "
                    "page.",
                    True,
                )
            )
        parts.append(self._devices_section(session))
        parts.append(
            f'<form id="settings" class="narrow" method="post" action="/settings">{_hidden(session.csrf_token)}'
        )
        parts.append("<h2>This app</h2>")
        parts.append(number("Sign out when unused for (minutes)", "owner_idle_minutes", "1"))
        parts.append(number("Sign out after (hours)", "owner_absolute_hours", "0.5"))
        parts.append("<h2>NAS sessions</h2>")
        parts.append(number("End when unused for (minutes)", "idle_minutes", "1"))
        parts.append(number("End after (hours)", "absolute_hours", "0.5"))
        parts.append("<h2>Clients</h2>")
        for client in view["clients"]:
            name = html.escape(client["name"])
            parts.append(
                f'<details class="client" data-client="{name}"><summary>{name}</summary><div class="body">'
            )
            parts.append(
                f'<label class="check"><input type="checkbox" data-kind="write"{" checked" if client["write"] else ""}> '
                "Write access</label>"
                f'<label class="check"><input type="checkbox" data-kind="delete"{" checked" if client["delete"] else ""}> '
                "Delete access</label>"
            )
            for nas in client["nas"]:
                alias = html.escape(nas["alias"])
                field = f"folders-{name}-{alias}"
                parts.append(
                    f'<label for="{field}">Folders on {html.escape(nas["label"])}, one per line</label>'
                    f'<textarea id="{field}" rows="4" data-nas="{alias}" spellcheck="false">'
                    f'{html.escape(chr(10).join(nas["roots"]))}</textarea>'
                )
            parts.append("</div></details>")
        parts.append(
            '<div class="bar"><button id="save" type="submit" class="primary">Save</button></div></form>'
        )
        parts.append('<div id="msg" class="note" role="status" hidden></div>')
        parts.append(self._passkeys_section(session))
        return _page(
            "Settings",
            "".join(parts),
            scripts=("settings.js", "devices.js", "passkeys.js"),
            nav=True,
        )

    def _devices_section(self, session: OwnerSession) -> str:
        """Which NAS the broker is connected to, the others to choose from, and the form
        that adds one."""
        if self.devices is None:
            return ""
        view = self.devices.view()
        now = view["connected_to"] or ""
        off = "" if view["writable"] else " disabled"
        options = "".join(
            f'<option value="{html.escape(d["nas"])}"{" selected" if d["nas"] == now else ""}>'
            f'{html.escape(d["label"])}</option>'
            for d in view["devices"]
        )
        if not now:  # several at once, from a policy written by hand
            options = '<option value="" selected>Choose one</option>' + options

        def form(key: str, title: str, device: Dict[str, Any], buttons: str) -> str:
            nas = html.escape(str(device.get("nas", "")))

            def field(kind: str, label: str, value: Any, extra: str = "") -> str:
                return (
                    f'<div{" class=port" if kind == "port" else ""}>'
                    f'<label for="device-{key}-{kind}">{label}</label>'
                    f'<input id="device-{key}-{kind}" data-kind="{kind}" '
                    f'type="{"number" if kind == "port" else "text"}" '
                    f'value="{html.escape(str(value))}" autocomplete="off" {extra}{off}></div>'
                )

            return (
                f'<details class="client"><summary>{title}</summary>'
                f'<form class="device body" method="post" action="/settings" data-nas="{nas}">'
                '<div class="row">'
                + field("host", "Address", device.get("host", ""), 'spellcheck="false" required')
                + field("port", "Port", device.get("port", 5001), 'min="1" max="65535" required')
                + "</div>"
                + field("username", "NAS account", device.get("username", ""), 'spellcheck="false"')
                + field(
                    "name", "Name", device.get("name", ""), 'placeholder="Its model" maxlength="40"'
                )
                + f'<div class="bar">{buttons}</div></form></details>'
            )

        cards = []
        for device in view["devices"]:
            buttons = (
                f'<button type="submit" class="primary"{off}>Save</button>'
                f'<button type="button" data-action="certificate"{off}>Check certificate</button>'
            )
            if not device["in_use"]:
                buttons += f'<button type="button" data-action="remove"{off}>Remove</button>'
            cards.append(
                form(html.escape(device["nas"]), html.escape(device["label"]), device, buttons)
            )
        cards.append(
            form(
                "new",
                "Add a device",
                {},
                f'<button type="submit" class="primary"{off}>Add</button>'
                f'<button id="device-find" type="button"{off}>Find on my network</button>',
            )
        )
        note = (
            ""
            if view["writable"]
            else _notice(
                "settings.json or the policy file is read-only here, so devices can be looked "
                "at but not changed."
            )
        )
        return (
            f'<div id="devices" class="narrow" data-csrf="{html.escape(session.csrf_token)}">'
            f"<h2>Synology devices</h2>{note}"
            '<label for="device-choice">Connect to</label>'
            f'<div class="row"><select id="device-choice" data-now="{html.escape(now)}"{off}>{options}</select>'
            '<button id="device-connect" type="button" disabled>Connect</button></div>'
            + "".join(cards)
            + '<div id="device-msg" class="note" role="status" hidden></div></div>'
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
        return await self._commit_change(request, self.devices)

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
            return JSONResponse({"ok": True, "changes": []})
        begun = self.owner.begin_confirmation(prepared.digest)
        if begun is None:
            return JSONResponse({"ok": False, "message": "No passkey is enrolled."}, 409)
        state, options = begun
        return JSONResponse(
            {"ok": True, "changes": prepared.changes, "state": state, "options": options}
        )

    async def _commit_change(
        self, request: Request, service: Union[SettingsService, DeviceService, None]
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
        try:
            changes = await asyncio.to_thread(service.commit, digest)
        except SettingsError as error:
            return JSONResponse({"ok": False, "message": str(error)}, 409)
        logger.info("The owner changed the broker's settings (%d change(s))", len(changes))
        return JSONResponse({"ok": True, "changes": changes})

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
        logger.info("The owner added a passkey")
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
            return JSONResponse({"ok": False}, status_code=401)
        self.auth_limiter.reset(address)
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
        return JSONResponse({"ok": True})

    # -- static --------------------------------------------------------------

    async def css(self, request: Request) -> Response:
        return Response(_CSS, media_type="text/css")

    async def js(self, request: Request) -> Response:
        return Response(_PASSKEY_JS, media_type="text/javascript")

    async def dashboard_js(self, request: Request) -> Response:
        return Response(_DASHBOARD_JS, media_type="text/javascript")

    async def log_js(self, request: Request) -> Response:
        return Response(_LOG_JS, media_type="text/javascript")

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
                Route("/static/dashboard.js", self.dashboard_js, methods=["GET"]),
                Route("/static/log.js", self.log_js, methods=["GET"]),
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
