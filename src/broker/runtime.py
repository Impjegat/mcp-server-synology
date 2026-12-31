# src/broker/runtime.py - Runs each client's tool calls against its own sessions.
#
# The runtime keeps one tool executor (`SynologyMCPServer`) per client. Each is
# limited to that client's NAS units, tools and folders, and gets its DSM
# sessions from the session manager through a bridge, so one client can never
# see or use another's, and the manager stays the only authority over when a
# session starts and ends.

import asyncio
import logging
import threading
import time
from typing import Any, Callable, Dict, List, Mapping, Optional

import mcp.types as types
from mcp.shared.exceptions import MCPError

import activity
from auth import register_secret_source
from broker.bridge import SessionBridge, SessionView
from broker.policy import ClientPolicy, Policy
from broker.sessions import LoginAttempt, SessionManager, SessionRecord
from nas_names import UNNAMED, clean_minutes, nas_labels, resolve_nas
from tool_catalog import title_for

logger = logging.getLogger(__name__)

RemoteLogout = Callable[[str, str, Optional[str]], bool]

# How long an explicit disconnect waits for the NAS to confirm a logout. The
# local session is gone either way; this only decides what the reply says.
_LOGOUT_WAIT_SECONDS = 10.0


def _default_remote_logout(verify_for: Callable[[str], Any]) -> RemoteLogout:
    def logout(base_url: str, session_id: str, syno_token: Optional[str]) -> bool:
        from auth.synology_auth import SynologyAuth

        auth = SynologyAuth(base_url, verify_ssl=verify_for(base_url), manual_mode=True)
        result = auth.logout(session_id)
        return bool(result.get("success"))

    return logout


class _ClientBridge:
    """The session bridge for one client: its view of the session manager."""

    def __init__(self, runtime: "BrokerRuntime", client: ClientPolicy):
        self._runtime = runtime
        self._client = client

    def _alias(self, base_url: str) -> Optional[str]:
        # Both the client as it was when this was made and as it is now: a call still
        # running after the owner took the NAS away gets no session, and asks for none.
        now = self._runtime.policy.clients.get(self._client.name)
        for alias in self._client.nas & (now.nas if now else frozenset()):
            cfg = self._runtime._nas_configs.get(alias)
            if cfg and cfg["base_url"] == base_url:
                return alias
        return None

    def current(self, base_url: str, *, touch: bool = True) -> Optional[SessionView]:
        alias = self._alias(base_url)
        if alias is None:
            return None
        self._runtime.reap_expired()
        record = self._runtime.sessions.get(self._client.name, alias, touch=touch)
        if record is None:
            if touch:
                # A call needed a session and there is none: leave a sign-in
                # request where the owner will see it on the private page. One
                # per client and NAS however often it is asked, and it carries
                # nothing back to the model: the reply stays AUTHENTICATION_REQUIRED.
                self._runtime.sessions.begin_pending(self._client.name, alias)
            return None
        return SessionView(record.session_id, record.syno_token, record.generation)

    def lost(self, base_url: str, generation: Optional[int], reason: str = "") -> None:
        alias = self._alias(base_url)
        if alias is None:
            return
        # The NAS already says it is gone; there is nothing to log out.
        if self._runtime.sessions.refused_by_nas(self._client.name, alias, generation):
            label = self._runtime.nas_label(alias)
            text = f"{label} no longer accepts the sign-in of {self._client.name}"
            activity.record(activity.BROKER, f"{text}: {reason}" if reason else text)

    def close(self, base_url: str, session_id: str, syno_token: Optional[str]) -> bool:
        alias = self._alias(base_url)
        if alias is None:
            return False
        removed = self._runtime.sessions.revoke(self._client.name, alias)
        if not removed:
            return False
        return all(self._runtime.logout_and_wait(record) for record in removed)


class BrokerRuntime:
    def __init__(
        self,
        policy: Policy,
        sessions: SessionManager,
        nas_configs: Mapping[str, Mapping[str, Any]],
        *,
        remote_logout: Optional[RemoteLogout] = None,
        verify_ssl: Any = True,
        executor_factory: Optional[Callable[..., Any]] = None,
        restricted_mode_setter: Optional[Callable[[bool], None]] = None,
    ):
        self.policy = policy
        self._set_restricted_mode = restricted_mode_setter
        self.sessions = sessions
        self._nas_configs = nas_configs
        sessions.nas_idle_seconds = self.nas_idle_seconds
        self._remote_logout = remote_logout or _default_remote_logout(self._verify_for)
        self._verify_ssl = verify_ssl
        # How to verify an address a NAS used to have, for the logouts still to be made there.
        self._former: Dict[str, Any] = {}
        self._executor_factory = executor_factory
        self._executors: Dict[str, Any] = {}
        # Told of each session a call has just used, by NAS (see `IdentityLearner.used`).
        self.on_used: Optional[Callable[[str, str, Optional[str]], None]] = None
        self._lock = threading.Lock()
        # Session ids held here are not in any SynologyAuth, so the redaction
        # that masks them from logs and tool output has to be told about them.
        register_secret_source(sessions.iter_secrets)

    # -- policy ------------------------------------------------------------

    def apply_policy(self, policy: Policy) -> None:
        """Switch to a new policy while running. Only the owner's settings page calls
        this, after a fresh passkey check and `parse_policy` have both passed.

        Each client's executor is made again on its next call, so its tools and
        folders (and the folder answers it had remembered) are the new ones at once;
        a call already running finishes under the old. Session lifetimes change for
        sessions already open too. NAS sessions are kept, because they are not an
        authorization, which is judged on every call, except on a NAS that a client no
        longer has (the owner removed it): those end. Client tokens and their grants
        are the verifier's and are not touched: this changes neither."""
        with self._lock:
            before = self.policy
            self.policy = policy
            self._executors.clear()
        for name, client in before.clients.items():
            after = policy.clients.get(name)
            for nas in client.nas - (after.nas if after else frozenset()):
                self.revoke(name, nas)
        self.sessions.set_policy(policy.session)
        if policy.restricted_mode is not None and self._set_restricted_mode is not None:
            self._set_restricted_mode(policy.restricted_mode)

    def nas_changed(self, nas: str, before: Mapping[str, Any]) -> None:
        """The owner changed where the NAS `nas` is, or the account used there. Every
        session on it ends (at its old address) and every sign-in under way is
        withdrawn, so nothing made for the old one is used on the new one. Called after
        the configuration was changed; `before` is what it was."""
        self._former[before["base_url"]] = before.get("verify_ssl", self._verify_ssl)
        with self._lock:
            self._executors.clear()
        for name in self.policy.clients:
            self.revoke(name, nas)

    def nas_removed(self, before: Mapping[str, Any]) -> None:
        """A NAS is no longer configured; `before` is what it was. Its last logouts may
        still be on their way, and are to be verified as before."""
        self._former[before["base_url"]] = before.get("verify_ssl", self._verify_ssl)

    def _verify_for(self, base_url: str) -> Any:
        for cfg in list(self._nas_configs.values()):
            if cfg["base_url"] == base_url:
                return cfg.get("verify_ssl", self._verify_ssl)
        return self._former.get(base_url, self._verify_ssl)

    # -- executors ---------------------------------------------------------

    def executor_for(self, client_id: str) -> Any:
        client = self.policy.clients.get(client_id)
        if client is None:
            raise KeyError(client_id)
        with self._lock:
            executor = self._executors.get(client_id)
            if executor is None:
                factory = self._executor_factory
                if factory is None:
                    from mcp_server import SynologyMCPServer

                    factory = SynologyMCPServer
                executor = factory(
                    allowed_nas=client.nas,
                    allowed_tools=client.allowed_tools(),
                    folder_policy=self.policy.folder_policy_for(client),
                    session_bridge=_ClientBridge(self, client),
                    tools_by_nas={nas: client.allowed_tools(nas) for nas in client.nas},
                    accounts=lambda nas: self.account_for(client_id, nas),
                )
                self._executors[client_id] = executor
            return executor

    async def list_tools(self, client_id: str) -> List[types.Tool]:
        return await self.executor_for(client_id)._list_tools()

    async def call_tool(self, client_id: str, name: str, arguments: dict) -> types.CallToolResult:
        """Run one call of a client and add what came of it to the owner's log."""
        executor = self.executor_for(client_id)
        # Before the call: it may be the one that ends a session.
        device = self._device_of(client_id, arguments)

        def note(text: str, problem: bool) -> None:
            try:
                detail = activity.command(name, arguments)
                activity.record(client_id, text, detail=detail, problem=problem)
            except Exception as error:
                # What the call did is done: it is not to fail because of the log.
                logger.warning("A call is missing from the log (%s)", type(error).__name__)

        try:
            with self.sessions.call_running(client_id) as used:
                result = await executor._call_tool(name, arguments)
        except MCPError:
            note("Asked for a tool that does not exist", True)
            raise
        except asyncio.CancelledError:
            note(f'"{title_for(name) or name[:80]}" was stopped before it finished', True)
            raise
        if self.on_used is not None:
            for record in used:
                self.on_used(record.nas, record.session_id, record.syno_token)
        said = next((c.text for c in result.content if isinstance(c, types.TextContent)), "")
        note(*activity.outcome(name, device, bool(result.is_error), said))
        return result

    def _device_of(self, client_id: str, arguments: Mapping[str, Any]) -> str:
        """What the NAS that a call is for is called, or "" if that is not clear. Only for
        the log: which NAS is really used is decided where the call is run."""
        client = self.policy.clients[client_id]
        configs = dict(self._nas_configs)
        given, url = arguments.get("nas_name"), arguments.get("base_url")
        found: Optional[str] = None
        if given:
            found = resolve_nas(configs, given, client.nas)
        elif isinstance(url, str) and url:
            wanted = url.rstrip("/").casefold()
            matches = (n for n in client.nas if configs.get(n, {}).get("base_url") == wanted)
            found = next(matches, None)
        else:
            open_on = [nas for nas in self.sessions.status(client_id) if nas in client.nas]
            only = open_on or list(client.nas)
            found = only[0] if len(only) == 1 else None
        return self.nas_label(found) if found else ""

    def bridge_for(self, client_id: str) -> SessionBridge:
        return _ClientBridge(self, self.policy.clients[client_id])

    def nas_config(self, nas: str) -> Mapping[str, Any]:
        """The configuration of the NAS called `nas`: where it is and the account to
        sign in as, never a credential. Refuses an unknown name clearly."""
        try:
            return self._nas_configs[nas]
        except KeyError:
            raise ValueError(f"No NAS named {nas!r} is configured") from None

    def nas_idle_seconds(self, nas: str) -> Optional[int]:
        """How long the NAS lets a session be unused (its Logout timer), or None if it
        has not said."""
        minutes = clean_minutes(self._nas_configs.get(nas, {}).get("logout_minutes"))
        return None if minutes is None else minutes * 60

    def account_for(self, client_id: str, nas: str) -> str:
        """The NAS account `client_id` signed in to `nas` with last, else the one
        configured for that NAS. Empty means neither is known."""
        cfg = self.nas_config(nas)
        return str((cfg.get("accounts") or {}).get(client_id) or cfg.get("username") or "")

    def accounts_on(self, nas: str) -> List[str]:
        """Every account known on `nas`, to choose from at a sign-in."""
        cfg = self.nas_config(nas)
        known = [cfg.get("username"), *(cfg.get("accounts") or {}).values()]
        return sorted({str(name) for name in known if name}, key=str.casefold)

    def nas_labels(self) -> Dict[str, str]:
        """What each NAS is called where a person reads it, by id."""
        return nas_labels(self._nas_configs, unnamed=UNNAMED)

    def nas_label(self, nas: str) -> str:
        return self.nas_labels().get(nas, nas)

    # -- sessions ----------------------------------------------------------

    def install_login(
        self, client_id: str, nas: str, session_id: str, syno_token: Optional[str] = None
    ) -> SessionRecord:
        """Adopt a session that the private login established for `client_id` on
        `nas`. A session it replaces is ended on the NAS."""
        client = self.policy.clients[client_id]
        if nas not in client.nas:
            raise KeyError(nas)
        record, replaced = self.sessions.install(
            client_id, nas, self.nas_config(nas)["base_url"], session_id, syno_token
        )
        if replaced is not None:
            self._logout_in_background(replaced)
        return record

    def install_login_for_attempt(
        self, attempt: LoginAttempt, session_id: str, syno_token: Optional[str] = None
    ) -> Optional[SessionRecord]:
        """Adopt the session a private login produced, but only while the sign-in
        request it answered is still the live one and `attempt` still holds it.

        None means the request was withdrawn while the worker ran (cancelled,
        expired, replaced, or the client was disconnected): nothing was installed,
        and the caller ends `session_id` on the NAS with `end_unadopted_session`.
        A session it replaces is ended on the NAS, as with `install_login`."""
        pending = attempt.pending
        client = self.policy.clients[pending.owner]
        if pending.nas not in client.nas:
            raise KeyError(pending.nas)
        adopted = self.sessions.install_for_attempt(
            attempt, self.nas_config(pending.nas)["base_url"], session_id, syno_token
        )
        if adopted is None:
            return None
        record, replaced = adopted
        if replaced is not None:
            self._logout_in_background(replaced)
        return record

    def end_unadopted_session(
        self, owner: str, nas: str, session_id: str, syno_token: Optional[str] = None
    ) -> None:
        """End, on the NAS, a session made for a login nobody wants any more, which
        therefore never entered the session manager. Done in the background and
        bounded like every other logout; a failure leaves the session to expire on
        the NAS's own timer, never to be used here."""
        record = SessionRecord(
            owner, nas, self.nas_config(nas)["base_url"], session_id, syno_token, 0, 0.0, 0.0
        )
        self._logout_in_background(record)

    def reap_expired(self) -> None:
        """End, on the NAS, every session that has reached a deadline, and say so in the
        owner's log."""
        for record in self.sessions.take_expired():
            text = f"Signed {record.owner} out of {self.nas_label(record.nas)}: {record.ended}"
            activity.record(activity.BROKER, text)
            self._logout_in_background(record)

    def revoke(self, client_id: str, nas: Optional[str] = None) -> int:
        """End a client's sessions on the NAS and here. Returns how many."""
        removed = self.sessions.revoke(client_id, nas)
        for record in removed:
            self._logout_in_background(record)
        return len(removed)

    def shutdown(self, timeout: float = _LOGOUT_WAIT_SECONDS) -> None:
        """End every session on the NAS, all at once, waiting at most `timeout`
        seconds in total for the NAS to answer. Serial waits would add up (ten
        sessions on an unreachable NAS is a hundred seconds) and could outlast a
        container or service stop timeout, ending in a kill before the rest were
        logged out. The local sessions are gone before any wait begins."""
        threads = [
            threading.Thread(target=self._logout, args=(record,), daemon=True)
            for record in self.sessions.revoke_all()
        ]
        for thread in threads:
            thread.start()
        deadline = time.monotonic() + timeout
        for thread in threads:
            thread.join(max(0.0, deadline - time.monotonic()))

    # -- remote logout -----------------------------------------------------

    def _logout(self, record: SessionRecord) -> bool:
        try:
            return bool(self._remote_logout(record.base_url, record.session_id, record.syno_token))
        except Exception:
            # Never log the exception: it may carry the session id.
            logger.warning(
                "Logging a session out on the NAS failed (%s)", self.nas_label(record.nas)
            )
            return False

    def _logout_in_background(self, record: SessionRecord) -> None:
        threading.Thread(target=self._logout, args=(record,), daemon=True).start()

    def logout_and_wait(self, record: SessionRecord) -> bool:
        """End `record` on the NAS, waiting at most a few seconds for the answer.
        False means unconfirmed, not that the local session survives."""
        outcome: List[bool] = []
        thread = threading.Thread(target=lambda: outcome.append(self._logout(record)), daemon=True)
        thread.start()
        thread.join(_LOGOUT_WAIT_SECONDS)
        return bool(outcome and outcome[0])
