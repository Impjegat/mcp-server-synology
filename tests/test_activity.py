"""What the owner's log says: who did what, in plain words, with the command an AI client
gave folded away under it.

The rules: every tool has a sentence; a password, a code or the text of a file is never
part of an entry, nor is the command ever printed to the terminal; every problem shows;
and technical lines are kept apart, each with a plain sentence of its own."""

import asyncio
import logging
from unittest.mock import patch

import pytest
from mcp.shared.exceptions import MCPError

import activity
import mcp_server
from activity import command, outcome, record
from private_auth.logbuffer import RingLogHandler
from tests.broker_support import Broker, FakeDSM
from tests.test_private_app import (
    JSON_HEADERS,
    OK,
    FakeOwner,
    Private,
    Runner,
    csrf,
    form,
    sign_in,
)
from tool_catalog import CATALOG, DONE
from utils.redact import RedactingFilter

CLIENTS = {
    "alice": {
        "nas": ["nas1"],
        "folders": {"nas1": [{"path": "/docs", "write": True, "delete": False}]},
        "tools": ["get_file_content", "list_directory", "delete", "list_shares", "create_file"],
    },
    "bob": {"nas": ["nas1", "nas2"], "folders": {"nas1": ["/docs"]}},
}


@pytest.fixture
def broker(monkeypatch):
    broker = Broker(monkeypatch, CLIENTS, restricted_mode=False)
    broker.nas_configs["nas1"]["model"] = "DS923+"
    broker.nas_configs["nas2"]["model"] = "DS220+"
    return broker


@pytest.fixture
def log():
    """The owner's log, fed by every logger as in the broker."""
    handler = RingLogHandler()
    handler.addFilter(RedactingFilter(lambda: ["LIVE-SECRET"]))
    root = logging.getLogger()
    level = root.level
    root.addHandler(handler)
    root.setLevel(logging.INFO)
    yield handler
    root.removeHandler(handler)
    root.setLevel(level)


def shown(log):
    """The rows the page shows when technical lines are left out."""
    return [
        (e["who"], e["text"], e["detail"], e["problem"])
        for e in log.entries()
        if not e["technical"]
    ]


class TestSentences:
    def test_every_tool_has_one_and_no_other_does(self):
        assert set(DONE) == set(CATALOG)
        for sentence in DONE.values():
            assert sentence[0].isupper() and sentence[-1].isalnum() and "synology_" not in sentence

    @pytest.mark.parametrize(
        "message, said",
        [
            (
                "AUTHORIZATION_DENIED: this client may not delete anything in that folder.",
                '"Delete a file or folder" was refused on DS923+, because Delete is not allowed '
                "in this folder",
            ),
            (
                "AUTHORIZATION_DENIED: this client may not change anything in that folder.",
                '"Delete a file or folder" was refused on DS923+, because Write is not allowed '
                "in this folder",
            ),
            (
                "AUTHORIZATION_DENIED: that location is outside the folders this client may use.",
                '"Delete a file or folder" was refused on DS923+, because this client may not '
                "use this folder",
            ),
            (
                "Error executing delete: no such\n file",
                '"Delete a file or folder" did not work on DS923+: no such file',
            ),
            (
                "Tool 'delete' is not available: the server is running in restricted mode",
                '"Delete a file or folder" was refused, because the broker is in restricted mode',
            ),
        ],
    )
    def test_a_call_that_failed_says_why(self, message, said):
        assert outcome("delete", "DS923+", True, message) == (said, True)

    def test_the_refusals_are_the_ones_the_broker_really_gives(self):
        from broker import file_policy

        for message in (file_policy._DENIED, *file_policy._NO_ACCESS.values()):
            assert ", because " in outcome("delete", "X", True, message)[0]

    def test_a_long_reason_is_cut(self):
        assert len(outcome("delete", "", True, "x" * 5000)[0]) < 400


class TestCommand:
    def test_it_is_the_tool_and_what_it_was_given(self):
        assert command("list_directory", {"path": "/docker", "limit": 5}) == (
            'list_directory  path="/docker" limit=5'
        )
        assert command("list_shares", {}) == "list_shares"

    def test_of_a_files_text_only_the_size_is_shown(self):
        text = command("create_file", {"path": "/a.txt", "content": "top secret plan " * 80})
        assert text == 'create_file  path="/a.txt" content=(1,280 characters, not shown)'

    def test_no_tool_has_a_credential_that_would_be_shown(self):
        """Every argument of every tool, filled with a marker: nothing that is a password,
        a code or a token by its name comes through."""
        server = mcp_server.SynologyMCPServer()
        tools = [*server._get_tool_definitions(), *server._all_session_tool_definitions()]
        hidden = set()
        for tool in tools:
            names = tool.input_schema.get("properties", {})
            text = command(tool.name, {name: f"MARK-{name}" for name in names})
            hidden |= {name for name in names if f"MARK-{name}" not in text}
        switches = {"cannot_chg_passwd", "passwd_never_expire"}  # only by their names
        assert hidden - switches == {"password", "otp_code", "device_id", "content"}

    def test_a_password_is_masked_wherever_else_it_was_put(self):
        text = command("synology_create_user", {"password": "hunter22", "description": "hunter22"})
        assert "hunter22" not in text and "password (not shown)" in text
        nested = command("x", {"a": [{"userPassword": "hunter22"}], "b": "hunter22"})
        assert "hunter22" not in nested

    def test_an_address_loses_the_parts_that_can_hold_a_token(self):
        text = command("ds_create_task", {"uri": "https://me:pw1@host.test/f.iso?passkey=abc#t"})
        assert text == 'ds_create_task  uri="https://host.test/f.iso?(not shown)"'
        assert "xt=" not in command("ds_create_task", {"uri": "magnet:?xt=urn:btih:abc&tr=x"})

    def test_a_character_that_hides_or_turns_text_is_written_out(self):
        text = command("delete", {"path": "/a\u202egpj.exe\n\x1b[2J"})
        assert "\u202e" not in text and "\x1b" not in text and "\n" not in text
        assert "\\u202e" in text

    def test_long_values_are_cut(self):
        assert len(command("search_files", {"pattern": "x" * 5000})) < 400


class TestCalls:
    async def call(self, broker, client, tool, arguments=None, dsm=None):
        dsm = dsm or FakeDSM(real_paths={"/docs": "/volume1/docs", "/docs/a": "/volume1/docs/a"})
        with patch(
            "filestation.synology_filestation.SynologyFileStation._make_request",
            lambda self, *args, **kwargs: dsm(*args, **kwargs),
        ):
            return await broker.runtime.call_tool(client, tool, dict(arguments or {}))

    @pytest.mark.asyncio
    async def test_one_that_worked(self, broker, log):
        broker.sign_in("alice", "nas1")
        result = await self.call(
            broker, "alice", "list_directory", {"path": "/docs", "nas_name": "DS923+"}
        )
        assert result.is_error is False
        assert shown(log) == [
            (
                "alice",
                "Listed a folder on DS923+",
                'list_directory  path="/docs" nas_name="DS923+"',
                False,
            )
        ]

    @pytest.mark.asyncio
    async def test_one_that_needs_a_sign_in(self, broker, log):
        await self.call(broker, "alice", "list_directory", {"path": "/docs", "nas_name": "DS923+"})
        assert shown(log) == [
            (
                "alice",
                "Asked to sign in to DS923+",
                'list_directory  path="/docs" nas_name="DS923+"',
                False,
            )
        ]

    @pytest.mark.asyncio
    async def test_one_that_was_refused(self, broker, log):
        broker.sign_in("alice", "nas1")
        result = await self.call(broker, "alice", "delete", {"path": "/docs/a", "nas_name": "nas1"})
        assert result.is_error is True
        ((who, text, detail, problem),) = shown(log)
        assert who == "alice" and problem and detail == 'delete  path="/docs/a" nas_name="nas1"'
        assert text == (
            'Problem: "Delete a file or folder" was refused on DS923+, because Delete is not '
            "allowed in this folder"
        )
        # The tool's own line about it is there too, as a technical one.
        assert any(e["technical"] and "delete" in e["detail"] for e in log.entries())

    @pytest.mark.asyncio
    async def test_which_device_is_said_when_there_are_two(self, broker, log):
        broker.sign_in("bob", "nas1")
        broker.sign_in("bob", "nas2", session_id="SID-2")
        await self.call(broker, "bob", "list_shares", {"nas_name": "DS220+"})
        await self.call(
            broker, "bob", "list_shares", {"base_url": "https://nas1.example.test:5001/"}
        )
        await self.call(broker, "bob", "list_shares")
        texts = [text for _, text, _, _ in shown(log)]
        assert texts[:2] == [
            "Listed the shared folders on DS220+",
            "Listed the shared folders on DS923+",
        ]
        assert texts[2] == (
            'Problem: "Browse shared folders" did not work, because the client did not say which '
            "device it meant"
        )

    @pytest.mark.asyncio
    async def test_a_tool_that_does_not_exist(self, broker, log):
        with pytest.raises(MCPError):
            await self.call(broker, "alice", "format_disk", {"password": "hunter22"})
        assert shown(log) == [
            (
                "alice",
                "Problem: Asked for a tool that does not exist",
                "format_disk  password (not shown)",
                True,
            )
        ]

    @pytest.mark.asyncio
    async def test_one_that_was_stopped(self, broker, log):
        async def forever(name, arguments):
            await asyncio.sleep(60)

        executor = broker.runtime.executor_for("alice")
        with patch.object(executor, "_call_tool", forever):
            task = asyncio.ensure_future(broker.runtime.call_tool("alice", "delete", {}))
            await asyncio.sleep(0.01)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        assert (
            shown(log)[0][1] == 'Problem: "Delete a file or folder" was stopped before it finished'
        )

    @pytest.mark.asyncio
    async def test_a_call_that_worked_does_not_fail_because_of_the_log(self, broker, log):
        broker.sign_in("alice", "nas1")
        with patch.object(activity, "command", side_effect=RecursionError):
            result = await self.call(
                broker, "alice", "list_directory", {"path": "/docs", "nas_name": "DS923+"}
            )
        assert result.is_error is False
        assert "missing from the log" in shown(log)[0][1]

    @pytest.mark.asyncio
    async def test_the_command_never_reaches_the_terminal(self, broker, caplog):
        caplog.set_level(logging.DEBUG)
        broker.sign_in("alice", "nas1")
        await self.call(broker, "alice", "list_directory", {"path": "/docs", "nas_name": "DS923+"})
        assert "alice: Listed a folder on DS923+" in caplog.text and "/docs" not in caplog.text


class TestTheOwnersOwn:
    @pytest.mark.asyncio
    async def test_a_sign_in_to_the_app_and_out_of_it(self, broker, log):
        private = Private(broker, Runner(OK), FakeOwner())
        async with private.client() as http:
            await sign_in(http)
            await http.post("/logout", headers=JSON_HEADERS, data=form(await csrf(http)))
            wrong = {"state": "nope", "credential": {}}
            await http.post("/auth/finish", headers=JSON_HEADERS, json=wrong)
        assert [(who, text) for who, text, _, _ in shown(log)] == [
            ("You", "Signed in to this app with your passkey"),
            ("You", "Signed out of this app"),
            ("You", "Problem: A passkey sign-in to this app was not accepted"),
        ]

    async def step(self, http, token, **more):
        body = {"csrf": token, "client": "alice", "nas": "nas1", "password": "pw-secret", **more}
        return await http.post("/api/login-all/step", headers=JSON_HEADERS, json=body)

    @pytest.mark.asyncio
    async def test_signing_a_client_in_and_disconnecting_it(self, broker, log):
        private = Private(broker, Runner(OK), FakeOwner())
        pair = {"client": "alice", "nas": "nas1"}
        async with private.client() as http:
            await sign_in(http)
            token = await csrf(http)
            await self.step(http, token, username="AI")
            data = {**form(token), **pair}
            await http.post("/disconnect", headers=JSON_HEADERS, data=data)
            await http.post("/disconnect", headers=JSON_HEADERS, data=data)  # nothing left
            broker.sessions.begin_pending("alice", "nas1")
            await http.post("/pending/cancel", headers=JSON_HEADERS, data=data)
        assert [text for _, text, _, _ in shown(log)][1:] == [
            "Signed alice in to DS923+ as AI",
            "Disconnected alice from DS923+",
            "Cancelled the request to sign alice in to DS923+",
        ]

    @pytest.mark.asyncio
    async def test_a_sign_in_that_did_not_work_says_why_without_the_password(self, broker, log):
        private = Private(broker, Runner({"ok": False, "code": "400"}), FakeOwner())
        async with private.client() as http:
            await sign_in(http)
            await self.step(http, await csrf(http), username="AI")
        who, text, detail, problem = shown(log)[-1]
        assert who == "You" and problem and detail == "sign-in code: 400"
        assert text.startswith("Problem: Signing alice in to DS923+ did not work: ")
        assert "pw-secret" not in str(log.entries())


class TestLines:
    def line(self, log, name, message, level=logging.INFO, **kwargs):
        logging.getLogger(name).log(level, message, **kwargs)
        return log.entries()[-1]

    @pytest.mark.parametrize(
        "name, message, text",
        [
            (
                "uvicorn.error",
                "Started server process [21168]",
                "A web server inside the broker started",
            ),
            (
                "mcp.server.streamable_http_manager",
                "StreamableHTTP session manager started",
                "The part that talks to the AI clients started",
            ),
            (
                "uvicorn.access",
                '127.0.0.1:49862 - "POST /mcp HTTP/1.1" 200',
                "An AI client on this PC contacted the broker, and it answered",
            ),
            (
                "uvicorn.access",
                '192.168.1.9:49862 - "POST /mcp HTTP/1.1" 403',
                "An AI client on another computer contacted the broker, and it was refused",
            ),
            (
                "uvicorn.access",
                '127.0.0.1:49862 - "GET /settings HTTP/1.1" 200',
                "This app asked the broker for a page",
            ),
            ("something.new", "Whatever", "Other technical message"),
        ],
    )
    def test_a_technical_line_is_explained_with_the_original_under_it(
        self, log, name, message, text
    ):
        entry = self.line(log, name, message)
        assert (entry["who"], entry["text"]) == ("Technical", text)
        assert entry["technical"] and not entry["problem"]
        assert entry["detail"] == f"{name}: {message}"

    def test_a_warning_of_the_brokers_own_is_a_problem_in_its_own_words(self, log):
        entry = self.line(log, "synology-broker", "alice: its access ends soon", logging.WARNING)
        assert (entry["who"], entry["text"]) == ("Broker", "Problem: alice: its access ends soon")
        assert entry["problem"] and not entry["technical"]

    def test_anything_else_that_goes_wrong_always_shows(self, log):
        try:
            raise RuntimeError("boom _sid=abcdef LIVE-SECRET")
        except RuntimeError:
            entry = self.line(
                log, "uvicorn.error", "Exception in ASGI", logging.ERROR, exc_info=True
            )
        assert entry["text"] == "Problem: Something went wrong inside the broker"
        assert entry["problem"] and not entry["technical"]
        assert "RuntimeError: boom" in entry["detail"]
        assert "abcdef" not in entry["detail"] and "LIVE-SECRET" not in entry["detail"]

    def test_a_connection_closed_early_is_harmless(self, log):
        entry = self.line(log, "asyncio", "Error: [WinError 10054] closed", logging.ERROR)
        assert entry["technical"] and not entry["problem"]

    def test_a_refused_access_token_shows_once_and_not_at_every_try(self, log):
        for _ in range(5):
            self.line(log, "uvicorn.access", '127.0.0.1:5 - "POST /mcp HTTP/1.1" 401')
        assert len(shown(log)) == 1 and "access token" in shown(log)[0][1]
        assert len(log.entries()) == 5

    def test_technical_lines_cannot_push_the_others_out(self):
        handler = RingLogHandler(capacity=3)
        logger = logging.getLogger("synology-activity")
        noisy = logging.getLogger("noisy")
        noisy.setLevel(logging.INFO)
        for one in (logger, noisy):
            one.addHandler(handler)
        try:
            record("alice", "Read a file")
            for number in range(50):
                noisy.info("line %d", number)
            record("alice", "Listed a folder")
        finally:
            for one in (logger, noisy):
                one.removeHandler(handler)
        entries = handler.entries()
        assert [e["text"] for e in entries if not e["technical"]] == [
            "Read a file",
            "Listed a folder",
        ]
        assert sum(e["technical"] for e in entries) == 3
        assert [e["id"] for e in entries] == sorted(e["id"] for e in entries)

    def test_what_is_folded_away_is_redacted_too(self, log):
        record("alice", "Did LIVE-SECRET", detail="path=LIVE-SECRET _sid=abcdef")
        entry = log.entries()[-1]
        assert "LIVE-SECRET" not in str(entry) and "abcdef" not in str(entry)

    def test_a_percent_sign_is_only_text(self, log):
        record("alice", "Did 100% %s", detail="a %d b")
        entry = log.entries()[-1]
        assert (entry["text"], entry["detail"]) == ("Did 100% %s", "a %d b")


def test_the_broker_says_when_it_is_ready(broker, log):
    from starlette.testclient import TestClient

    from broker.server import create_broker_app

    app = create_broker_app(broker.runtime, broker.policy, allowed_hosts=["testserver"])
    with TestClient(app):
        assert ("Broker", "Started and ready for clients", "", False) in shown(log)
