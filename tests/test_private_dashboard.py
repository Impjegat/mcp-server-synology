"""The private interface's dashboard, status endpoints, sign-in-all page and log.

These sit on top of the private login (see test_private_app.py, whose helpers are
reused): the same owner-session, Origin and CSRF rules apply, and what they show
or accept must never include a credential or a session value.
"""

import io
import logging
import re

import httpx2
import pytest

from private_auth.app import create_private_app
from private_auth.logbuffer import RingLogHandler, attach
from private_auth.login import LoginService
from tests.broker_support import Broker
from tests.test_private_app import (
    CLIENTS,
    JSON_HEADERS,
    ORIGIN,
    OTP,
    PASSWORD,
    FakeOwner,
    Private,
    Runner,
    csrf,
    sign_in,
)
from utils.redact import RedactingFilter

OK = {"ok": True, "sid": "SID-FROM-WORKER", "synotoken": "TOK-FROM-WORKER"}
WRONG_PASSWORD = {"ok": False, "code": "400"}
CODE_NEEDED = {"ok": False, "code": "403"}


@pytest.fixture
def broker(monkeypatch):
    return Broker(
        monkeypatch,
        CLIENTS,
        session={"idle_seconds": 100, "absolute_seconds": 1000, "pending_seconds": 50},
    )


@pytest.fixture
def private(broker):
    return Private(broker, Runner(OK), FakeOwner())


async def step(http, token, client="alice", nas="nas1", **fields):
    body = {"csrf": token, "client": client, "nas": nas, "password": PASSWORD, "otp": ""}
    body.update(fields)
    return await http.post("/api/login-all/step", headers=JSON_HEADERS, json=body)


class TestSessionCounts:
    def test_counts_name_nobody_and_follow_the_session_clock(self, broker):
        broker.sign_in("alice", "nas1")
        broker.sessions.begin_pending("bob", "nas1")

        assert broker.sessions.counts(600) == {
            "waiting": 1,
            "connected": 1,
            "sessions_ending_soon": 0,
        }
        broker.clock.advance(1000 - 100)  # inside the last ten minutes of 1000 s, but idle first
        # idle (100 s) has run out by now, so the session is gone and is not "ending"
        assert broker.sessions.counts(600)["connected"] == 0

    def test_a_session_near_its_absolute_deadline_is_ending_soon(self, broker):
        broker.sign_in("alice", "nas1")
        for _ in range(9):  # keep it in use so only the absolute deadline matters
            broker.clock.advance(90)
            assert broker.sessions.get("alice", "nas1") is not None
        assert broker.sessions.counts(600)["sessions_ending_soon"] == 1


class TestAttention:
    @pytest.mark.asyncio
    async def test_it_answers_without_a_sign_in_and_with_numbers_only(self, private):
        private.broker.sign_in("alice", "nas1")
        private.broker.sessions.begin_pending("bob", "nas1")
        async with private.client() as http:
            response = await http.get("/attention")

        assert response.status_code == 200
        assert response.json() == {
            "waiting": 1,
            "connected": 1,
            "sessions_ending_soon": 0,
            "grants_ending_soon": 0,
        }
        for name in ("alice", "bob", "nas1", "nas2", "SID-1", "TOK-1", "docs"):
            assert name not in response.text
        assert response.headers["cache-control"] == "no-store"

    @pytest.mark.asyncio
    async def test_a_wrong_host_name_is_refused_so_a_rebound_page_cannot_read_it(self, private):
        async with private.client() as http:
            rebound = await http.get("/attention", headers={"Host": "rebound.example"})
            right = await http.get("/attention", headers={"Host": "private.test"})
        assert rebound.status_code == 400 and "waiting" not in rebound.text
        assert right.status_code == 200

    @pytest.mark.asyncio
    async def test_it_carries_the_security_headers_and_no_cross_origin_permission(self, private):
        from private_auth.security import SECURITY_HEADERS

        async with private.client() as http:
            response = await http.get("/attention", headers={"Origin": "https://evil.example"})
        for name, value in SECURITY_HEADERS.items():
            assert response.headers.get(name) == value, name
        assert not any(h.lower().startswith("access-control-") for h in response.headers)

    @pytest.mark.asyncio
    async def test_asking_often_ends_nothing_early_and_finishes_a_past_session_once(self, private):
        broker = private.broker
        broker.sign_in("alice", "nas1")
        async with private.client() as http:
            for _ in range(5):
                assert (await http.get("/attention")).json()["connected"] == 1
            assert broker.logouts == []
            broker.clock.advance(100)  # unused for as long as the policy allows
            for _ in range(5):
                assert (await http.get("/attention")).json()["connected"] == 0
        assert broker.logged_out.wait(5)
        assert len(broker.logouts) == 1

    @pytest.mark.asyncio
    async def test_grants_that_end_within_two_weeks_are_counted(self, broker):
        import time

        private = Private(broker, Runner(OK), FakeOwner())
        # Re-create the app with a calendar clock 190 days ahead: the test grants
        # last 200 days, so they all end within the next fortnight from there.
        app = create_private_app(
            broker.runtime,
            private.login,
            private.owner,
            allowed_origins=[ORIGIN],
            allowed_hosts=["private.test"],
            wall_clock=lambda: time.time() + 190 * 86400,
        )
        async with httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app), base_url=ORIGIN
        ) as http:
            counts = (await http.get("/attention")).json()

        assert counts["grants_ending_soon"] == len(CLIENTS)


class TestApiState:
    @pytest.mark.asyncio
    async def test_it_needs_the_owner_session(self, private):
        async with private.client() as http:
            assert (await http.get("/api/state")).status_code == 401
            await sign_in(http)
            response = await http.get("/api/state")

        assert response.status_code == 200
        data = response.json()
        assert [(r["client"], r["nas"], r["state"]) for r in data["rows"]] == [
            ("alice", "nas1", "not connected"),
            ("bob", "nas1", "not connected"),
            ("bob", "nas2", "not connected"),
        ]
        assert data["signature"]

    @pytest.mark.asyncio
    async def test_it_shows_time_left_and_never_a_session_value(self, private):
        private.broker.sign_in("alice", "nas1")
        async with private.client() as http:
            await sign_in(http)
            response = await http.get("/api/state")

        row = response.json()["rows"][0]
        assert row["state"] == "connected" and row["left"].startswith("ends in ")
        assert "SID-1" not in response.text and "TOK-1" not in response.text

    @pytest.mark.asyncio
    async def test_polling_does_not_keep_the_owner_signed_in(self, private):
        async with private.client() as http:
            await sign_in(http)
            for _ in range(2):
                private.broker.clock.advance(400)  # the owner's idle limit is 600
                assert (await http.get("/api/state")).status_code in (200, 401)
            page = (await http.get("/")).text

        assert "Sign in with passkey" in page

    @pytest.mark.asyncio
    async def test_a_person_using_the_page_does_keep_it(self, private):
        async with private.client() as http:
            await sign_in(http)
            for _ in range(2):
                private.broker.clock.advance(400)
                assert (await http.get("/")).status_code == 200
            page = (await http.get("/")).text

        assert "<title>Clients</title>" in page


class TestIdleTextStaysCurrent:
    @pytest.mark.asyncio
    async def test_the_state_text_comes_with_the_figures_and_follows_the_idle_clock(self, private):
        private.broker.sign_in("alice", "nas1")  # idle limit 100 s in this fixture
        async with private.client() as http:
            await sign_in(http)
            page = (await http.get("/")).text
            first = (await http.get("/api/state")).json()["rows"][0]
            private.broker.clock.advance(50)  # half the idle limit used up
            second = (await http.get("/api/state")).json()["rows"][0]

        assert 'data-state="connected"' in page and "Signed in. Session ends in" in page
        assert first["state_text"] == "connected (idle limit in about 1 min)"
        assert second["state_text"] == "connected (idle limit in about 0 min)"

    @pytest.mark.asyncio
    async def test_the_other_states_have_their_sentences_too(self, private):
        private.broker.sessions.begin_pending("bob", "nas1")
        async with private.client() as http:
            await sign_in(http)
            rows = (await http.get("/api/state")).json()["rows"]
        texts = {(r["client"], r["nas"]): r["state_text"] for r in rows}
        assert texts[("alice", "nas1")] == "not connected"
        assert texts[("bob", "nas1")] == "waiting for you to sign in"

    @pytest.mark.asyncio
    async def test_the_dots_say_what_they_mean_and_the_script_repaints_them_in_place(self, private):
        private.broker.sign_in("alice", "nas1")
        private.broker.sessions.begin_pending("bob", "nas1")
        async with private.client() as http:
            await sign_in(http)
            rows = {
                (r["client"], r["nas"]): r for r in (await http.get("/api/state")).json()["rows"]
            }
            script = (await http.get("/static/dashboard.js")).text

        # The account is only shown while its client is signed in with it; the one to
        # offer at a sign-in is there either way.
        alice, waiting, idle = (
            rows[k] for k in (("alice", "nas1"), ("bob", "nas1"), ("bob", "nas2"))
        )
        assert alice["account_shown"] == alice["account_said"] == alice["account"] == "reader"
        assert alice["account_title"].startswith("Signed in. Session ends in ")
        for row in (waiting, idle):
            assert (row["account_shown"], row["account_said"]) == ("\u2013", "Not signed in")
            assert row["account"] == "reader" and row["account_title"] == "Not signed in"
        assert rows[("alice", "nas1")]["grant_dot"] == "ok"
        # What the page does with them: change the dots and the ticks' state, never reload
        # for a change of state (a password may be half typed).
        assert "row.account_title" in script and "row.grant_title" in script
        assert "clients:refresh" in script and script.count("location.reload") == 1


class TestDashboardAdditions:
    @pytest.mark.asyncio
    async def test_nothing_is_ticked_and_both_buttons_start_disabled(self, private):
        private.broker.sign_in("alice", "nas1")
        async with private.client() as http:
            await sign_in(http)
            page = (await http.get("/")).text

        assert page.count('class="pair"') == 3 and " checked" not in page
        assert '<button id="go" type="button" class="primary" disabled>Sign in</button>' in page
        assert '<button id="drop" type="button" disabled>Disconnect</button>' in page
        assert 'class="all"' in page and "Disconnect all" not in page

    @pytest.mark.asyncio
    async def test_the_page_has_the_signature_and_the_refresh_script(self, private):
        async with private.client() as http:
            await sign_in(http)
            page = (await http.get("/")).text
            script = await http.get("/static/dashboard.js")

        assert 'id="rows"' in page and "data-signature=" in page
        assert '<script src="/static/dashboard.js" defer></script>' in page
        assert script.status_code == 200 and "/api/state" in script.text

    @pytest.mark.asyncio
    async def test_a_grant_that_ends_soon_is_flagged(self, broker):
        import time

        private = Private(broker, Runner(OK), FakeOwner())
        app = create_private_app(
            broker.runtime,
            private.login,
            private.owner,
            allowed_origins=[ORIGIN],
            allowed_hosts=["private.test"],
            sessions=private.owner_sessions,
            wall_clock=lambda: time.time() + 195 * 86400,
        )
        async with httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app), base_url=ORIGIN
        ) as http:
            await sign_in(http)
            page = (await http.get("/")).text

        assert "renew soon" in page and 'class="sdot expiry warn"' in page

    @pytest.mark.asyncio
    async def test_disconnect_all_ends_every_session_and_needs_the_csrf_token(self, private):
        private.broker.sign_in("alice", "nas1")
        private.broker.sign_in("bob", "nas2", session_id="SID-2")
        async with private.client() as http:
            await sign_in(http)
            token = await csrf(http)
            no_origin = await http.post("/disconnect-all", data={"csrf": token})
            bad_csrf = await http.post("/disconnect-all", headers=JSON_HEADERS, data={"csrf": "x"})
            assert private.broker.sessions.get("alice", "nas1", touch=False) is not None
            done = await http.post("/disconnect-all", headers=JSON_HEADERS, data={"csrf": token})

        assert no_origin.status_code == 403 and bad_csrf.status_code == 403
        assert done.status_code == 303 and done.headers["location"] == "/?m=all_disconnected"
        assert private.broker.sessions.get("alice", "nas1", touch=False) is None
        assert private.broker.sessions.get("bob", "nas2", touch=False) is None

    @pytest.mark.asyncio
    async def test_disconnect_all_refuses_a_request_with_no_session(self, private):
        async with private.client() as http:
            response = await http.post("/disconnect-all", headers=JSON_HEADERS, data={"csrf": "x"})
        assert response.status_code == 401


class TestSignInAllPage:
    @pytest.mark.asyncio
    async def test_it_is_for_the_signed_in_owner_only(self, private):
        async with private.client() as http:
            response = await http.get("/login-all")
        assert response.status_code == 303 and response.headers["location"] == "/"

    @pytest.mark.asyncio
    async def test_it_shows_what_each_client_gets_before_the_password_is_typed(self, private):
        private.broker.sign_in("bob", "nas2", session_id="SID-2")
        async with private.client() as http:
            await sign_in(http)
            page = (await http.get("/")).text

        # alice's folders, by name; the whole location is in what hovering shows
        assert "<span>docs</span>" in page and "<span>2026</span>" in page
        assert 'title="/photos/2026\nRead only"' in page
        assert page.count('class="pair"') == 3
        assert 'data-client="bob" data-nas="nas2" data-state="connected"' in page
        assert " checked" not in page  # the owner chooses; nothing is ticked for them
        assert "reader" in page  # the account it signs in as
        assert 'name="csrf"' in page and 'type="password"' in page
        assert '<script src="/static/login_all.js" defer></script>' in page
        assert "SID-2" not in page

    @pytest.mark.asyncio
    async def test_the_old_address_leads_to_the_clients_page(self, private):
        async with private.client() as http:
            await sign_in(http)
            response = await http.get("/login-all")
        assert response.status_code == 303 and response.headers["location"] == "/"

    @pytest.mark.asyncio
    async def test_posting_the_form_without_the_script_keeps_nothing(self, private):
        async with private.client() as http:
            response = await http.post("/login-all", data={"password": PASSWORD})
        assert response.status_code == 400
        assert PASSWORD not in response.text and private.runner.requests == []

    @pytest.mark.asyncio
    async def test_the_script_is_served_and_has_no_foreign_addresses(self, private):
        async with private.client() as http:
            script = await http.get("/static/login_all.js")
        assert script.status_code == 200 and "/api/login-all/step" in script.text
        assert "http://" not in script.text and "https://" not in script.text


class TestSignInAllStep:
    @pytest.mark.asyncio
    async def test_it_signs_one_client_in_and_hands_the_password_only_to_the_worker(self, private):
        async with private.client() as http:
            await sign_in(http)
            token = await csrf(http)
            response = await step(http, token, otp=OTP)

        assert response.json() == {"ok": True, "code": "connected", "message": "Connected."}
        assert private.broker.sessions.get("alice", "nas1", touch=False) is not None
        assert private.runner.requests[0]["password"] == PASSWORD
        assert private.runner.requests[0]["otp"] == OTP
        shown = response.text + str(dict(response.headers))
        assert PASSWORD not in shown and OTP not in shown and "SID-FROM-WORKER" not in shown

    @pytest.mark.asyncio
    async def test_one_password_signs_in_each_client_in_turn(self, private):
        async with private.client() as http:
            await sign_in(http)
            token = await csrf(http)
            results = [
                (await step(http, token, client=c, nas=n)).json()["ok"]
                for c, n in (("alice", "nas1"), ("bob", "nas1"), ("bob", "nas2"))
            ]

        assert results == [True, True, True]
        assert len(private.runner.requests) == 3
        assert private.broker.sessions.counts(600)["connected"] == 3

    @pytest.mark.asyncio
    async def test_a_wrong_password_is_reported_by_code_and_connects_nothing(self, broker):
        private = Private(broker, Runner(WRONG_PASSWORD), FakeOwner())
        async with private.client() as http:
            await sign_in(http)
            token = await csrf(http)
            response = await step(http, token)

        data = response.json()
        assert data["ok"] is False and data["code"] == "400"
        assert "password" in data["message"].lower()
        assert PASSWORD not in response.text
        assert broker.sessions.counts(600)["connected"] == 0

    @pytest.mark.asyncio
    async def test_a_code_that_is_needed_is_not_counted_as_a_wrong_answer(self, broker):
        private = Private(broker, Runner(CODE_NEEDED, OK), FakeOwner())
        async with private.client() as http:
            await sign_in(http)
            token = await csrf(http)
            first = await step(http, token)
            second = await step(http, token, otp=OTP)

        assert first.json()["code"] == "403" and second.json()["ok"] is True

    @pytest.mark.asyncio
    async def test_three_wrong_answers_lock_that_pair_and_not_the_next(self, broker):
        private = Private(broker, Runner(WRONG_PASSWORD), FakeOwner())
        async with private.client() as http:
            await sign_in(http)
            token = await csrf(http)
            codes = [(await step(http, token)).json()["code"] for _ in range(4)]
            other = (await step(http, token, client="bob")).json()["code"]

        assert codes == ["400", "400", "400", "locked"]
        assert other == "400"  # bob's pair has its own count
        assert len(private.runner.requests) == 4

    @pytest.mark.asyncio
    async def test_it_refuses_a_missing_origin_session_or_csrf_token(self, private):
        async with private.client() as http:
            no_origin = await http.post(
                "/api/login-all/step", json={"csrf": "x", "client": "alice", "nas": "nas1"}
            )
            no_session = await step(http, "x")
            await sign_in(http)
            bad_csrf = await step(http, "wrong")
            missing_csrf = await http.post(
                "/api/login-all/step",
                headers=JSON_HEADERS,
                json={"client": "alice", "nas": "nas1", "password": PASSWORD},
            )

        assert (no_origin.status_code, no_session.status_code) == (403, 401)
        assert (bad_csrf.status_code, missing_csrf.status_code) == (403, 403)
        assert private.runner.requests == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "fields, status",
        [
            ({"client": "mallory"}, 404),
            ({"nas": "nas2"}, 404),  # alice may not use nas2
            ({"nas": "nowhere"}, 404),
            ({"password": ""}, 400),
            ({"password": 5}, 400),
            ({"client": ["alice"]}, 400),
        ],
    )
    async def test_it_refuses_a_pair_or_body_that_is_not_valid(self, private, fields, status):
        async with private.client() as http:
            await sign_in(http)
            token = await csrf(http)
            response = await step(http, token, **fields)

        assert response.status_code == status
        assert private.runner.requests == []

    @pytest.mark.asyncio
    async def test_calls_in_quick_succession_from_one_address_are_slowed_down(self, private):
        async with private.client() as http:
            await sign_in(http)
            token = await csrf(http)
            replies = [await step(http, token, password="") for _ in range(40)]

        statuses = [r.status_code for r in replies]
        assert statuses[0] == 400 and 429 in statuses
        limited = next(r for r in replies if r.status_code == 429).json()
        assert limited["ok"] is False and limited["code"] == "rate_limited"
        assert "minute" in limited["message"] and PASSWORD not in limited["message"]
        assert private.runner.requests == []

    @pytest.mark.asyncio
    async def test_a_normal_run_is_nowhere_near_the_limit(self, private):
        async with private.client() as http:
            await sign_in(http)
            token = await csrf(http)
            outcomes = [
                (await step(http, token, client=c, nas=n)).status_code
                for c, n in (("alice", "nas1"), ("bob", "nas1"), ("bob", "nas2"))
                for _ in range(3)  # even with a few retries each
            ]
        assert 429 not in outcomes

    @pytest.mark.asyncio
    async def test_an_mcp_clients_token_cannot_use_it(self, private):
        async with private.client() as http:
            response = await http.post(
                "/api/login-all/step",
                headers={**JSON_HEADERS, "Authorization": "Bearer alice-token-value"},
                json={"csrf": "x", "client": "alice", "nas": "nas1", "password": PASSWORD},
            )
        assert response.status_code == 401 and private.runner.requests == []

    @pytest.mark.asyncio
    async def test_the_password_never_reaches_a_log_line(self, private, caplog):
        with caplog.at_level(logging.DEBUG):
            async with private.client() as http:
                await sign_in(http)
                token = await csrf(http)
                await step(http, token, otp=OTP)
        assert PASSWORD not in caplog.text and OTP not in caplog.text


def original(handler):
    """The log lines the buffer holds as they were, without the name of what logged them."""
    return [entry["detail"].split(": ", 1)[1] for entry in handler.entries()]


class TestLogBuffer:
    def test_it_keeps_only_the_newest_lines(self):
        handler = RingLogHandler(capacity=3)
        logger = logging.getLogger("test-ring-capacity")
        logger.propagate = False
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        for number in range(5):
            logger.info("line %d", number)
        assert [line.split()[-1] for line in original(handler)] == ["2", "3", "4"]

    @staticmethod
    def _access_lines(*targets):
        """What the ring buffer keeps of uvicorn access lines for these request targets,
        logged the way uvicorn logs them: (client, method, target, HTTP version, status).
        A target may come with a status of its own; otherwise it is 200."""
        handler = RingLogHandler()
        logger = logging.getLogger("uvicorn.access")
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        try:
            for client, target, *status in targets:
                logger.info(
                    '%s - "%s %s HTTP/%s" %d', client, "GET", target, "1.1", *(status or [200])
                )
        finally:
            logger.removeHandler(handler)
        return original(handler)

    def test_requests_the_app_makes_by_itself_are_left_out(self):
        kept = self._access_lines(
            ("127.0.0.1:50001", "/attention"),
            ("127.0.0.1:50001", "/api/log"),
            ("127.0.0.1:50001", "/api/state"),
            ("127.0.0.1:50001", "/api/state?x=1"),
            ("127.0.0.1:50001", "/healthz"),
            ("127.0.0.1:50001", "/static/app.css"),
            ("127.0.0.1:50001", "/static/app.css", 304),
            ("127.0.0.1:50001", "/disconnect"),
        )
        assert len(kept) == 1 and "/disconnect" in kept[0]

    def test_a_routine_request_that_fails_is_kept(self):
        kept = self._access_lines(
            ("127.0.0.1:50001", "/api/log", 401),
            ("127.0.0.1:50001", "/attention", 400),
            ("127.0.0.1:50001", "/healthz", 500),
            ("127.0.0.1:50001", "/readyz", 503),
        )
        assert [line.split()[-1] for line in kept] == ["401", "400", "500", "503"]

    def test_it_works_behind_the_redacting_handler_the_broker_really_has(self):
        """The terminal's handler comes first, and its redacting filter turns the shared
        record into finished text with no args before the ring buffer sees it."""
        root, access = logging.getLogger(), logging.getLogger("uvicorn.access")
        existing = logging.StreamHandler(io.StringIO())
        existing.setFormatter(logging.Formatter("%(message)s"))
        existing.addFilter(RedactingFilter(lambda: ["LIVE-SECRET"]))
        before = list(root.handlers)
        root.handlers[:] = [existing]
        access.setLevel(logging.INFO)
        try:
            handler = attach()
            for target, status in (
                ("/healthz", 200),
                ("/attention", 200),
                ("/api/log", 200),
                ("/readyz", 503),
                ("/login/SECRET-ID_1", 200),
                ("/disconnect?x=LIVE-SECRET", 303),
            ):
                access.info('%s - "%s %s HTTP/%s" %d', "[::1]:5", "GET", target, "1.1", status)
        finally:
            root.handlers[:] = before

        lines = original(handler)
        assert len(lines) == 3
        assert '"GET /readyz HTTP/1.1" 503' in lines[0]
        assert '"GET /login/*** HTTP/1.1" 200' in lines[1]
        assert "/disconnect" in lines[2] and "LIVE-SECRET" not in lines[2]

    def test_only_the_path_decides_not_a_query_string_or_the_rest_of_the_line(self):
        kept = self._access_lines(
            ("127.0.0.1:50001", "/disconnect?next=/healthz"),
            ("127.0.0.1:50001", "/login/abc?from=/static/x"),
            ("127.0.0.1:50001", "/attention-ish"),
            ("127.0.0.1:50001", "/staticky/app.css"),
        )
        assert len(kept) == 4

    def test_a_sign_in_request_id_is_not_kept_in_the_buffer(self):
        class Plain(logging.Handler):
            """What another handler (the terminal's, say) sees: the original record."""

            def __init__(self):
                super().__init__()
                self.messages = []

            def emit(self, record):
                self.messages.append(record.getMessage())

        ring, plain = RingLogHandler(), Plain()
        logger = logging.getLogger("uvicorn.access")
        logger.addHandler(ring)
        logger.addHandler(plain)
        logger.setLevel(logging.INFO)
        fmt = '%s - "%s %s HTTP/%s" %d'
        try:
            logger.info(fmt, "127.0.0.1:5", "GET", "/login/SECRET-ID_1?x=2", "1.1", 200)
            logger.info(fmt, "127.0.0.1:5", "POST", "/login/SECRET-ID_1", "1.1", 303)
        finally:
            logger.removeHandler(ring)
            logger.removeHandler(plain)

        assert len(original(ring)) == 2
        for line in original(ring):
            assert "SECRET-ID_1" not in line and "/login/***" in line
        assert "/login/***?x=2" in original(ring)[0]
        # The record itself was not changed: the other handler still has the real one.
        assert len(plain.messages) == 2
        assert all("SECRET-ID_1" in message for message in plain.messages)

    def test_other_paths_that_start_alike_are_left_as_they_are(self):
        kept = self._access_lines(("127.0.0.1:5", "/loginx/abc"), ("127.0.0.1:5", "/login-all"))
        assert any("/loginx/abc" in line for line in kept)
        assert any("/login-all" in line for line in kept)

    def test_a_line_in_a_shape_that_is_not_uvicorns_is_kept(self):
        handler = RingLogHandler()
        logger = logging.getLogger("uvicorn.access")
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        try:
            logger.info("GET /attention 200")
        finally:
            logger.removeHandler(handler)
        assert len(original(handler)) == 1

    def test_it_takes_the_redaction_of_the_handlers_already_there(self):
        class Mask(logging.Filter):
            def filter(self, record):
                record.msg = str(record.msg).replace("SECRET-VALUE", "***")
                return True

        root = logging.getLogger()
        existing = logging.StreamHandler()
        existing.setFormatter(logging.Formatter("FMT %(message)s"))
        existing.addFilter(Mask())
        # Only this handler on the root, as in the broker: pytest's own capture
        # handler would otherwise be the one whose format is copied.
        before = list(root.handlers)
        root.handlers[:] = [existing]
        try:
            handler = attach()
            logging.getLogger("redaction-check").warning("token SECRET-VALUE here")
            lines = original(handler)
        finally:
            root.handlers[:] = before

        assert lines and lines[-1] == "token *** here"


class TestLogPage:
    def make(self, broker, lines):
        buffer = RingLogHandler()
        logger = logging.getLogger("test-log-page")
        logger.propagate = False
        logger.addHandler(buffer)
        logger.setLevel(logging.INFO)
        for line in lines:
            logger.info(line)
        private = Private(broker, Runner(OK), FakeOwner())
        app = create_private_app(
            broker.runtime,
            LoginService(broker.runtime, runner=Runner(OK), clock=broker.clock),
            private.owner,
            allowed_origins=[ORIGIN],
            allowed_hosts=["private.test"],
            sessions=private.owner_sessions,
            log_buffer=buffer,
        )
        return httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url=ORIGIN)

    @pytest.mark.asyncio
    async def test_it_is_for_the_signed_in_owner_only(self, broker):
        async with self.make(broker, ["a line"]) as http:
            page = await http.get("/log")
            api = await http.get("/api/log")

        assert page.status_code == 303 and page.headers["location"] == "/"
        assert api.status_code == 401

    @pytest.mark.asyncio
    async def test_the_page_is_filled_by_its_script_and_the_api_gives_what_is_new(self, broker):
        async with self.make(broker, ["started", "<script>alert(1)</script>"]) as http:
            await sign_in(http)
            page = (await http.get("/log")).text
            entries = (await http.get("/api/log")).json()["entries"]
            newer = (await http.get(f"/api/log?after={entries[0]['id']}")).json()["entries"]
            none = (await http.get(f"/api/log?after={entries[-1]['id']}")).json()["entries"]
            odd = (await http.get("/api/log?after=-1x")).json()["entries"]

        assert "<tbody></tbody>" in page and "alert(1)" not in page
        assert not re.search(r"<script(?![^>]*\bsrc=)", page)
        assert 'id="technical" type="checkbox"' in page and "Show technical lines" in page
        assert "Copy log" not in page
        assert [entry["detail"].split(": ")[1] for entry in entries] == [
            "started",
            "<script>alert(1)</script>",
        ]
        assert newer == entries[1:] and none == [] and odd == entries

    @pytest.mark.asyncio
    async def test_the_script_only_adds_rows_and_never_writes_markup(self, broker):
        async with self.make(broker, []) as http:
            script = (await http.get("/static/log.js")).text
        assert "innerHTML" not in script and "rows.append(" in script
        assert "box.textContent" not in script and "rows.textContent" not in script

    @pytest.mark.asyncio
    async def test_a_broker_with_no_buffer_says_so(self, private):
        async with private.client() as http:
            await sign_in(http)
            page = (await http.get("/log")).text
            api = await http.get("/api/log")

        assert "keeps no log" in page and api.status_code == 404

    @pytest.mark.asyncio
    async def test_with_no_buffer_the_api_still_asks_for_a_sign_in_first(self, private):
        async with private.client() as http:
            assert (await http.get("/api/log")).status_code == 401
