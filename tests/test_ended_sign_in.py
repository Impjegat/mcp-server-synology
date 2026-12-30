"""When a sign-in ends, the owner is told: at once, and why.

What happened on the real NAS (2026-12-30): the NAS ended a session 33 minutes after the
sign-in. The call that found out left no request to sign in, so there was no bar on the
Clients page and no notification, and the log did not say what the NAS had answered. The
first call, made without `nas_name`, had failed as if no device had been meant.
"""

import logging

import pytest

from tests.broker_support import BASE_URLS, Broker
from tests.network_support import ScriptedNas, dsm_error, dsm_ok

LIST_SHARES = ("SYNO.FileStation.List", "list_share")
CHECK = ("SYNO.FileStation.Info", "get")
LIMITS = {"idle_seconds": 3600, "absolute_seconds": 28800}


def _broker(monkeypatch, nas=("nas1",)):
    clients = {"alice": {"nas": list(nas), "tools": ["list_shares"]}}
    return Broker(monkeypatch, clients, restricted_mode=False, session=LIMITS)


async def _list(broker, **arguments):
    return await broker.runtime.call_tool("alice", "list_shares", arguments)


@pytest.fixture
def log(caplog):
    caplog.set_level(logging.INFO, logger="synology-activity")
    return lambda: [r.activity_text for r in caplog.records if hasattr(r, "activity_text")]


class TestTheNasEndsASession:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "code, why", [(106, "timed out"), (107, "same account"), (119, "no longer knows")]
    )
    async def test_the_owner_is_asked_by_the_call_that_finds_out(self, monkeypatch, log, code, why):
        broker = _broker(monkeypatch)
        broker.sign_in("alice")
        ScriptedNas({LIST_SHARES: dsm_error(code), CHECK: dsm_error(code)}).install(monkeypatch)

        result = await _list(broker, nas_name="nas1")

        assert result.content[0].text.startswith("AUTHENTICATION_REQUIRED")
        assert str(code) not in result.content[0].text
        assert broker.sessions.pending("alice", "nas1") is not None
        assert broker.sessions.counts(0)["waiting"] == 1
        (line,) = [text for text in log() if "no longer accepts" in text]
        assert why in line and f"code {code}" in line

    @pytest.mark.asyncio
    async def test_a_late_refusal_of_an_older_session_asks_for_nothing(self, monkeypatch, log):
        broker = _broker(monkeypatch)
        old = broker.sign_in("alice")
        broker.sign_in("alice", session_id="SID-2")

        broker.runtime.bridge_for("alice").lost(BASE_URLS["nas1"], old.generation, "why")

        assert broker.sessions.get("alice", "nas1", touch=False).session_id == "SID-2"
        assert broker.sessions.pending("alice", "nas1") is None
        assert log() == []


class TestABrokerLimitEndsASession:
    @pytest.mark.parametrize(
        "uses, why",
        [(0, "it was not used for 1 h"), (15, "it reached its limit of 8 h")],
    )
    def test_the_log_says_which(self, monkeypatch, log, uses, why):
        broker = _broker(monkeypatch)
        broker.sign_in("alice")
        for _ in range(uses):
            broker.clock.advance(1800)
            assert broker.sessions.get("alice", "nas1") is not None
        broker.clock.advance(3600 if not uses else 1800)

        broker.runtime.reap_expired()
        broker.runtime.reap_expired()

        (line,) = log()
        assert "Signed alice out of" in line and line.endswith(why)
        assert broker.logged_out.wait(5)
        # Nobody needs it now: the owner is asked when a client does.
        assert broker.sessions.pending("alice", "nas1") is None


class TestACallThatNamesNoDevice:
    @pytest.mark.asyncio
    async def test_the_first_one_after_a_sign_in_works(self, monkeypatch):
        broker = _broker(monkeypatch, nas=("nas1", "nas2"))
        broker.sign_in("alice", "nas2")
        nas = ScriptedNas({LIST_SHARES: dsm_ok({"shares": []})}).install(monkeypatch)

        result = await _list(broker)

        assert result.is_error is False
        assert nas.count(*LIST_SHARES) == 1

    @pytest.mark.asyncio
    async def test_it_asks_for_a_sign_in_when_there_is_only_one_device(self, monkeypatch):
        broker = _broker(monkeypatch)

        result = await _list(broker)

        assert result.content[0].text.startswith("AUTHENTICATION_REQUIRED")
        assert broker.sessions.pending("alice", "nas1") is not None

    @pytest.mark.asyncio
    async def test_it_is_not_guessed_among_several(self, monkeypatch):
        broker = _broker(monkeypatch, nas=("nas1", "nas2"))
        assert "No nas_name" in (await _list(broker)).content[0].text
        broker.sign_in("alice", "nas1")
        broker.sign_in("alice", "nas2", session_id="SID-2")
        assert "More than one NAS" in (await _list(broker)).content[0].text
        assert broker.sessions.counts(0)["waiting"] == 0
