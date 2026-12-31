"""The NAS's own Logout timer decides how long a sign-in may be unused.

On the real NAS (2026-12-31) DSM ended an unused session by its Logout timer of 15
minutes while the broker's own limit said 60, so the broker's limit promised something it
could not keep. It now goes by the NAS's timer, which it reads at each sign-in.
"""

import asyncio
import json
import logging

import pytest

from broker.identity import IdentityLearner, read_logout_timer
from broker.policy import PolicyError
from nas_names import clean_minutes
from tests.broker_support import Broker
from tests.network_support import ScriptedNas, dsm_error, dsm_ok
from tests.test_private_app import sign_in
from tests.test_private_settings import rig  # noqa: F401

LIMITS = {"idle_seconds": 3600, "absolute_seconds": 28800}
TIMER = ("SYNO.Core.Security.DSM", "get")
CLIENTS = {"alice": {"nas": ["nas1", "nas2"], "tools": ["list_shares"]}}


@pytest.fixture
def broker(monkeypatch):
    made = Broker(monkeypatch, CLIENTS, session=LIMITS)
    made.nas_configs["nas1"]["logout_minutes"] = 15
    return made


class TestTheLimit:
    def test_each_nas_goes_by_its_own_timer_and_the_policy_fills_in(self, broker, caplog):
        caplog.set_level(logging.INFO, logger="synology-activity")
        broker.sign_in("alice", "nas1")
        broker.sign_in("alice", "nas2", session_id="SID-2")
        assert broker.sessions.status("alice")["nas1"]["idle_seconds_left"] == 900
        assert broker.sessions.status("alice")["nas2"]["idle_seconds_left"] == 3600

        broker.clock.advance(900)
        broker.runtime.reap_expired()

        assert list(broker.sessions.status("alice")) == ["nas2"]
        (line,) = [r.activity_text for r in caplog.records if hasattr(r, "activity_text")]
        assert line.endswith("it was not used for 15 min, which is the Logout timer of the NAS")

    def test_a_longer_timer_than_the_policys_limit_holds_up_to_the_total(self, broker):
        broker.nas_configs["nas1"]["logout_minutes"] = 65535
        broker.sign_in("alice")
        broker.clock.advance(28799)
        assert broker.sessions.get("alice", "nas1", touch=False) is not None
        broker.clock.advance(1)
        assert broker.sessions.get("alice", "nas1", touch=False) is None


class TestALongCall:
    def test_it_is_not_cut_off_and_the_idle_time_starts_when_it_is_done(self, broker):
        broker.sign_in("alice")
        with broker.sessions.call_running("alice"):
            broker.sessions.get("alice", "nas1")
            broker.clock.advance(3000)
            broker.runtime.reap_expired()
            assert broker.sessions.get("alice", "nas1", touch=False) is not None
        broker.clock.advance(899)
        assert broker.sessions.get("alice", "nas1", touch=False) is not None
        broker.clock.advance(1)
        assert broker.sessions.get("alice", "nas1", touch=False) is None

    def test_it_neither_revives_nor_keeps_a_session_it_does_not_use(self, broker):
        broker.sign_in("alice")
        broker.clock.advance(900)
        with broker.sessions.call_running("alice"):
            assert broker.sessions.get("alice", "nas1") is None
        broker.sign_in("alice")
        broker.clock.advance(1)
        with broker.sessions.call_running("alice"):
            broker.clock.advance(899)
            assert broker.sessions.get("alice", "nas1", touch=False) is None

    def test_it_does_not_outlive_the_limit_in_all(self, broker):
        broker.sign_in("alice")
        with broker.sessions.call_running("alice"):
            broker.sessions.get("alice", "nas1")
            broker.clock.advance(28800)
            assert broker.sessions.get("alice", "nas1") is None

    @pytest.mark.asyncio
    async def test_a_tool_call_counts_as_one_also_when_it_is_stopped(self, broker, monkeypatch):
        broker.sign_in("alice")
        executor = broker.runtime.executor_for("alice")

        async def slow(name, arguments):
            broker.sessions.get("alice", "nas1")
            broker.clock.advance(2000)
            assert "nas1" in broker.sessions.status("alice")
            raise asyncio.CancelledError

        monkeypatch.setattr(executor, "_call_tool", slow)
        with pytest.raises(asyncio.CancelledError):
            await broker.runtime.call_tool("alice", "list_shares", {})
        assert broker.sessions.status("alice")["nas1"]["idle_seconds_left"] == 900
        assert broker.sessions._running == {}


class TestReadingIt:
    def read(self, monkeypatch, *replies):
        nas = ScriptedNas({TIMER: list(replies)}).install(monkeypatch)
        return read_logout_timer("https://a.test:5001", "SID", None, True), nas

    @pytest.mark.parametrize("said, minutes", [(15, 15), ("60", 60), (0, None), (True, None)])
    def test_the_minutes(self, monkeypatch, said, minutes):
        assert self.read(monkeypatch, dsm_ok({"timeout": said}))[0] == minutes

    def test_an_older_version_is_asked_for_and_a_refusal_is_not_a_timer(self, monkeypatch):
        minutes, nas = self.read(monkeypatch, dsm_error(104), dsm_ok({"timeout": 30}))
        assert minutes == 30 and nas.count(*TIMER) == 2
        for code in (102, 103, 105):
            assert self.read(monkeypatch, dsm_error(code))[0] is None

    @pytest.mark.parametrize("code", [100, 106, 117, 119, 407])
    def test_another_error_is_no_answer_and_keeps_what_is_known(self, broker, monkeypatch, code):
        nas = ScriptedNas({TIMER: dsm_error(code)}).install(monkeypatch)
        IdentityLearner(
            broker.nas_configs,
            lambda *_: pytest.fail("nothing is to be saved"),
            timer_reader=read_logout_timer,
            background=False,
        ).used("nas1", "SID", None)
        assert nas.count(*TIMER) == 1
        assert broker.nas_configs["nas1"]["logout_minutes"] == 15

    def test_what_is_no_number_of_minutes(self):
        for value in (None, "", "x", "-5", "²", 1.5, 65536, "9" * 5000):
            assert clean_minutes(value) is None

    def test_it_is_read_at_every_sign_in_and_kept_if_there_is_no_answer(self):
        configs = {"nas1": {"base_url": "https://a.test:5001", "model": "DS923+"}}
        replies, saves = [15, 15, ConnectionError("SECRET"), 60, None], []

        def timer(*_):
            reply = replies.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return reply

        def save(nas, fields):
            saves.append(fields)
            return True

        learner = IdentityLearner(
            configs, save, reader=lambda *_: {}, timer_reader=timer, background=False
        )
        seen = []
        while replies:
            learner.signed_in("nas1", "SID", None)
            seen.append(configs["nas1"].get("logout_minutes"))
        assert seen == [15, 15, 15, 60, None]
        assert [f["logout_minutes"] for f in saves] == [15, 60, None]

    @pytest.mark.asyncio
    async def test_a_change_in_dsm_counts_from_the_next_call(self, broker, monkeypatch):
        ScriptedNas({("SYNO.FileStation.List", "list_share"): dsm_ok({"shares": []})}).install(
            monkeypatch
        )
        asked = []

        def timer(*arguments):
            asked.append(arguments[1])
            return 60

        learner = IdentityLearner(
            broker.nas_configs,
            lambda *_: True,
            timer_reader=timer,
            background=False,
            clock=broker.clock,
        )
        broker.runtime.on_used = learner.used
        broker.sign_in("alice")
        for _ in range(3):
            await broker.runtime.call_tool("alice", "list_shares", {"nas_name": "nas1"})
        assert asked == ["SID-1"]  # once a minute at most
        assert broker.sessions.status("alice")["nas1"]["idle_seconds_left"] == 3600
        broker.clock.advance(60)
        await broker.runtime.call_tool("alice", "list_shares", {"nas_name": "nas1"})
        assert len(asked) == 2


class TestKeepingIt:
    def test_it_is_saved_loaded_and_taken_out(self, monkeypatch, tmp_path):
        import config as module

        path = tmp_path / "settings.json"
        path.write_text(json.dumps({"synology": {"nas1": {"host": "a.test", "x": 1}}}))
        path.chmod(0o600)
        monkeypatch.setattr(module, "SETTINGS_FILE", path)
        made = module.SynologyConfig.__new__(module.SynologyConfig)
        assert made.save_nas_identity("nas1", {"logout_minutes": 15})
        entry = json.loads(path.read_text())["synology"]["nas1"]
        assert entry == {"host": "a.test", "x": 1, "logout_minutes": 15}
        assert made._entry_extras(entry)["logout_minutes"] == 15
        assert "logout_minutes" not in made._entry_extras({"logout_minutes": "soon"})
        assert made.save_nas_identity("nas1", {"logout_minutes": None})
        assert "logout_minutes" not in json.loads(path.read_text())["synology"]["nas1"]


class TestSettings:
    @pytest.mark.asyncio
    async def test_it_is_shown_per_nas_and_can_only_be_read(self, rig):  # noqa: F811
        rig.broker.nas_configs["nas1"].update(logout_minutes=15, name="DS923+")
        rig.broker.nas_configs["nas2"].update(name="DS220+")
        async with rig.client() as http:
            await sign_in(http)
            page = (await http.get("/settings")).text
        first, second = page.split('<details class="client" data-nas="')[1:]
        assert "<summary>DS923+</summary>" in first and "<summary>DS220+</summary>" in second
        assert 'type="number" value="15" disabled>' in first
        assert 'type="number" value="" disabled>' in second
        change = "To change this value please go on the DS923+, open the Control Panel &gt; "
        empty = "This fills in once a client has signed in to the DS220+."
        assert f'data-tip="{change}' in first and "This fills in" not in first
        assert f'data-tip="{empty}"' in second and "To change this value" not in second


class TestTimesPerNas:
    @pytest.mark.parametrize(
        "by_nas",
        [
            [],
            {"nas9": {}},
            {"nas1": 5},
            {"nas1": {"idle_seconds": 60}},
            {"nas1": {"absolute_seconds": 0}},
            {"nas1": {"absolute_seconds": True}},
            {"nas1": {"absolute_seconds": 7 * 86400 + 1}},
            {"nas1": {"pending_seconds": 86401}},
        ],
    )
    def test_mistakes_in_the_policy_are_refused(self, monkeypatch, by_nas):
        with pytest.raises(PolicyError, match="by_nas"):
            Broker(monkeypatch, CLIENTS, session={**LIMITS, "by_nas": by_nas})

    def test_a_request_is_kept_as_long_as_its_nas_says(self, monkeypatch):
        by_nas = {"nas2": {"pending_seconds": 60}}
        broker = Broker(monkeypatch, CLIENTS, session={**LIMITS, "by_nas": by_nas})
        for nas in ("nas1", "nas2"):
            broker.sessions.begin_pending("alice", nas)
        broker.clock.advance(60)
        assert broker.sessions.pending("alice", "nas1") is not None
        assert broker.sessions.pending("alice", "nas2") is None

    def test_a_session_ends_after_as_long_as_its_nas_says(self, monkeypatch):
        by_nas = {"nas2": {"absolute_seconds": 600}}
        broker = Broker(monkeypatch, CLIENTS, session={**LIMITS, "by_nas": by_nas})
        broker.sign_in("alice", "nas1")
        broker.sign_in("alice", "nas2", session_id="SID-2")
        assert broker.sessions.status("alice")["nas2"]["absolute_seconds_left"] == 600
        assert broker.sessions.counts(600)["sessions_ending_soon"] == 1
        broker.clock.advance(600)
        assert list(broker.sessions.status("alice")) == ["nas1"]
