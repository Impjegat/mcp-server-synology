"""What a NAS is called: the owner's name, else its model, else its id, and how the
model gets there. The id ("nas1") keeps working wherever a name is accepted."""

import json
import re

import pytest

from broker.identity import IdentityLearner, read_identity
from nas_names import clean_name, nas_labels, resolve_nas
from private_auth.login import LoginService
from tests.broker_support import Broker
from tests.test_private_app import OK, FakeOwner, Private, Runner, csrf, sign_in


def nas(host="a.test", **fields):
    return {"base_url": f"https://{host}:5001", "username": "AI", "verify_ssl": True, **fields}


class TestNames:
    @pytest.mark.parametrize("text", ["DS923+", "RS1221RP+", "Office NAS", "Home (attic)", "x"])
    def test_ordinary_names_are_kept(self, text):
        assert clean_name(f" {text} ") == text

    @pytest.mark.parametrize(
        "text",
        ["", "  ", None, 7, "<b>x</b>", 'a"b', "a\nb", "a\u202eb", "-x", "x" * 41, "a/b", "a;b"],
    )
    def test_anything_else_is_not_a_name(self, text):
        assert clean_name(text) == ""

    def test_the_owners_name_wins_then_the_model_then_the_id(self):
        configs = {
            "nas1": nas(name="Office", model="DS923+"),
            "nas2": nas(model="DS220+"),
            "nas3": nas(),
        }
        assert nas_labels(configs) == {"nas1": "Office", "nas2": "DS220+", "nas3": "nas3"}
        assert nas_labels(configs, unnamed="Synology NAS")["nas3"] == "Synology NAS"

    def test_two_of_one_model_are_told_apart(self):
        by_host_name = {
            "nas1": nas(model="DS923+", hostname="Office"),
            "nas2": nas(model="DS923+", hostname="Attic"),
        }
        assert nas_labels(by_host_name) == {"nas1": "DS923+ (Office)", "nas2": "DS923+ (Attic)"}
        by_address = {"nas1": nas("a.test", model="DS923+"), "nas2": nas("b.test", model="ds923+")}
        assert nas_labels(by_address) == {"nas1": "DS923+ (a.test)", "nas2": "ds923+ (b.test)"}
        alike = {"nas1": nas(model="DS923+"), "nas2": nas(model="DS923+")}
        assert nas_labels(alike) == {"nas1": "DS923+ (nas1)", "nas2": "DS923+ (nas2)"}

    def test_a_name_that_is_another_nas_id_never_means_the_wrong_one(self):
        configs = {"nas1": nas("a.test", model="DS923+"), "nas2": nas("b.test", name="nas1")}
        assert nas_labels(configs)["nas2"] == "nas1 (b.test)"
        assert resolve_nas(configs, "nas1") == "nas1"

    def test_a_name_and_an_id_both_find_the_nas_and_only_an_allowed_one(self):
        configs = {"nas1": nas(model="DS923+"), "nas2": nas("b.test", model="DS220+")}
        assert resolve_nas(configs, "DS923+") == "nas1"
        assert resolve_nas(configs, " ds923+ ") == "nas1"
        assert resolve_nas(configs, "nas1") == "nas1"
        assert resolve_nas(configs, "DS220+", ["nas1"]) is None
        assert resolve_nas(configs, "DS1", None) is None
        assert resolve_nas(configs, None) is None


class Saves(list):
    def __call__(self, alias, fields):
        self.append((alias, fields))
        return True


class TestLearning:
    def learner(self, configs, *replies):
        saves, calls, queue = Saves(), [], list(replies)

        def reader(*args):
            calls.append(args)
            reply = queue.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return reply

        return (
            IdentityLearner(configs, saves, reader=reader, background=False),
            saves,
            calls,
        )

    def test_the_model_is_read_once_and_saved(self):
        configs = {"nas1": nas()}
        learner, saves, calls = self.learner(configs, {"model": "DS923+", "hostname": "Home"})
        for _ in range(3):  # three clients signed in with one password
            learner.signed_in("nas1", "SID", "TOK")
        assert calls == [("https://a.test:5001", "SID", "TOK", True)]
        # One with no name yet is called "Synology" until the owner says otherwise.
        assert saves == [("nas1", {"model": "DS923+", "hostname": "Home", "name": "Synology"})]
        assert nas_labels(configs) == {"nas1": "Synology"}

    @pytest.mark.parametrize("known", [{"model": "DS918+"}, {"name": "Office"}])
    def test_one_that_already_goes_by_a_name_or_its_model_keeps_that(self, known):
        configs = {"nas1": nas(**known)}
        learner, saves, _ = self.learner(configs, {"model": "DS923+"})
        learner.signed_in("nas1", "SID", None)
        assert saves == [("nas1", {"model": "DS923+"})]

    def test_nothing_is_written_when_nothing_changed(self):
        learner, saves, _ = self.learner({"nas1": nas(model="DS923+")}, {"model": "DS923+"})
        learner.signed_in("nas1", "SID", None)
        assert saves == []

    def test_a_failure_says_nothing_secret_and_is_tried_again_next_time(self, caplog):
        configs = {"nas1": nas()}
        learner, saves, _ = self.learner(
            configs, RuntimeError("_sid=SECRET-SID"), {"model": "DS923+"}
        )
        learner.signed_in("nas1", "SECRET-SID", None)
        assert saves == [] and "SECRET-SID" not in caplog.text
        learner.signed_in("nas1", "SID", None)
        assert configs["nas1"]["model"] == "DS923+"

    def test_an_answer_about_an_address_the_nas_no_longer_has_is_dropped(self):
        configs = {"nas1": nas()}

        def reader(*_):
            configs["nas1"]["base_url"] = "https://other.test:5001"
            return {"model": "DS923+"}

        saves = Saves()
        IdentityLearner(configs, saves, reader=reader, background=False).signed_in(
            "nas1", "S", None
        )
        assert saves == [] and "model" not in configs["nas1"]

    @pytest.mark.parametrize("core_works", [True, False])
    def test_what_is_asked_of_the_nas(self, monkeypatch, core_works):
        from utils.synology_api import SynologyAPIClient

        asked = []

        def get(self, api, method, version=1, extra_params=None):
            asked.append((api, method, version))
            if api == "SYNO.Core.System" and not core_works:
                return {"success": False, "error": {"code": 105}}
            if api == "SYNO.FileStation.Info":
                return {"success": True, "data": {"hostname": "<script>"}}
            return {"success": True, "data": {"model": "DS923+", "serial": "S"}}

        monkeypatch.setattr(SynologyAPIClient, "get", get)
        assert read_identity("https://a.test:5001", "SID", None, True) == {"model": "DS923+"}
        assert (("SYNO.DSM.Info", "getinfo", 2) in asked) is not core_works


CLIENTS = {
    "alice": {"nas": ["nas1"], "folders": {"nas1": ["/docs"]}},
    "bob": {"nas": ["nas1", "nas2"]},
}


@pytest.fixture
def broker(monkeypatch):
    made = Broker(monkeypatch, CLIENTS)
    made.nas_configs["nas1"]["model"] = "DS923+"
    return made


class TestWhatIsShown:
    @pytest.mark.asyncio
    async def test_there_is_one_tab_per_nas_with_its_own_client_list(self, broker):
        private = Private(broker, Runner(OK), FakeOwner())
        async with private.client() as http:
            await sign_in(http)
            page = (await http.get("/")).text
            state = (await http.get("/api/state")).json()
        tabs = re.findall(r'role="tab" [^>]*data-nas="(\w+)"[^>]*>([^<]+)</button>', page)
        assert tabs == [("nas1", "DS923+"), ("nas2", "Synology")]
        first, second = page.split('role="tabpanel"')[1:]
        assert " hidden>" not in first.split(">")[0] + ">" and " hidden" in second.split(">")[0]
        assert re.findall(r'<tr data-client="(\w+)"', first) == ["alice", "bob"]
        assert re.findall(r'<tr data-client="(\w+)"', second) == ["bob"]
        assert re.findall(r'<th scope="col"[^>]*>([^<]+)</th>', first) == [
            "Client",
            "NAS account",
            "Folders",
            "Expiry date",
            "State",
        ]
        assert state["nas"]["nas1"] == {
            "name": "DS923+",
            "accounts": ["reader"],
            "waiting": False,
        }

    @pytest.mark.asyncio
    async def test_the_sign_in_page_and_the_log_use_the_name(self, broker, caplog):
        caplog.set_level("INFO")
        private = Private(broker, Runner(OK), FakeOwner())
        async with private.client() as http:
            await sign_in(http)
            token = await csrf(http)
            pending = broker.sessions.begin_pending("alice", "nas1")
            page = (await http.get(f"/login/{pending.request_id}")).text
            await http.post(
                f"/login/{pending.request_id}",
                headers={"Origin": "https://private.test"},
                data={"csrf": token, "password": "p"},
            )
        assert "<dt>Device</dt><dd>DS923+</dd>" in page
        assert "succeeded for alice on DS923+" in caplog.text

    @pytest.mark.asyncio
    async def test_a_completed_sign_in_is_what_teaches_the_model(self, broker):
        told = []
        for reply in (OK, {"ok": False, "code": "400"}):
            service = LoginService(
                broker.runtime, runner=Runner(reply), on_signed_in=lambda *a: told.append(a)
            )
            await service.attempt(broker.sessions.begin_pending("alice", "nas1"), password="p")
        assert told == [("nas1", "SID-FROM-WORKER", "TOK-FROM-WORKER")]

    @pytest.mark.asyncio
    async def test_ai_clients_see_the_name_and_may_use_the_name_or_the_id(self, broker):
        executor = broker.runtime.executor_for("alice")
        listed = json.loads((await executor._handle_list_nas({}))[0].text)
        assert [entry["nas_name"] for entry in listed] == ["DS923+"]
        assert "DS923+" in (await executor._handle_status({}))[0].text
        url = broker.nas_configs["nas1"]["base_url"]
        assert executor._find_base_url({"nas_name": "DS923+"}) == url
        assert executor._find_base_url({"nas_name": "nas1"}) == url

    @pytest.mark.asyncio
    async def test_a_name_reaches_no_nas_the_client_may_not_use(self, broker):
        broker.nas_configs["nas2"]["model"] = "DS220+"
        executor = broker.runtime.executor_for("alice")
        with pytest.raises(Exception, match="not found") as refused:
            executor._find_base_url({"nas_name": "DS220+"})
        assert "Available: ['DS923+']" in str(refused.value)


class TestSaving:
    def test_only_the_names_change_and_they_are_read_back(self, tmp_path, monkeypatch):
        import config as config_module

        path = tmp_path / "settings.json"
        before = {
            "synology": {"nas1": {"host": "a.test", "username": "AI", "note": "n"}},
            "server": {"verify_ssl": True},
        }
        path.write_text(json.dumps(before))
        path.chmod(0o600)
        monkeypatch.setattr(config_module, "SETTINGS_FILE", path)
        monkeypatch.setenv("SYNOLOGY_AUTH_MODE", "broker")
        cfg = config_module.SynologyConfig()

        assert cfg.save_nas_identity("nas1", {"model": "DS923+"}) is True
        before["synology"]["nas1"]["model"] = "DS923+"
        assert json.loads(path.read_text()) == before
        assert config_module.SynologyConfig().nas_configs["nas1"]["model"] == "DS923+"
        assert cfg.save_nas_identity("nas9", {"model": "DS923+"}) is False
        with pytest.raises(ValueError):
            cfg.save_nas_identity("nas1", {"password": "x"})
