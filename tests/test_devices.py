"""The NAS units the owner manages on the settings page, all of them in use at once:
adding, changing and removing one, and approving its certificate.

The rules: every action needs a passkey for exactly that action; a NAS that is removed
or moved ends what was open on it; a new NAS gives no client a folder or a file change;
and an address is never used unless its certificate verifies."""

import datetime
import ipaddress
import json
import re
import ssl
import threading
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, HTTPServer

import httpx2
import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from urllib3.connectionpool import HTTPConnectionPool

import config as config_module
from auth.synology_auth import SynologyAuth
from broker.errors import AuthorizationDenied
from broker.policy import DEFAULT_TOOLS, DELETE_TOOLS, WRITE_TOOLS, PolicyError, parse_policy
from broker.policy_store import PolicyStore
from mcp_server import _running_tool
from private_auth.app import create_private_app
from private_auth.devices import DeviceService, Probe, probe
from private_auth.login import LoginService
from private_auth.settings import SettingsError, SettingsService
from tests.broker_support import Broker
from tests.test_private_app import JSON_HEADERS, OK, ORIGIN, Runner, csrf, sign_in
from tests.test_private_settings import PROOF, ConfirmingOwner
from utils import nas_tls
from utils.nas_tls import pin_for
from utils.synology_api import SynologyAPIClient

# Taken before any fixture replaces it.
_REAL_URLOPEN = HTTPConnectionPool.urlopen

ALICE_TOOLS = sorted(DEFAULT_TOOLS | WRITE_TOOLS | DELETE_TOOLS | {"synology_container_start"})
CLIENTS = {
    "alice": {"nas": ["nas1"], "folders": {"nas1": ["/docs"]}, "tools": ALICE_TOOLS},
    "bob": {"nas": ["nas1"], "folders": {"nas1": ["/photos"]}},
}
NEW = {"action": "add", "host": "attic.test", "port": 5001, "name": "Attic"}


class World:
    def __init__(self, monkeypatch, tmp_path):
        from mcp_server import SynologyMCPServer

        self.broker = Broker(monkeypatch, CLIENTS, restricted_mode=False)
        self.runtime = self.broker.runtime
        folder = tmp_path / "synology-mcp"
        folder.mkdir()
        self.settings_file = folder / "settings.json"
        self.settings_file.write_text(
            json.dumps(
                {
                    "synology": {
                        "nas1": {
                            "host": "nas1.example.test",
                            "port": 5001,
                            "username": "reader",
                            "model": "DS923+",
                            "note": "kept",
                        }
                    },
                    "server": {"log_level": "INFO"},
                }
            )
        )
        self.settings_file.chmod(0o600)
        monkeypatch.setattr(config_module, "CONFIG_DIR", folder)
        monkeypatch.setattr(config_module, "SETTINGS_FILE", self.settings_file)
        monkeypatch.setenv("SYNOLOGY_AUTH_MODE", "broker")
        self.config = config_module.SynologyConfig()
        # One table, shared by everything, as in the broker.
        self.broker.nas_configs.clear()
        self.broker.nas_configs.update(self.config.nas_configs)
        self.config.nas_configs = self.broker.nas_configs
        self.policy_file = tmp_path / "broker-policy.json"
        self.policy_file.write_text(json.dumps(self.broker.document))
        registry = SynologyMCPServer()
        self.tools = set(registry._tool_registry)
        self.store = PolicyStore(
            self.policy_file, known_nas=self.config.nas_configs, known_tools=self.tools
        )
        self.probed = []
        self.answer = Probe("trusted")
        self.settings = SettingsService(
            self.store,
            self.runtime,
            registry._is_tool_allowed,
            levels=registry.tool_levels(),
            clock=self.broker.clock,
        )
        self.service = DeviceService(
            self.config,
            self.store,
            self.runtime,
            prober=self._probe,
            clock=self.broker.clock,
            settings=self.settings,
        )

    def _probe(self, host, port, verify):
        self.probed.append((host, port, verify))
        return self.answer

    def do(self, **request):
        prepared = self.service.prepare(request)
        return self.service.commit(prepared.digest) if prepared.digest else []

    def on_disk(self):
        return json.loads(self.settings_file.read_text())["synology"]

    def policy(self):
        return json.loads(self.policy_file.read_text())


@pytest.fixture
def world(monkeypatch, tmp_path):
    return World(monkeypatch, tmp_path)


class TestAdding:
    def test_a_new_nas_is_in_use_at_once_beside_the_others(self, world):
        before = world.runtime.policy.clients
        world.broker.sign_in("alice", "nas1")
        changes = world.do(**NEW)
        assert changes == [
            "Add Attic at attic.test, port 5001",
            "Every client may use it, with no folders until you add some",
        ]
        assert world.probed == [("attic.test", 5001, True)]
        assert world.on_disk()["nas2"] == {
            "host": "attic.test",
            "port": 5001,
            "name": "Attic",
        }
        assert world.on_disk()["nas1"]["note"] == "kept"
        for name, client in world.runtime.policy.clients.items():
            # What only reads, whatever it has on the other, and no folder.
            assert client.nas == {"nas1", "nas2"} and not client.folders.get("nas2")
            assert client.tools_on("nas2") == DEFAULT_TOOLS
            assert client.tools_on("nas1") == before[name].tools
            assert client.folders["nas1"] == before[name].folders["nas1"]
        assert world.broker.sessions.get("alice", "nas1") is not None
        assert [d["label"] for d in world.service.view()["devices"]] == ["DS923+", "Attic"]
        # And it is there after a restart.
        assert config_module.SynologyConfig().nas_configs["nas2"]["base_url"] == (
            "https://attic.test:5001"
        )

    @pytest.mark.parametrize(
        "change",
        [
            {"host": "https://attic.test"},
            {"host": "attic.test/x"},
            {"host": "a..b"},
            {"host": "user@attic.test"},
            {"host": ""},
            {"port": 0},
            {"port": 70000},
            {"port": "5001"},
            {"port": True},
            {"name": "<b>"},
            {"name": "ds923+"},
            {"name": "nas1"},
            {"host": "NAS1.example.test"},
        ],
    )
    def test_what_is_not_an_address_or_a_free_name_is_refused_untried(self, world, change):
        with pytest.raises(SettingsError):
            world.service.prepare({**NEW, **change})
        assert world.probed == []

    def test_one_without_a_name_is_called_synology_until_it_has_one(self, world):
        world.do(**{**NEW, "name": ""})
        assert world.on_disk()["nas2"]["name"] == "Synology"
        assert world.runtime.nas_label("nas2") == "Synology"
        # The page shows an empty field, and its model does not become its name.
        assert world.service.view()["devices"][1]["name"] == ""
        world.config.nas_configs["nas2"]["model"] = "DS220+"
        assert world.runtime.nas_label("nas2") == "Synology"
        # A second one may be as well; the address tells them apart.
        world.do(**{**NEW, "name": " ", "host": "cellar.test"})
        labels = world.runtime.nas_labels()
        assert labels["nas3"] == "Synology (cellar.test)" and len(set(labels.values())) == 3

    @pytest.mark.parametrize("status", ["unreachable", "not_a_nas"])
    def test_an_address_that_is_no_nas_is_refused(self, world, status):
        world.answer = Probe(status)
        with pytest.raises(SettingsError, match="attic.test"):
            world.service.prepare(NEW)

    def test_an_untrusted_certificate_is_shown_and_kept_for_that_nas_only(self, world):
        world.answer = Probe("untrusted", PRINT, "It was issued for synology.")
        changes = world.do(**NEW)
        assert f"SHA-256 fingerprint: {PRINT}" in changes[1]
        assert "It was issued for synology." in changes[1]
        assert world.on_disk()["nas2"]["certificate_sha256"] == PRINT
        pin = "pin-sha256:" + "ab" * 32
        assert world.config.nas_configs["nas2"]["verify_ssl"] == pin
        assert world.config.verify_for("https://attic.test:5001") == pin
        assert world.config.verify_for("https://nas1.example.test:5001") is True
        assert config_module.SynologyConfig().nas_configs["nas2"]["verify_ssl"] == pin

    def test_an_id_that_the_policy_still_mentions_is_not_used_again(self, world):
        document = world.policy()
        document["clients"]["alice"]["folders"]["nas2"] = ["/old"]
        world.policy_file.write_text(json.dumps(document))
        world.policy_file.write_text(json.dumps(document))
        assert world.service._free_id() == "nas3"

    def test_a_policy_that_cannot_be_saved_leaves_a_device_no_client_can_use(
        self, world, monkeypatch
    ):
        prepared = world.service.prepare(NEW)

        def fail(*_, **__):
            raise OSError

        monkeypatch.setattr(world.store, "save", fail)
        with pytest.raises(SettingsError, match="could not be written"):
            world.service.commit(prepared.digest)
        assert all(client.nas == {"nas1"} for client in world.runtime.policy.clients.values())


class TestSeveralInUse:
    """Two devices at once: what a client has on one says nothing about the other."""

    @pytest.fixture
    def both(self, world):
        world.do(**NEW)
        world.settings.commit(
            world.settings.prepare(
                {
                    "clients": {
                        "alice": {
                            "folders": {"nas2": [{"path": "/new", "write": False, "delete": False}]}
                        },
                        "bob": {
                            "folders": {"nas2": [{"path": "/new", "write": True, "delete": False}]}
                        },
                    }
                }
            ).digest
        )
        return world

    def test_access_and_folders_are_kept_apart(self, both):
        clients = both.runtime.policy.clients
        assert clients["bob"].tools_on("nas2") >= WRITE_TOOLS
        assert not clients["bob"].tools_on("nas1") & WRITE_TOOLS
        assert clients["alice"].tools_on("nas1") >= WRITE_TOOLS | DELETE_TOOLS
        assert clients["alice"].tools_on("nas2") == DEFAULT_TOOLS
        assert clients["bob"].folders == {"nas1": ("/photos",), "nas2": ("/new",)}
        assert both.policy()["restricted_mode"] is False

    @pytest.mark.asyncio
    async def test_a_tool_given_on_one_device_is_refused_on_the_other(self, both, monkeypatch):
        both.broker.sign_in("alice", "nas1", session_id="S1")
        both.broker.sign_in("alice", "nas2", session_id="S2")
        monkeypatch.setattr("mcp_server.config.restricted_mode", False)
        executor = both.runtime.executor_for("alice")
        ran = []

        async def handler(arguments):
            ran.append(executor._get_base_url(arguments))
            return []

        for tool in ("create_file", "synology_container_start"):
            executor._tool_registry[tool] = handler
            arguments = {
                "create_file": {"path": "/new/a", "content": ""},
                "synology_container_start": {"name": "x"},
            }[tool]
            refused = await both.runtime.call_tool(
                "alice", tool, {**arguments, "nas_name": "Attic"}
            )
            assert refused.is_error and "not permitted" in refused.content[0].text, tool
            allowed = await both.runtime.call_tool(
                "alice", tool, {**arguments, "nas_name": "DS923+"}
            )
            assert not allowed.is_error, allowed.content[0].text
        assert ran == ["https://nas1.example.test:5001"] * 2

    def test_a_call_whose_tool_is_not_known_gets_no_address(self, both):
        both.broker.sign_in("alice", "nas1", session_id="S1")
        executor = both.runtime.executor_for("alice")
        executor._refresh_sessions()
        named = {"nas_name": "nas1"}
        assert executor._find_base_url(named) == "https://nas1.example.test:5001"
        with pytest.raises(AuthorizationDenied, match="not permitted"):
            executor._get_base_url(named)
        # A bare thread does not inherit the running tool: it is refused, not let through.
        running = _running_tool.set("list_directory")
        try:
            assert executor._get_base_url(named) == "https://nas1.example.test:5001"
            with ThreadPoolExecutor(1) as pool:
                with pytest.raises(AuthorizationDenied, match="not permitted"):
                    pool.submit(executor._get_base_url, named).result(5)
        finally:
            _running_tool.reset(running)

    @pytest.mark.asyncio
    async def test_with_both_signed_in_a_call_must_say_which(self, both):
        both.broker.sign_in("alice", "nas1", session_id="S1")
        both.broker.sign_in("alice", "nas2", session_id="S2")
        executor = both.runtime.executor_for("alice")
        executor._refresh_sessions()
        with pytest.raises(Exception, match=r"Say which with nas_name.*DS923\+.*Attic"):
            executor._get_base_url({})

    @pytest.mark.asyncio
    async def test_an_ai_client_is_told_the_account_it_uses_on_each(self, both):
        assert both.config.save_account("nas2", "alice", "AI-Attic") is True
        text = (await both.runtime.executor_for("alice")._handle_list_nas({}))[0].text
        listed = {entry["nas_name"]: entry["username"] for entry in json.loads(text)}
        assert listed == {"DS923+": "reader", "Attic": "AI-Attic"}


class TestAccounts:
    def test_a_clients_account_is_kept_with_the_device_and_is_there_after_a_restart(self, world):
        assert world.runtime.account_for("alice", "nas1") == "reader"
        assert world.config.save_account("nas1", "alice", " AI ") is True
        assert world.on_disk()["nas1"]["accounts"] == {"alice": "AI"}
        assert world.on_disk()["nas1"]["note"] == "kept"
        assert world.runtime.account_for("alice", "nas1") == "AI"
        assert world.runtime.account_for("bob", "nas1") == "reader"
        assert config_module.SynologyConfig().nas_configs["nas1"]["accounts"] == {"alice": "AI"}
        # Changing the device keeps it.
        world.do(action="edit", nas="nas1", host="10.0.0.9", port=5001, name="DS923+")
        assert world.runtime.account_for("alice", "nas1") == "AI"

    def test_one_that_cannot_be_saved_is_remembered_until_the_broker_stops(
        self, world, monkeypatch
    ):
        monkeypatch.setattr(world.config, "_atomic_write_settings", lambda data: False)
        assert world.config.save_account("nas1", "alice", "AI") is False
        assert world.runtime.account_for("alice", "nas1") == "AI"
        assert "accounts" not in world.on_disk()["nas1"]

    def test_what_is_no_account_in_the_file_is_passed_over(self, world):
        document = json.loads(world.settings_file.read_text())
        document["synology"]["nas1"]["accounts"] = {"alice": 5, "bob": "AI", "x": "a\nb"}
        world.settings_file.write_text(json.dumps(document))
        assert config_module.SynologyConfig().nas_configs["nas1"]["accounts"] == {"bob": "AI"}


class TestChanging:
    EDIT = {
        "action": "edit",
        "nas": "nas1",
        "host": "nas1.example.test",
        "port": 5001,
        "name": "DS923+",
    }

    def test_a_new_name_ends_nothing_and_needs_no_connection(self, world):
        world.broker.sign_in("alice", "nas1")
        assert world.do(**{**self.EDIT, "name": "Office"}) == ["DS923+: called Office"]
        assert world.probed == [] and world.runtime.nas_label("nas1") == "Office"
        assert world.broker.sessions.get("alice", "nas1") is not None
        assert world.do(**self.EDIT) == ["Office: called DS923+"]
        assert world.service.prepare(self.EDIT).digest == ""
        assert world.do(**{**self.EDIT, "name": ""}) == ["DS923+: called Synology"]
        assert world.runtime.nas_label("nas1") == "Synology"

    def test_one_listed_before_names_were_asked_for_keeps_being_called_by_its_model(self, world):
        assert world.service.view()["devices"][0]["name"] == "DS923+"
        assert world.service.prepare(self.EDIT).digest == ""

    def test_another_address_ends_its_sessions_at_the_old_one(self, world):
        world.broker.sign_in("alice", "nas1")
        assert "Sessions on DS923+ end" in world.do(**{**self.EDIT, "host": "10.0.0.9"})
        assert world.runtime.nas_label("nas1") == "DS923+"  # its name outlives its model
        assert world.broker.sessions.get("alice", "nas1") is None
        assert world.broker.logged_out.wait(5)
        assert world.broker.logouts == [("https://nas1.example.test:5001", "SID-1")]

    def test_another_address_is_tried_and_its_model_asked_again(self, world):
        world.do(**{**self.EDIT, "host": "10.0.0.9"})
        assert world.probed == [("10.0.0.9", 5001, True)]
        assert "model" not in world.on_disk()["nas1"]
        executor = world.runtime.executor_for("alice")
        assert executor._find_base_url({"nas_name": "nas1"}) == "https://10.0.0.9:5001"

    def test_a_logout_at_the_old_address_uses_the_certificate_it_had(self, world):
        world.answer = Probe("untrusted", PRINT)
        world.do(action="certificate", nas="nas1")
        own = world.config.nas_configs["nas1"]["verify_ssl"]
        world.answer = Probe("trusted")
        world.do(**{**self.EDIT, "host": "10.0.0.9"})
        assert world.runtime._verify_for("https://nas1.example.test:5001") == own
        assert world.runtime._verify_for("https://10.0.0.9:5001") is True
        assert "certificate_sha256" not in world.on_disk()["nas1"]

    def test_a_renewed_certificate_can_be_approved(self, world):
        assert world.do(action="certificate", nas="nas1") == []
        world.answer = Probe("untrusted", PRINT)
        assert PRINT in world.do(action="certificate", nas="nas1")[1]
        assert world.on_disk()["nas1"]["certificate_sha256"] == PRINT

    def test_checking_one_that_is_in_order_says_when_it_was_approved(self, world):
        def note():
            prepared = world.service.prepare({"action": "certificate", "nas": "nas1"})
            assert prepared.digest == "" and prepared.changes == []
            return prepared.note

        assert note() == "Certificate trusted"  # by an authority, so nothing was approved
        world.answer = Probe("untrusted", PRINT)
        world.do(action="certificate", nas="nas1")
        today = datetime.date.today()
        assert world.on_disk()["nas1"]["certificate_approved"] == today.isoformat()
        world.answer = Probe("trusted", self_signed=True)
        day = f"{today.day} {today:%B %Y}"
        assert note() == f"Self-signed certificate, approved {day}"
        world.answer = Probe("trusted")
        assert note() == f"Certificate, approved {day}"
        # Approved by an earlier version, which did not keep the day.
        entry = {"certificate_sha256": PRINT, "certificate_approved": None}
        assert world.config.change_nas(
            "nas1", {**entry, "host": "nas1.example.test", "port": 5001}, new=False
        )
        world.answer = Probe("trusted", self_signed=True)
        assert note() == "Self-signed certificate, approved"

    def test_the_day_goes_with_the_certificate(self, world):
        world.answer = Probe("untrusted", PRINT)
        world.do(action="certificate", nas="nas1")
        world.do(**{**self.EDIT, "name": "Office"})
        assert "certificate_approved" in world.on_disk()["nas1"]
        world.answer = Probe("trusted")
        world.do(**{**self.EDIT, "host": "10.0.0.9", "name": "Office"})
        assert "certificate_approved" not in world.on_disk()["nas1"]

    def test_the_file_before_the_change_is_kept(self, world):
        before = world.settings_file.read_text()
        world.do(**NEW)
        assert world.settings_file.with_name("settings.json.previous").read_text() == before


class TestRemoving:
    def test_the_only_one_stays(self, world):
        with pytest.raises(SettingsError, match="only device"):
            world.service.prepare({"action": "remove", "nas": "nas1"})

    def test_it_goes_from_both_files_and_its_sessions_end(self, world):
        world.answer = Probe("untrusted", PRINT)
        world.do(**NEW)
        own = world.config.nas_configs["nas2"]["verify_ssl"]
        world.broker.sign_in("alice", "nas1", session_id="STAYS")
        world.broker.sign_in("alice", "nas2", session_id="GOES")
        waiting = world.broker.sessions.begin_pending("bob", "nas2")
        old = world.runtime.executor_for("alice")
        times = {nas: {"absolute_hours": 4} for nas in ("nas1", "nas2")}
        world.settings.commit(world.settings.prepare({"nas_sessions": times}).digest)
        assert world.do(action="remove", nas="nas2") == [
            "Remove Attic, with each client's folders and access there",
            "Sessions on Attic end",
        ]
        assert list(world.on_disk()) == ["nas1"]
        assert "nas2" not in json.dumps(world.policy())
        assert world.policy()["session"]["by_nas"] == {"nas1": {"absolute_seconds": 14400}}
        assert world.broker.logged_out.wait(5)
        assert world.broker.logouts == [("https://attic.test:5001", "GOES")]
        assert world.runtime._verify_for("https://attic.test:5001") == own
        assert world.broker.sessions.find_pending(waiting.request_id) is None
        assert world.broker.sessions.get("alice", "nas1") is not None
        # Refused by name and by id, and to a call that was already running.
        for name in ("Attic", "nas2"):
            with pytest.raises(Exception, match="not found"):
                world.runtime.executor_for("alice")._get_base_url({"nas_name": name})
        assert old.session_bridge.current("https://attic.test:5001") is None

    def test_the_first_one_can_go_once_there_is_another(self, world):
        world.do(**NEW)
        world.do(action="remove", nas="nas1")
        assert list(world.on_disk()) == ["nas2"]
        assert all(client.nas == {"nas2"} for client in world.runtime.policy.clients.values())

    def test_two_windows_cannot_remove_the_last_one(self, world):
        world.do(**NEW)
        first = world.service.prepare({"action": "remove", "nas": "nas1"})
        second = world.service.prepare({"action": "remove", "nas": "nas2"})
        world.service.commit(first.digest)
        with pytest.raises(SettingsError, match="Reload"):
            world.service.commit(second.digest)
        assert list(world.on_disk()) == ["nas2"]


class TestTheTwoSteps:
    def test_an_answer_is_good_once_and_not_for_long(self, world):
        prepared = world.service.prepare(NEW)
        world.service.commit(prepared.digest)
        with pytest.raises(SettingsError, match="expired"):
            world.service.commit(prepared.digest)
        late = world.service.prepare({"action": "remove", "nas": "nas2"})
        world.broker.clock.advance(121)
        with pytest.raises(SettingsError, match="expired"):
            world.service.commit(late.digest)

    @pytest.mark.parametrize(
        "request_",
        [None, [], {}, {"action": "x"}, {"action": ["add"]}, {"action": "connect", "nas": "nas1"}],
    )
    def test_anything_else_is_refused(self, world, request_):
        with pytest.raises(SettingsError):
            world.service.prepare(request_)

    def test_a_read_only_file_is_said_before_anything_is_tried(self, world, monkeypatch):
        monkeypatch.setattr(world.config, "settings_writable", lambda: False)
        with pytest.raises(SettingsError, match="read-only"):
            world.service.prepare(NEW)
        assert world.probed == []

    def test_a_failed_write_changes_nothing(self, world, monkeypatch):
        prepared = world.service.prepare(NEW)
        monkeypatch.setattr(world.config, "_atomic_write_settings", lambda data: False)
        with pytest.raises(SettingsError):
            world.service.commit(prepared.digest)
        assert list(world.config.nas_configs) == ["nas1"]


def _folder(path, write=False, delete=False):
    return {"path": path, "write": write, "delete": delete}


class TestOneSaveForADevice:
    """A device's name and address and its clients' folders are one change, with one
    passkey check."""

    EDIT = {"action": "edit", "nas": "nas1", "host": "nas1.example.test", "port": 5001}

    def test_a_name_and_folders_together(self, world):
        clients = {"alice": [_folder("/docs", True), _folder("/new")], "bob": []}
        changes = world.do(**self.EDIT, name="Office", clients=clients)
        assert changes[0] == "DS923+: called Office"
        assert (
            "alice on DS923+: /docs is now read and write (was read, write and delete)" in changes
        )
        assert "alice on DS923+: /new added, read only" in changes
        assert "bob on DS923+: /photos removed" in changes
        assert world.on_disk()["nas1"]["name"] == "Office"
        policy = world.runtime.policy.clients
        assert policy["alice"].folders["nas1"] == ("/docs", "/new")
        assert not policy["bob"].folders.get("nas1")
        assert world.probed == []  # the address is the same

    def test_folders_and_tools_together(self, world):
        tools = {"alice": ["synology_status", "synology_logout"]}
        changes = world.do(**self.EDIT, name="DS923+", clients={"alice": []}, tools=tools)
        assert "alice on DS923+: /docs removed" in changes
        assert any("Container Manager, turned off" in line for line in changes)
        alice = world.runtime.policy.clients["alice"]
        assert alice.allowed_tools("nas1") - DEFAULT_TOOLS == {"synology_logout"}
        assert "synology_ups" not in alice.allowed_tools("nas1")

    def test_only_folders_leave_the_device_file_alone(self, world):
        before = world.settings_file.read_bytes()
        world.broker.sign_in("alice", "nas1")
        world.do(**self.EDIT, name="DS923+", clients={"alice": [_folder("/other")]})
        assert world.settings_file.read_bytes() == before
        assert world.runtime.policy.clients["alice"].folders["nas1"] == ("/other",)
        assert world.broker.sessions.get("alice", "nas1") is not None

    def test_only_the_device_leaves_the_policy_file_alone(self, world):
        before = world.policy_file.read_bytes()
        clients = {"alice": [_folder("/docs", True, True)], "bob": [_folder("/photos")]}
        world.do(**self.EDIT, name="Office", clients={"bob": []})
        assert world.policy_file.read_bytes() != before
        before = world.policy_file.read_bytes()
        assert world.do(**self.EDIT, name="Attic", clients={**clients, "bob": []}) == [
            "Office: called Attic"
        ]
        assert world.policy_file.read_bytes() == before

    def test_the_folders_as_they_are_change_nothing(self, world):
        clients = {"alice": [_folder("/docs", True, True)], "bob": [_folder("/photos")]}
        # Bob's tools only read, and alice's do everything: that is what the page shows.
        prepared = world.service.prepare({**self.EDIT, "name": "DS923+", "clients": clients})
        assert prepared.digest == "" and prepared.changes == []

    def test_a_bad_folder_stops_all_of_it_before_the_network_is_asked(self, world):
        for clients in (
            {"alice": [_folder("no-slash")]},
            {"mallory": []},
            {"alice": "x"},
            [],
        ):
            request = {**self.EDIT, "host": "other.test", "name": "Office", "clients": clients}
            with pytest.raises(SettingsError):
                world.service.prepare(request)
        assert world.probed == [] and "name" not in world.on_disk()["nas1"]

    def test_a_policy_edited_meanwhile_changes_neither_file(self, world):
        request = {**self.EDIT, "name": "Office", "clients": {"alice": []}}
        digest = world.service.prepare(request).digest
        document = world.policy()
        document["session"] = {"idle_seconds": 300}
        world.policy_file.write_text(json.dumps(document))
        with pytest.raises(SettingsError):
            world.service.commit(digest)
        assert "name" not in world.on_disk()["nas1"]
        assert world.policy()["clients"]["alice"]["folders"] == {"nas1": ["/docs"]}

    def test_it_says_so_when_only_the_folders_could_be_saved(self, world, monkeypatch):
        request = {**self.EDIT, "name": "Office", "clients": {"alice": []}}
        digest = world.service.prepare(request).digest
        monkeypatch.setattr(world.config, "_atomic_write_settings", lambda data: False)
        with pytest.raises(SettingsError, match="may do was saved, but not the name"):
            world.service.commit(digest)
        assert not world.runtime.policy.clients["alice"].folders.get("nas1")

    def test_the_passkey_is_for_the_folders_too(self, world):
        request = {**self.EDIT, "name": "Office", "clients": {"alice": []}}
        other = {**request, "clients": {"alice": [_folder("/elsewhere")]}}
        digests = {world.service.prepare(r).digest for r in (request, other)}
        assert len(digests) == 2

    def test_what_the_log_calls_each_change(self, world):
        title = world.service.title_of
        assert title(world.service.prepare(NEW).digest) == "Added Attic"
        edit = {**self.EDIT, "name": "Office"}
        assert title(world.service.prepare(edit).digest) == "Changed the settings of DS923+"
        world.do(**NEW)
        gone = world.service.prepare({"action": "remove", "nas": "nas2"})
        assert title(gone.digest) == "Removed Attic"


class TestOverHttp:
    def app(self, world):
        self.owner = ConfirmingOwner()
        return httpx2.AsyncClient(
            transport=httpx2.ASGITransport(
                app=create_private_app(
                    world.runtime,
                    LoginService(world.runtime, runner=Runner(OK)),
                    self.owner,
                    allowed_origins=[ORIGIN],
                    allowed_hosts=["private.test"],
                    settings=world.settings,
                    devices=world.service,
                )
            ),
            base_url=ORIGIN,
        )

    @pytest.mark.asyncio
    async def test_the_page_lists_them_and_a_passkey_applies_exactly_one_change(self, world):
        async with self.app(world) as http:
            refused = await http.post("/api/devices/begin", headers=JSON_HEADERS, json={})
            assert refused.status_code == 401
            await sign_in(http)
            token = await csrf(http)
            page = (await http.get("/settings")).text
            devices = page.split("Add a device")[0]
            assert re.findall(r'data-kind="(\w+)" type="\w+" value="([^"]*)"', devices) == [
                ("name", "DS923+"),
                ("host", "nas1.example.test"),
                ("port", "5001"),
            ]
            assert 'placeholder="Synology"' in devices and "NAS account" not in page
            assert "Connect to" not in page and 'data-action="remove"' not in page
            unsigned = await http.post(
                "/api/devices/begin", headers=JSON_HEADERS, json={"csrf": "no", "change": NEW}
            )
            assert unsigned.status_code == 403

            async def begin(change):
                body = {"csrf": token, "change": change}
                return (
                    await http.post("/api/devices/begin", headers=JSON_HEADERS, json=body)
                ).json()

            async def commit(path, state, proof):
                body = {"csrf": token, "state": state, "credential": proof}
                return await http.post(path, headers=JSON_HEADERS, json=body)

            begun = await begin(NEW)
            wrong = await commit("/api/devices/commit", begun["state"], {"proof": "no"})
            assert wrong.status_code == 401 and "nas2" not in world.on_disk()
            # A check begun for a device is no good for the other settings.
            begun = await begin(NEW)
            other = await commit("/api/settings/commit", begun["state"], PROOF)
            assert other.status_code == 409 and "nas2" not in world.on_disk()
            begun = await begin(NEW)
            done = await commit("/api/devices/commit", begun["state"], PROOF)
            assert done.json()["ok"] is True and "nas2" in world.on_disk()
            page = (await http.get("/settings")).text
            assert '<span data-name-of="nas2">Attic</span></summary>' in page
            assert 'Clients on <span data-name-of="nas2">Attic</span>' in page
            assert page.count('data-action="remove"') == 2
            home = (await http.get("/")).text
            assert re.findall(r'role="tab" [^>]*>([^<]+)<', home) == ["DS923+", "Attic"]


class TestPolicyFile:
    def parse(self, world, **changes):
        document = world.policy()
        for name, fields in changes.pop("clients", {}).items():
            document["clients"][name].update(fields)
        document.update(changes)
        return parse_policy(document, known_nas=["nas1", "nas2"], known_tools=world.tools)

    def test_a_choice_left_by_an_earlier_version_no_longer_limits_anything(self, world):
        clients = {
            "alice": {
                "nas": ["nas1", "nas2"],
                "tools_by_nas": {"nas2": ["list_shares"]},
            }
        }
        policy = self.parse(world, active_nas="nas2", clients=clients)
        alice, bob = policy.clients["alice"], policy.clients["bob"]
        assert alice.nas == {"nas1", "nas2"} and bob.nas == {"nas1"}
        assert alice.tools_on("nas2") == {"list_shares"}
        assert alice.tools_on("nas1") == set(ALICE_TOOLS)

    def test_it_is_gone_from_the_file_after_the_next_save(self, world):
        document = world.policy()
        document["active_nas"] = "nas1"
        world.policy_file.write_text(json.dumps(document))
        world.settings.commit(world.settings.prepare({"session": {"owner_idle_minutes": 5}}).digest)
        assert "active_nas" not in world.policy()

    @pytest.mark.parametrize(
        "changes",
        [
            {"active_nas": 1},
            {"clients": {"alice": {"tools_by_nas": {"nas2": []}}}},
            {"clients": {"alice": {"tools_by_nas": {"nas1": ["nope"]}}}},
            {"clients": {"alice": {"tools_by_nas": {"nas1": ["synology_login"]}}}},
        ],
    )
    def test_mistakes_are_refused(self, world, changes):
        with pytest.raises(PolicyError):
            self.parse(world, **changes)


PRINT = ":".join(["AB"] * 32)


def certificate(path, *names, days=30):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "synology")])
    today = datetime.datetime.now(datetime.timezone.utc)
    made = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(today - datetime.timedelta(days=90))
        .not_valid_after(today + datetime.timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName(list(names)), critical=False)
        .sign(key, hashes.SHA256())
    )
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        + made.public_bytes(serialization.Encoding.PEM)
    )
    return made


@pytest.fixture
def https(tmp_path):
    """A real HTTPS server on this machine that answers as DSM does."""
    servers = []

    def start(*names, days=30, reply=b'{"data": {"SYNO.API.Auth": {}}, "success": true}'):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                start.requests.append(self.command)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(reply)

            do_POST = do_GET  # noqa: N815

            def log_message(self, *args):
                pass

        path = tmp_path / "server.pem"
        made = certificate(path, *names, days=days)
        server = HTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(path)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return server.server_port, made

    start.requests = []
    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


@pytest.fixture
def real_requests(monkeypatch):
    """The suite blocks `requests` even to this machine, because a proxy here could carry
    a request out. Let through only a direct connection to 127.0.0.1."""

    def urlopen(self, method, url, *args, **kwargs):
        assert self.host == "127.0.0.1" and self.proxy is None
        return _REAL_URLOPEN(self, method, url, *args, **kwargs)

    monkeypatch.setattr(HTTPConnectionPool, "urlopen", urlopen)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
        monkeypatch.delenv(name, raising=False)


LOOPBACK = x509.IPAddress(ipaddress.ip_address("127.0.0.1"))


class TestTheRealProbe:
    @pytest.mark.parametrize("name", [LOOPBACK, x509.DNSName("synology")])
    def test_its_own_certificate_can_be_approved_and_then_verifies(
        self, https, real_requests, name
    ):
        port, made = https(name)
        found = probe("127.0.0.1", port, True)
        assert found.status == "untrusted"
        assert found.fingerprint.replace(":", "") == made.fingerprint(hashes.SHA256()).hex().upper()
        assert "issued for" in found.about and "expired" not in found.about
        again = probe("127.0.0.1", port, pin_for(found.fingerprint))
        assert again.status == "trusted" and again.self_signed is True

    def test_an_expired_one_can_too_and_says_so(self, https, real_requests):
        port, _ = https(x509.DNSName("synology"), days=-1)
        assert "It expired on" in probe("127.0.0.1", port, True).about

    def test_nothing_is_sent_to_a_nas_with_another_certificate(self, https, real_requests):
        # The name in it, and that nothing else vouches for it, are the same: only the
        # certificate differs, as with someone in between.
        port, _ = https(LOOPBACK)
        url = f"https://127.0.0.1:{port}/webapi/entry.cgi"
        for send in (nas_tls.get, nas_tls.post):
            with pytest.raises(requests.exceptions.SSLError):
                send(url, data={"passwd": "x"}, verify=pin_for("ab" * 32), timeout=5)
        assert https.requests == []

    @pytest.mark.parametrize("pin", ["", "nonsense", "ab" * 31])
    def test_a_fingerprint_that_is_none_never_connects(self, https, real_requests, pin):
        port, _ = https(LOOPBACK)
        with pytest.raises(requests.exceptions.SSLError):
            nas_tls.get(f"https://127.0.0.1:{port}/", verify=pin_for(pin), timeout=5)
        assert https.requests == []

    def test_a_pinned_session_has_no_plain_http(self):
        with pytest.raises(requests.exceptions.InvalidSchema):
            nas_tls.get("http://127.0.0.1:1/", verify=pin_for("ab" * 32))

    def test_a_pin_given_to_requests_itself_fails(self, https, real_requests):
        port, made = https(LOOPBACK)
        pin = pin_for(made.fingerprint(hashes.SHA256()).hex())
        with pytest.raises(OSError):
            requests.get(f"https://127.0.0.1:{port}/", verify=pin, timeout=5)

    def test_sign_in_calls_and_uploads_work_with_an_approved_certificate(
        self, https, real_requests
    ):
        port, made = https(x509.DNSName("synology"))
        url, pin = f"https://127.0.0.1:{port}", pin_for(made.fingerprint(hashes.SHA256()).hex())
        SynologyAuth(url, verify_ssl=pin, manual_mode=True).login("AI", "x")
        SynologyAPIClient(url, "SID", pin).request("SYNO.Core.System", "info")
        with nas_tls.session(pin) as upload:
            upload.post(url, files={"file": ("a", b"b")}, verify=pin, timeout=5)
        assert {"GET", "POST"} >= set(https.requests) and len(https.requests) >= 3

    def test_something_else_and_nothing_at_all(self, https, real_requests):
        port, _ = https(LOOPBACK, reply=b"hello")
        assert probe("127.0.0.1", port, True).status == "not_a_nas"
        assert probe("127.0.0.1", 1, True).status == "unreachable"

    def test_nothing_secret_is_in_the_request_and_no_redirect_is_followed(self, monkeypatch):
        seen = {}

        class Reply:
            status_code = 302

        monkeypatch.setattr(requests, "get", lambda url, **kw: seen.update(kw, url=url) or Reply())
        assert probe("a.test", 5001, True).status == "not_a_nas"
        assert seen["allow_redirects"] is False and seen["verify"] is True
        assert "_sid" not in seen["params"] and seen["url"].startswith("https://")
