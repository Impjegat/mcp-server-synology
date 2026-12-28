"""The NAS units the owner manages on the settings page: which one is in use, adding,
changing and removing one, and approving its certificate.

The rules: every action needs a passkey for exactly that action; choosing another NAS
ends what was open on the first; a new NAS gives no client a folder or a file change;
and an address is never used unless its certificate verifies."""

import datetime
import ipaddress
import json
import ssl
import threading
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
from broker.policy import DEFAULT_TOOLS, DELETE_TOOLS, WRITE_TOOLS, PolicyError, parse_policy
from broker.policy_store import PolicyStore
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
NEW = {"action": "add", "host": "attic.test", "port": 5001, "username": "AI2", "name": "Attic"}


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
        self.service = DeviceService(
            self.config,
            self.store,
            self.runtime,
            prober=self._probe,
            clock=self.broker.clock,
        )
        self.settings = SettingsService(
            self.store, self.runtime, registry._is_tool_allowed, clock=self.broker.clock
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
    def test_a_new_nas_is_listed_and_nothing_else_changes(self, world):
        policy = world.policy()
        changes = world.do(**NEW)
        assert changes == ["Add Attic at attic.test, port 5001, account AI2"]
        assert world.probed == [("attic.test", 5001, True)]
        assert world.on_disk()["nas2"] == {
            "host": "attic.test",
            "port": 5001,
            "username": "AI2",
            "name": "Attic",
        }
        assert world.on_disk()["nas1"]["note"] == "kept"
        assert world.policy() == policy
        assert [d["label"] for d in world.service.view()["devices"]] == ["DS923+", "Attic"]
        assert world.service.view()["connected_to"] == "nas1"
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
            {"username": "a\nb"},
            {"host": "NAS1.example.test"},
        ],
    )
    def test_what_is_not_an_address_or_a_free_name_is_refused_untried(self, world, change):
        with pytest.raises(SettingsError):
            world.service.prepare({**NEW, **change})
        assert world.probed == []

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
        world.do(**NEW)
        assert "nas3" in world.on_disk() and "nas2" not in world.on_disk()


class TestConnecting:
    def test_every_client_starts_with_nothing_but_reading_and_the_old_sessions_end(self, world):
        world.do(**NEW)
        world.broker.sign_in("alice", "nas1")
        waiting = world.broker.sessions.begin_pending("bob", "nas1")
        old = world.runtime.executor_for("alice")

        changes = world.do(action="connect", nas="nas2")

        assert changes == [
            "Connect to Attic",
            "Sessions on DS923+ end; each client's folders and access there are kept",
            "Every client starts on Attic with no folders and no write access",
        ]
        for client in world.runtime.policy.clients.values():
            assert client.nas == {"nas2"} and not client.folders
            assert client.tools == DEFAULT_TOOLS
        assert world.broker.logged_out.wait(5)
        assert world.broker.logouts == [("https://nas1.example.test:5001", "SID-1")]
        assert world.broker.sessions.find_pending(waiting.request_id) is None
        # The old one is refused: by name, by id, and to a call that was already running.
        now = world.runtime.executor_for("alice")
        for name in ("DS923+", "nas1"):
            with pytest.raises(Exception, match="not found"):
                now._get_base_url({"nas_name": name})
        assert old.session_bridge.current("https://nas1.example.test:5001") is None
        assert world.broker.sessions.pending("alice", "nas1") is None

    def test_going_back_brings_the_folders_and_access_back(self, world):
        before = world.runtime.policy.clients
        world.do(**NEW)
        world.do(action="connect", nas="nas2")
        assert world.do(action="connect", nas="nas1")[0] == "Connect to DS923+"
        for name, client in world.runtime.policy.clients.items():
            assert (client.nas, client.tools, client.folders) == (
                before[name].nas,
                before[name].tools,
                before[name].folders,
            )

    def test_connecting_to_the_one_in_use_changes_nothing(self, world):
        assert world.service.prepare({"action": "connect", "nas": "nas1"}).digest == ""

    def test_access_and_folders_are_set_for_the_nas_in_use_only(self, world):
        world.do(**NEW)
        world.do(action="connect", nas="nas2")
        prepared = world.settings.prepare(
            {"clients": {"bob": {"write": True, "folders": {"nas2": ["/new"]}}}}
        )
        assert "bob on Attic: write access ON" in prepared.changes
        world.settings.commit(prepared.digest)
        assert world.runtime.policy.clients["bob"].tools >= WRITE_TOOLS
        # Taking alice's away there must not take it, or restricted mode's, from nas1.
        world.settings.commit(world.settings.prepare({"clients": {"bob": {"write": False}}}).digest)
        world.do(action="connect", nas="nas1")
        clients = world.runtime.policy.clients
        assert not clients["bob"].tools & WRITE_TOOLS and clients["alice"].tools >= WRITE_TOOLS
        assert clients["bob"].folders == {"nas1": ("/photos",)}
        assert world.policy()["restricted_mode"] is False

    def test_a_settings_page_from_before_the_change_is_refused(self, world):
        world.do(**NEW)
        world.do(action="connect", nas="nas2")
        with pytest.raises(SettingsError, match="Reload"):
            world.settings.prepare(
                {"clients": {"bob": {"write": True, "folders": {"nas1": ["/photos"]}}}}
            )


class TestChanging:
    EDIT = {
        "action": "edit",
        "nas": "nas1",
        "host": "nas1.example.test",
        "port": 5001,
        "username": "reader",
        "name": "",
    }

    def test_a_new_name_ends_nothing_and_needs_no_connection(self, world):
        world.broker.sign_in("alice", "nas1")
        assert world.do(**{**self.EDIT, "name": "Office"}) == ["DS923+: called Office"]
        assert world.probed == [] and world.runtime.nas_label("nas1") == "Office"
        assert world.broker.sessions.get("alice", "nas1") is not None
        assert world.do(**self.EDIT) == ["Office: called by its model"]
        assert "name" not in world.on_disk()["nas1"]
        assert world.service.prepare(self.EDIT).digest == ""

    @pytest.mark.parametrize("change", [{"host": "10.0.0.9"}, {"username": "other"}])
    def test_another_address_or_account_ends_its_sessions_at_the_old_one(self, world, change):
        world.broker.sign_in("alice", "nas1")
        assert "Sessions on DS923+ end" in world.do(**{**self.EDIT, **change})
        assert world.broker.sessions.get("alice", "nas1") is None
        assert world.broker.logged_out.wait(5)
        assert world.broker.logouts == [("https://nas1.example.test:5001", "SID-1")]

    def test_another_address_is_tried_and_its_model_asked_again(self, world):
        world.do(**{**self.EDIT, "host": "10.0.0.9"})
        assert world.probed == [("10.0.0.9", 5001, True)]
        assert "model" not in world.on_disk()["nas1"]
        executor = world.runtime.executor_for("alice")
        assert executor._get_base_url({"nas_name": "nas1"}) == "https://10.0.0.9:5001"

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

    def test_the_file_before_the_change_is_kept(self, world):
        before = world.settings_file.read_text()
        world.do(**NEW)
        assert world.settings_file.with_name("settings.json.previous").read_text() == before


class TestRemoving:
    def test_the_one_in_use_stays(self, world):
        with pytest.raises(SettingsError, match="in use"):
            world.service.prepare({"action": "remove", "nas": "nas1"})

    def test_one_not_in_use_goes_from_both_files(self, world):
        world.do(**NEW)
        world.do(action="connect", nas="nas2")
        world.do(action="connect", nas="nas1")
        world.do(action="remove", nas="nas2")
        assert list(world.on_disk()) == ["nas1"]
        assert "nas2" not in json.dumps(world.policy())
        assert world.runtime.policy.active_nas == "nas1"

    def test_one_chosen_after_the_question_was_asked_stays(self, world):
        world.do(**NEW)
        removal = world.service.prepare({"action": "remove", "nas": "nas2"})
        world.do(action="connect", nas="nas2")
        with pytest.raises(SettingsError, match="in use now"):
            world.service.commit(removal.digest)
        assert "nas2" in world.on_disk()


class TestTheTwoSteps:
    def test_an_answer_is_good_once_and_not_for_long(self, world):
        prepared = world.service.prepare(NEW)
        world.service.commit(prepared.digest)
        with pytest.raises(SettingsError, match="expired"):
            world.service.commit(prepared.digest)
        late = world.service.prepare({"action": "connect", "nas": "nas2"})
        world.broker.clock.advance(121)
        with pytest.raises(SettingsError, match="expired"):
            world.service.commit(late.digest)

    @pytest.mark.parametrize("request_", [None, [], {}, {"action": "x"}, {"action": ["add"]}])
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
            assert '<option value="nas1" selected>DS923+</option>' in page
            assert "Add a device" in page and 'data-action="remove"' not in page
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
            assert ">Attic</option>" in page and page.count('data-action="remove"') == 1


class TestPolicyFile:
    def parse(self, world, **changes):
        document = world.policy()
        for name, fields in changes.pop("clients", {}).items():
            document["clients"][name].update(fields)
        document.update(changes)
        return parse_policy(document, known_nas=["nas1", "nas2"], known_tools=world.tools)

    def test_without_a_choice_everything_is_as_before(self, world):
        policy = self.parse(world, clients={"alice": {"nas": ["nas1", "nas2"]}})
        assert policy.active_nas is None and policy.clients["alice"].nas == {"nas1", "nas2"}

    def test_a_client_without_the_chosen_nas_gets_none(self, world):
        policy = self.parse(world, active_nas="nas2", clients={"alice": {"nas": ["nas1", "nas2"]}})
        assert policy.clients["alice"].nas == {"nas2"} and policy.clients["bob"].nas == frozenset()

    @pytest.mark.parametrize(
        "changes",
        [
            {"active_nas": "nas9"},
            {"active_nas": 1},
            {"clients": {"alice": {"tools_by_nas": {"nas1": []}}}},
            {"active_nas": "nas1", "clients": {"alice": {"tools_by_nas": {"nas2": []}}}},
            {"active_nas": "nas1", "clients": {"alice": {"tools_by_nas": {"nas1": ["nope"]}}}},
            {
                "active_nas": "nas1",
                "clients": {"alice": {"tools_by_nas": {"nas1": ["synology_login"]}}},
            },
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
        assert probe("127.0.0.1", port, pin_for(found.fingerprint)).status == "trusted"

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
