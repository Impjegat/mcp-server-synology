# src/private_auth/devices.py - The NAS units the owner manages from the private page.
#
# Which NAS the broker is connected to, and the list to choose from: add one, change
# where it is or what it is called, approve its certificate, remove it. One action at a
# time, each worked out and checked first (`prepare`) and applied only after a fresh
# passkey check bound to exactly that action (`commit`), as with the other settings.
#
# An address decides where the NAS password is sent, so a new one is tried first, over
# HTTPS and with nothing secret in the request. If its certificate is not trusted, the
# owner is shown its fingerprint and may approve that one certificate for that one NAS;
# from then on the NAS is verified against it. Nothing here turns verification off, and
# an address the certificate was not issued for is refused.
#
# settings.json holds the units and the policy file holds which one is in use, and each
# action writes one of the two, except a removal: that takes the NAS out of the policy
# first, so a failure in between leaves an unused unit and nothing worse.

import copy
import hashlib
import os
import re
import ssl
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes

from broker.policy import DEFAULT_TOOLS, PolicyError
from broker.policy_store import PolicyStore
from broker.runtime import BrokerRuntime
from nas_names import clean_name
from private_auth.discovery import Found, find
from private_auth.settings import Prepared, SettingsError, digest_of, effective_tools

_HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
_PROBE_SECONDS = 8

TRUSTED = "trusted"
UNTRUSTED = "untrusted"
UNREACHABLE = "unreachable"
NOT_A_NAS = "not_a_nas"


@dataclass(frozen=True)
class Probe:
    """What was found at an address. `pem` and the text about it are only there for a
    certificate that is not trusted; `problem` says why it cannot be approved."""

    status: str
    pem: str = ""
    fingerprint: str = ""
    problem: str = ""


def _get(host: str, port: int, verify: Any) -> str:
    """Ask the address what it is, with no session and nothing secret in the request:
    DSM lists its sign-in API to anyone. The same library and the same checks as every
    later connection, so what works here works there."""
    try:
        reply = requests.get(
            f"https://{host}:{port}/webapi/query.cgi",
            params={
                "api": "SYNO.API.Info",
                "version": "1",
                "method": "query",
                "query": "SYNO.API.Auth",
            },
            verify=verify,
            timeout=_PROBE_SECONDS,
            allow_redirects=False,
        )
    except requests.exceptions.SSLError:
        return UNTRUSTED
    except (requests.RequestException, OSError):
        return UNREACHABLE
    try:
        known = reply.status_code == 200 and "SYNO.API.Auth" in reply.json()["data"]
    except (ValueError, KeyError, TypeError):
        known = False
    return TRUSTED if known else NOT_A_NAS


def _names_in(certificate: x509.Certificate) -> List[str]:
    try:
        names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        found = [str(n) for n in names.get_values_for_type(x509.DNSName)]
        found += [str(n) for n in names.get_values_for_type(x509.IPAddress)]
        # They come from the certificate, so only what looks like an address is shown.
        return [n for n in found if re.fullmatch(r"[A-Za-z0-9.:*-]{1,80}", n)][:5]
    except (x509.ExtensionNotFound, ValueError):
        return []


def probe(host: str, port: int, verify: Any) -> Probe:
    """Try the address as it would be used. A certificate that `verify` does not trust is
    fetched and tried as this NAS's own; it can be approved only if that works."""
    status = _get(host, port, verify)
    if status != UNTRUSTED:
        return Probe(status)
    try:
        pem = ssl.get_server_certificate((host, port), timeout=_PROBE_SECONDS)
        certificate = x509.load_pem_x509_certificate(pem.encode("ascii"))
    except (OSError, ValueError):
        return Probe(UNREACHABLE)
    digest = certificate.fingerprint(hashes.SHA256()).hex(":").upper()
    handle, name = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(handle, "w", encoding="ascii") as stream:
            stream.write(pem)
        status = _get(host, port, name)
    finally:
        os.unlink(name)
    if status == TRUSTED:
        return Probe(UNTRUSTED, pem, digest)
    if status != UNTRUSTED:
        return Probe(status)
    names = _names_in(certificate)
    problem = "its certificate cannot be used: it was not issued for this address"
    if names:
        problem += f" (it is for {', '.join(names)})"
    problem += ", or it has expired. Use the name in the certificate as the address, or renew it"
    return Probe(UNTRUSTED, pem, digest, problem + " in DSM (Control Panel, Security, Certificate)")


@dataclass(frozen=True)
class _Pending:
    action: str
    nas: str
    fields: Dict[str, Any]
    pem: str
    policy: Optional[Tuple[Dict[str, Any], Dict[str, Any]]]  # (new, what it was based on)
    changes: List[str]
    expires: float


def _text(value: Any, what: str, longest: int) -> str:
    if value is None:
        return ""
    if not isinstance(value, str) or len(value) > longest or not value.isprintable():
        raise SettingsError(f"{what}: too long, or has a character that is not allowed")
    return value.strip()


class DeviceService:
    PENDING_SECONDS = 120.0
    MAX_PENDING = 8

    def __init__(
        self,
        config: Any,
        store: PolicyStore,
        runtime: BrokerRuntime,
        certificates: Path,
        *,
        prober: Callable[[str, int, Any], Probe] = probe,
        finder: Callable[[], List[Found]] = find,
        clock: Callable[[], float] = time.monotonic,
    ):
        self._config = config
        self._store = store
        self._runtime = runtime
        # Where approved certificates are kept: a folder beside settings.json.
        self._certificates = Path(certificates)
        self._probe = prober
        self._find = finder
        self._finding = threading.Lock()
        self._clock = clock
        self._lock = threading.Lock()
        self._applying = threading.Lock()
        self._pending: Dict[str, _Pending] = {}

    # -- what the page shows ---------------------------------------------------

    def in_use(self) -> List[str]:
        """The NAS units the clients are on: one, once the owner has chosen."""
        policy = self._runtime.policy
        if policy.active_nas is not None:
            return [policy.active_nas]
        return sorted({nas for client in policy.clients.values() for nas in client.nas})

    def writable(self) -> bool:
        return self._config.settings_writable() and self._store.writable()

    def view(self) -> Dict[str, Any]:
        labels = self._runtime.nas_labels()
        in_use = self.in_use()
        devices = []
        for nas, cfg in dict(self._config.nas_configs).items():
            host, port = _address(cfg)
            devices.append(
                {
                    "nas": nas,
                    "label": labels.get(nas, nas),
                    "name": clean_name(cfg.get("name")),
                    "host": host,
                    "port": port,
                    "username": cfg.get("username", ""),
                    "in_use": nas in in_use,
                    "own_certificate": bool(cfg.get("ca_file")),
                }
            )
        return {
            "devices": devices,
            "connected_to": in_use[0] if len(in_use) == 1 else None,
            "writable": self.writable(),
        }

    def find(self) -> List[Dict[str, Any]]:
        """The Synology units heard on the local network, to fill in the Add form with.
        One search at a time; it takes some seconds and changes nothing."""
        if not self._finding.acquire(blocking=False):
            raise SettingsError("A search is already running.")
        try:
            heard = self._find()
        finally:
            self._finding.release()
        listed = {_address(cfg) for cfg in dict(self._config.nas_configs).values()}
        return [
            {
                "host": found.host,
                "port": found.port,
                "label": (found.model or "Synology NAS")
                + (f" ({found.name})" if found.name else ""),
                "listed": (found.host, found.port) in listed,
            }
            for found in heard
        ]

    # -- the two steps -----------------------------------------------------------

    def prepare(self, request: Any) -> Prepared:
        """Check one action and hold it for the passkey confirmation. An empty digest
        means it changes nothing. It may connect to the address given, so it can take
        some seconds; nothing is written."""
        if not isinstance(request, dict):
            raise SettingsError("the change is not in the expected shape")
        steps = {
            "connect": self._prepare_connect,
            "add": self._prepare_add,
            "edit": self._prepare_edit,
            "certificate": self._prepare_certificate,
            "remove": self._prepare_remove,
        }
        action = request.get("action")
        step = steps.get(action) if isinstance(action, str) else None
        if step is None:
            raise SettingsError("the change is not in the expected shape")
        if not self.writable():
            raise SettingsError(
                "settings.json or the policy file is read-only here, so devices cannot be "
                "changed from this page."
            )
        held = step(request)
        if not held.changes:
            return Prepared("", [])
        digest = digest_of(
            {
                "device": [held.action, held.nas, held.fields, held.pem],
                "policy": held.policy[0] if held.policy else None,
            }
        )
        with self._lock:
            now = self._clock()
            self._pending = {k: v for k, v in self._pending.items() if v.expires > now}
            while len(self._pending) >= self.MAX_PENDING:
                del self._pending[next(iter(self._pending))]
            self._pending[digest] = held
        return Prepared(digest, held.changes)

    def commit(self, digest: str) -> List[str]:
        """Apply the action `digest` names, after the passkey confirmed it. Once only."""
        with self._lock:
            held = self._pending.pop(digest, None)
        if held is None or held.expires <= self._clock():
            raise SettingsError("That change has expired. Make it again.")
        with self._applying:
            if held.action == "connect":
                self._save_policy(held)
            elif held.action == "remove":
                self._apply_remove(held)
            else:
                self._apply_entry(held)
        return held.changes

    # -- actions -----------------------------------------------------------------

    def _hold(self, action: str, nas: str, changes: List[str], **parts: Any) -> _Pending:
        return _Pending(
            action,
            nas,
            parts.get("fields", {}),
            parts.get("pem", ""),
            parts.get("policy"),
            changes,
            self._clock() + self.PENDING_SECONDS,
        )

    def _known(self, request: Dict[str, Any]) -> str:
        nas = request.get("nas")
        if not isinstance(nas, str) or nas not in self._config.nas_configs:
            raise SettingsError("That device is not in the list any more. Reload the page.")
        return nas

    def _read_policy(self) -> Dict[str, Any]:
        try:
            return self._store.read()
        except PolicyError as error:
            raise SettingsError(str(error)) from None

    def _checked_policy(
        self, new: Dict[str, Any], base: Dict[str, Any]
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        try:
            self._store.validate(new)
        except PolicyError as error:
            raise SettingsError(str(error)) from None
        return new, base

    def _prepare_connect(self, request: Dict[str, Any]) -> _Pending:
        nas = self._known(request)
        base = self._read_policy()
        in_use = self.in_use()
        if in_use == [nas]:
            return self._hold("connect", nas, [])
        new = copy.deepcopy(base)
        new["active_nas"] = nas
        clients = [c for c in (new.get("clients") or {}).values() if isinstance(c, dict)]
        first_time = not any(nas in client.get("nas", []) for client in clients)
        if first_time:
            # A NAS nobody was ever given: every client gets it with what only reads, and
            # with no folder, so it can open no file there until the owner lists one.
            for client in clients:
                reads = effective_tools(client, base.get("active_nas")) & DEFAULT_TOOLS
                client["nas"] = [*client.get("nas", []), nas]
                client.setdefault("tools_by_nas", {})[nas] = sorted(reads)
        label = self._runtime.nas_label
        others = ", ".join(label(other) for other in in_use if other != nas)
        changes = [f"Connect to {label(nas)}"]
        if others:
            changes.append(
                f"Sessions on {others} end; each client's folders and access there are kept"
            )
        if first_time:
            changes.append(
                f"Every client starts on {label(nas)} with no folders and no write access"
            )
        return self._hold("connect", nas, changes, policy=self._checked_policy(new, base))

    def _prepare_remove(self, request: Dict[str, Any]) -> _Pending:
        nas = self._known(request)
        label = self._runtime.nas_label(nas)
        if nas in self.in_use():
            raise SettingsError(f"{label} is in use. Connect to another device first.")
        base = self._read_policy()
        new = copy.deepcopy(base)
        for name, client in (new.get("clients") or {}).items():
            if nas not in client.get("nas", []):
                continue
            client["nas"] = [other for other in client["nas"] if other != nas]
            if not client["nas"]:
                raise SettingsError(f"{label} is the only device that {name} may use.")
            for part in ("folders", "tools_by_nas"):
                if isinstance(client.get(part), dict):
                    client[part].pop(nas, None)
                    if not client[part]:
                        del client[part]
        policy = self._checked_policy(new, base) if new != base else None
        changes = [f"Remove {label}, with each client's folders and access there"]
        return self._hold("remove", nas, changes, policy=policy)

    def _fields(self, request: Dict[str, Any], nas: Optional[str]) -> Dict[str, Any]:
        """The address, account and name that were typed, checked."""
        host = _text(request.get("host"), "Address", 253).rstrip("/").lower()
        if not _HOST.fullmatch(host) or ".." in host:
            raise SettingsError(
                "Address: give the name or IP address alone, such as 192.168.1.20 or nas.home"
            )
        port = request.get("port")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise SettingsError("Port: must be between 1 and 65535 (DSM's own is 5001)")
        for other, cfg in dict(self._config.nas_configs).items():
            if other != nas and _address(cfg) == (host, port):
                raise SettingsError(
                    f"{self._runtime.nas_label(other)} already has that address and port."
                )
        typed = _text(request.get("name"), "Name", 200)
        name = clean_name(typed)
        if typed and not name:
            raise SettingsError(
                "Name: at most 40 letters, digits, spaces and . + - _ ( ), starting with a "
                "letter or digit"
            )
        if name:
            taken = {k.casefold() for k in self._config.nas_configs if k != nas}
            taken |= {v.casefold() for k, v in self._runtime.nas_labels().items() if k != nas}
            if name.casefold() in taken:
                raise SettingsError("Name: another device is already called that.")
        account = _text(request.get("username"), "Account", 256)
        return {"host": host, "port": port, "username": account, "name": name or None}

    def _try_address(self, host: str, port: int, verify: Any) -> Tuple[str, List[str]]:
        """The certificate to approve for an address ("" if none is needed) and what to
        tell the owner about it. Refuses an address that cannot be used."""
        found = self._probe(host, port, verify)
        if found.status == UNREACHABLE:
            raise SettingsError(
                f"Nothing answered at {host}, port {port}. Check both, and that the NAS is on."
            )
        if found.status == NOT_A_NAS:
            raise SettingsError(f"What answers at {host}, port {port}, is not a Synology NAS.")
        if found.status == TRUSTED:
            return "", []
        if found.problem:
            raise SettingsError(f"{host}: {found.problem}.")
        return found.pem, [
            "Trust this certificate for it, which nothing else vouches for. "
            f"SHA-256 fingerprint: {found.fingerprint}"
        ]

    def _prepare_add(self, request: Dict[str, Any]) -> _Pending:
        fields = self._fields(request, None)
        pem, about = self._try_address(fields["host"], fields["port"], self._config.verify_ssl)
        shown = fields["name"] or "Synology NAS"
        account = f", account {fields['username']}" if fields["username"] else ""
        changes = [f"Add {shown} at {fields['host']}, port {fields['port']}{account}", *about]
        fields = {key: value for key, value in fields.items() if value is not None}
        return self._hold("add", self._free_id(), changes, fields=fields, pem=pem)

    def _free_id(self) -> str:
        """The next "nasN" that neither file has ever heard of."""
        used = set(self._config.nas_configs) | set(self._config.nas_entries_on_disk())
        for client in (self._read_policy().get("clients") or {}).values():
            for part in ("nas", "folders", "tools_by_nas"):
                used |= set(client.get(part) or ())
        number = 1
        while f"nas{number}" in used:
            number += 1
        return f"nas{number}"

    def _prepare_edit(self, request: Dict[str, Any]) -> _Pending:
        nas = self._known(request)
        now = self._config.nas_configs[nas]
        label = self._runtime.nas_label(nas)
        fields = self._fields(request, nas)
        changes, pem = [], ""
        moved = (fields["host"], fields["port"]) != _address(now)
        if moved:
            pem, about = self._try_address(fields["host"], fields["port"], self._config.verify_ssl)
            changes += [f"{label}: address {fields['host']}, port {fields['port']}", *about]
            # Another address may be another NAS: it is asked again at the next sign-in.
            fields.update(ca_file=None, model=None, hostname=None)
        if fields["username"] != now.get("username", ""):
            changes.append(f"{label}: account {fields['username'] or 'typed at each sign-in'}")
        if changes and nas in self.in_use():
            changes.append(f"Sessions on {label} end")
        if (fields["name"] or "") != clean_name(now.get("name")):
            changes.append(f"{label}: called {fields['name'] or 'by its model'}")
        return self._hold("edit", nas, changes, fields=fields, pem=pem)

    def _prepare_certificate(self, request: Dict[str, Any]) -> _Pending:
        """Look at the certificate again, for a NAS that has renewed its own."""
        nas = self._known(request)
        now = self._config.nas_configs[nas]
        host, port = _address(now)
        pem, about = self._try_address(host, port, now.get("verify_ssl", True))
        if not pem:
            return self._hold("certificate", nas, [])
        label = self._runtime.nas_label(nas)
        return self._hold("certificate", nas, [f"{label}: a new certificate", *about], pem=pem)

    # -- applying ------------------------------------------------------------------

    def _save_policy(self, held: _Pending) -> None:
        assert held.policy is not None
        new, base = held.policy
        try:
            policy = self._store.save(new, based_on=base)
        except PolicyError as error:
            raise SettingsError(str(error)) from None
        except OSError:
            raise SettingsError("The policy file could not be written.") from None
        self._runtime.apply_policy(policy)

    def _apply_remove(self, held: _Pending) -> None:
        if held.nas in self.in_use():  # chosen in another window meanwhile
            raise SettingsError("That device is in use now. Connect to another one first.")
        if held.policy is not None:
            self._save_policy(held)
        if not self._config.change_nas(held.nas, None, new=False):
            raise SettingsError(
                "settings.json could not be changed, so the device is still listed."
            )

    def _apply_entry(self, held: _Pending) -> None:
        fields = dict(held.fields)
        if held.pem:
            fields["ca_file"] = self._keep_certificate(held.nas, held.pem)
        before = self._config.nas_configs.get(held.nas)
        if not self._config.change_nas(held.nas, fields, new=held.action == "add"):
            raise SettingsError("settings.json could not be changed, so nothing was.")
        after = self._config.nas_configs[held.nas]
        if before is None:
            return
        if any(before.get(key) != after.get(key) for key in ("base_url", "username", "verify_ssl")):
            self._runtime.nas_changed(held.nas, before)

    def _keep_certificate(self, nas: str, pem: str) -> str:
        """Write an approved certificate beside settings.json. Its name has its digest, so
        one in use is never overwritten. A certificate is public: it needs no secrecy."""
        name = f"{nas}-{hashlib.sha256(pem.encode('ascii')).hexdigest()[:12]}.pem"
        try:
            self._certificates.mkdir(parents=True, exist_ok=True)
            (self._certificates / name).write_text(pem, encoding="ascii")
        except OSError:
            raise SettingsError(
                "The certificate could not be saved, so nothing was changed."
            ) from None
        return f"{self._certificates.name}/{name}"


def _address(cfg: Dict[str, Any]) -> Tuple[str, int]:
    host, _, port = str(cfg.get("base_url", "")).removeprefix("https://").rpartition(":")
    return host.lower(), int(port) if port.isdigit() else 5001
