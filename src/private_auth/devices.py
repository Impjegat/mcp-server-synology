# src/private_auth/devices.py - The NAS units the owner manages from the private page.
#
# The list of them: add one, change where it is or what it is called, approve its
# certificate, remove it. Changing one takes what its clients may do there along, so that a
# device's card has one Save. One action at a time, each worked out and checked first
# (`prepare`) and applied only after a fresh passkey check bound to exactly that action
# (`commit`), as with the other settings. Every NAS in the list is in use. The account to
# sign in as is not kept here: it is chosen at each client's sign-in.
#
# An address decides where the NAS password is sent, so a new one is tried first, over
# HTTPS and with nothing secret in the request. If its certificate is not trusted, the
# owner is shown its fingerprint and may approve that one certificate for that one NAS;
# from then on only a NAS with exactly that certificate is talked to there (`nas_tls`),
# whatever name it was issued for. Nothing here turns verification off.
#
# settings.json holds the units and the policy file which of them each client may use, so
# adding and removing write both, one after the other. In between there is only ever a unit
# that no client can use, and nothing worse.

import copy
import re
import ssl
import threading
import time
from dataclasses import dataclass
from datetime import date, datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID

from broker.policy import PolicyError
from broker.policy_store import PolicyStore
from broker.runtime import BrokerRuntime
from nas_names import UNNAMED, clean_name
from private_auth.discovery import Found, find
from private_auth.settings import (
    Prepared,
    SettingsError,
    SettingsService,
    digest_of,
    give_nas,
)
from utils import nas_tls
from utils.nas_tls import pin_for

_HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
_PROBE_SECONDS = 8

TRUSTED = "trusted"
UNTRUSTED = "untrusted"
UNREACHABLE = "unreachable"
NOT_A_NAS = "not_a_nas"


@dataclass(frozen=True)
class Probe:
    """What was found at an address. The SHA-256 fingerprint and `about` are only there
    for a certificate that is not trusted; `self_signed` only for one that is trusted
    because the owner approved it."""

    status: str
    fingerprint: str = ""
    about: str = ""
    self_signed: bool = False


def _get(host: str, port: int, verify: Any) -> str:
    """Ask the address what it is, with no session and nothing secret in the request:
    DSM lists its sign-in API to anyone. The same library and the same checks as every
    later connection, so what works here works there."""
    try:
        reply = nas_tls.get(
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


def _about(certificate: x509.Certificate) -> str:
    """What the owner should know of a certificate before approving it."""
    said = []
    names = _names_in(certificate)
    if names:
        said.append(f"It was issued for {', '.join(names)}.")
    if certificate.not_valid_after_utc < datetime.now(timezone.utc):
        said.append(f"It expired on {certificate.not_valid_after_utc:%d %B %Y}.")
    return " ".join(said)


def _self_signed(certificate: x509.Certificate) -> bool:
    """Whether the NAS made the certificate for itself. The one DSM comes with names
    Synology as its issuer, but no authority that anything trusts stands behind it."""
    if certificate.issuer == certificate.subject:
        return True
    makers = certificate.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    return any(str(maker.value).startswith("Synology") for maker in makers)


def _shown(host: str, port: int) -> Optional[x509.Certificate]:
    """The certificate that is shown at the address, not checked in any way."""
    try:
        pem = ssl.get_server_certificate((host, port), timeout=_PROBE_SECONDS)
        return x509.load_pem_x509_certificate(pem.encode("ascii"))
    except (OSError, ValueError):
        return None


def probe(host: str, port: int, verify: Any) -> Probe:
    """Try the address as it would be used. A certificate that `verify` does not trust is
    fetched and tried as this NAS's own, by its fingerprint."""
    status = _get(host, port, verify)
    if status == TRUSTED and nas_tls.is_pin(verify):
        certificate = _shown(host, port)
        return Probe(status, self_signed=certificate is not None and _self_signed(certificate))
    if status != UNTRUSTED:
        return Probe(status)
    certificate = _shown(host, port)
    if certificate is None:
        return Probe(UNREACHABLE)
    digest = certificate.fingerprint(hashes.SHA256()).hex(":").upper()
    status = _get(host, port, pin_for(digest))
    if status == TRUSTED:
        return Probe(UNTRUSTED, digest, _about(certificate))
    # A second certificate at the same address a moment later is not one to approve.
    return Probe(UNREACHABLE if status == UNTRUSTED else status)


@dataclass(frozen=True)
class _Pending:
    action: str
    nas: str
    fields: Dict[str, Any]
    fingerprint: str  # of the certificate to approve, or ""
    policy: Optional[Tuple[Dict[str, Any], Dict[str, Any]]]  # (new, what it was based on)
    changes: List[str]
    expires: float
    note: str = ""  # when nothing changes, what to say of it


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
        *,
        prober: Callable[[str, int, Any], Probe] = probe,
        finder: Callable[[], List[Found]] = find,
        clock: Callable[[], float] = time.monotonic,
        settings: Optional[SettingsService] = None,
    ):
        self._config = config
        # Works out a change of the clients' folders, which is saved with the device's.
        self._settings = settings
        self._store = store
        self._runtime = runtime
        self._probe = prober
        self._find = finder
        self._finding = threading.Lock()
        self._clock = clock
        self._lock = threading.Lock()
        self._applying = threading.Lock()
        self._pending: Dict[str, _Pending] = {}

    # -- what the page shows ---------------------------------------------------

    def writable(self) -> bool:
        return self._config.settings_writable() and self._store.writable()

    def view(self) -> Dict[str, Any]:
        labels = self._runtime.nas_labels()
        devices = []
        for nas, cfg in dict(self._config.nas_configs).items():
            host, port = _address(cfg)
            devices.append(
                {
                    "nas": nas,
                    "label": labels.get(nas, nas),
                    "name": _called(cfg),
                    "host": host,
                    "port": port,
                    "own_certificate": bool(cfg.get("ca_file") or cfg.get("certificate_sha256")),
                }
            )
        return {
            "devices": devices,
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
                "label": (found.model or UNNAMED) + (f" ({found.name})" if found.name else ""),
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
            return Prepared("", [], held.note)
        digest = digest_of(
            {
                "device": [held.action, held.nas, held.fields, held.fingerprint],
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

    def title_of(self, digest: str) -> str:
        """What the owner's log calls the action `digest` names."""
        with self._lock:
            held = self._pending.get(digest)
        if held is None:
            return "Changed the settings"
        if held.action == "add":
            return f"Added {held.fields['name']}"
        label = self._runtime.nas_label(held.nas)
        return {
            "remove": f"Removed {label}",
            "certificate": f"Approved a new certificate for {label}",
        }.get(held.action, f"Changed the settings of {label}")

    def commit(self, digest: str) -> List[str]:
        """Apply the action `digest` names, after the passkey confirmed it. Once only."""
        with self._lock:
            held = self._pending.pop(digest, None)
        if held is None or held.expires <= self._clock():
            raise SettingsError("That change has expired. Make it again.")
        with self._applying:
            if held.action == "remove":
                self._apply_remove(held)
            elif held.action == "edit":
                self._apply_edit(held)
            else:
                self._apply_entry(held)
                if held.action == "add":
                    self._give_to_every_client(held.nas)
        return held.changes

    # -- actions -----------------------------------------------------------------

    def _hold(self, action: str, nas: str, changes: List[str], **parts: Any) -> _Pending:
        return _Pending(
            action,
            nas,
            parts.get("fields", {}),
            parts.get("fingerprint", ""),
            parts.get("policy"),
            changes,
            self._clock() + self.PENDING_SECONDS,
            parts.get("note", ""),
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

    def _prepare_remove(self, request: Dict[str, Any]) -> _Pending:
        nas = self._known(request)
        label = self._runtime.nas_label(nas)
        if len(self._config.nas_configs) < 2:
            raise SettingsError(f"{label} is the only device. Add another one first.")
        base = self._read_policy()
        new = copy.deepcopy(base)
        if new.get("active_nas") == nas:  # left by an earlier version
            del new["active_nas"]
        by_nas = (new.get("session") or {}).get("by_nas") or {}
        if nas in by_nas:
            del by_nas[nas]
            if not by_nas:
                del new["session"]["by_nas"]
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
        changes = [
            f"Remove {label}, with each client's folders and access there",
            f"Sessions on {label} end",
        ]
        return self._hold("remove", nas, changes, policy=policy)

    def _fields(self, request: Dict[str, Any], nas: Optional[str]) -> Dict[str, Any]:
        """The address and name that were typed, checked."""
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
        # "Synology" is what one without a name is called, so more than one may be.
        if name and name != UNNAMED:
            taken = {k.casefold() for k in self._config.nas_configs if k != nas}
            taken |= {v.casefold() for k, v in self._runtime.nas_labels().items() if k != nas}
            if name.casefold() in taken:
                raise SettingsError("Name: another device is already called that.")
        return {"host": host, "port": port, "name": name or UNNAMED}

    def _try_address(self, host: str, port: int, verify: Any) -> Tuple[str, List[str]]:
        """The fingerprint of the certificate to approve for an address ("" if none is
        needed) and what to tell the owner about it. Refuses an address that cannot be used."""
        return self._judge(host, port, self._probe(host, port, verify))

    def _judge(self, host: str, port: int, found: Probe) -> Tuple[str, List[str]]:
        if found.status == UNREACHABLE:
            raise SettingsError(
                f"Nothing answered at {host}, port {port}. Check both, and that the NAS is on."
            )
        if found.status == NOT_A_NAS:
            raise SettingsError(f"What answers at {host}, port {port}, is not a Synology NAS.")
        if found.status == TRUSTED:
            return "", []
        about = f" {found.about}" if found.about else ""
        return found.fingerprint, [
            f"Trust exactly this certificate for it, which nothing else vouches for.{about} "
            f"SHA-256 fingerprint: {found.fingerprint}"
        ]

    def _prepare_add(self, request: Dict[str, Any]) -> _Pending:
        fields = self._fields(request, None)
        fingerprint, about = self._try_address(
            fields["host"], fields["port"], self._config.verify_ssl
        )
        changes = [
            f"Add {fields['name']} at {fields['host']}, port {fields['port']}",
            *about,
            "Every client may use it, with no folders until you add some",
        ]
        return self._hold("add", self._free_id(), changes, fields=fields, fingerprint=fingerprint)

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
        # What the clients may do first: it is checked without asking the network.
        policy, client_changes = self._clients(request, nas)
        changes: List[str] = []
        fingerprint = ""
        moved = (fields["host"], fields["port"]) != _address(now)
        if moved:
            fingerprint, about = self._try_address(
                fields["host"], fields["port"], self._config.verify_ssl
            )
            changes += [f"{label}: address {fields['host']}, port {fields['port']}", *about]
            # Another address may be another NAS: it is asked again at the next sign-in.
            fields.update(ca_file=None, certificate_sha256=None, certificate_approved=None)
            fields.update(model=None, hostname=None)
            fields.update(logout_minutes=None)
            changes.append(f"Sessions on {label} end")
        if fields["name"] != (_called(now) or UNNAMED):
            changes.append(f"{label}: called {fields['name']}")
        if not changes:
            fields = {}
        return self._hold(
            "edit",
            nas,
            changes + client_changes,
            fields=fields,
            fingerprint=fingerprint,
            policy=policy,
        )

    def _clients(
        self, request: Dict[str, Any], nas: str
    ) -> Tuple[Optional[Tuple[Dict[str, Any], Dict[str, Any]]], List[str]]:
        """The policy with the clients' folders and tools on this device as given, and what
        differs. `clients` is `{name: [{"path": str, "write": bool, "delete": bool}]}` and
        `tools` is `{name: [tool]}`."""
        proposal: Dict[str, Dict[str, Any]] = {}
        for part, given in (("folders", request.get("clients")), ("tools", request.get("tools"))):
            if given is None:
                continue
            if not isinstance(given, dict) or self._settings is None:
                raise SettingsError("clients: an unexpected setting was given")
            for name, wanted in given.items():
                proposal.setdefault(name, {})[part] = {nas: wanted}
        if not proposal or self._settings is None:
            return None, []
        new, base, changes = self._settings.work_out({"clients": proposal})
        return ((new, base) if changes else None), changes

    def _prepare_certificate(self, request: Dict[str, Any]) -> _Pending:
        """Look at the certificate again, for a NAS that has renewed its own."""
        nas = self._known(request)
        now = self._config.nas_configs[nas]
        host, port = _address(now)
        found = self._probe(host, port, now.get("verify_ssl", True))
        fingerprint, about = self._judge(host, port, found)
        if not fingerprint:
            return self._hold("certificate", nas, [], note=_standing(now, found))
        label = self._runtime.nas_label(nas)
        return self._hold(
            "certificate", nas, [f"{label}: a new certificate", *about], fingerprint=fingerprint
        )

    # -- applying ------------------------------------------------------------------

    def _save_policy(self, new: Dict[str, Any], base: Dict[str, Any]) -> None:
        try:
            policy = self._store.save(new, based_on=base)
        except PolicyError as error:
            raise SettingsError(str(error)) from None
        except OSError:
            raise SettingsError("The policy file could not be written.") from None
        self._runtime.apply_policy(policy)

    def _give_to_every_client(self, nas: str) -> None:
        base = self._read_policy()
        new = copy.deepcopy(base)
        new.pop("active_nas", None)
        for client in (new.get("clients") or {}).values():
            give_nas(client, nas)
        self._save_policy(new, base)

    def _apply_remove(self, held: _Pending) -> None:
        before = self._config.nas_configs.get(held.nas)
        if before is None or len(self._config.nas_configs) < 2:  # another window's doing
            raise SettingsError("The devices changed meanwhile. Reload the page.")
        self._runtime.nas_removed(before)
        if held.policy is not None:
            self._save_policy(*held.policy)
        if not self._config.change_nas(held.nas, None, new=False):
            raise SettingsError(
                "settings.json could not be changed, so the device is still listed."
            )

    def _apply_edit(self, held: _Pending) -> None:
        """What the clients may do and the device's own entry are in two files. The policy
        goes first, because it is refused, with nothing changed, if it is not the one the
        change was worked out on any more."""
        if held.policy is not None:
            self._save_policy(*held.policy)
        if not held.fields:
            return
        try:
            self._apply_entry(held)
        except SettingsError as error:
            if held.policy is None:
                raise
            raise SettingsError(
                f"What the clients may do was saved, but not the name and address. {error}"
            ) from None

    def _apply_entry(self, held: _Pending) -> None:
        fields = dict(held.fields)
        if held.fingerprint:
            today = datetime.now().date().isoformat()
            fields.update(
                certificate_sha256=held.fingerprint, certificate_approved=today, ca_file=None
            )
        before = self._config.nas_configs.get(held.nas)
        if not self._config.change_nas(held.nas, fields, new=held.action == "add"):
            raise SettingsError("settings.json could not be changed, so the device was not.")
        after = self._config.nas_configs[held.nas]
        if before is None:
            return
        if any(before.get(key) != after.get(key) for key in ("base_url", "verify_ssl")):
            self._runtime.nas_changed(held.nas, before)


def _standing(cfg: Dict[str, Any], found: Probe) -> str:
    """What to say of a certificate that is in order."""
    if not cfg.get("certificate_sha256"):
        return "Certificate trusted"
    said = f"{'Self-signed certificate' if found.self_signed else 'Certificate'}, approved"
    try:
        day = date.fromisoformat(cfg.get("certificate_approved", ""))
    except (TypeError, ValueError):
        return said  # approved before the day was kept
    return f"{said} {day.day} {day:%B %Y}"


def _called(cfg: Dict[str, Any]) -> str:
    """The name a NAS was given, or "" while it has none. One listed before names were
    asked for goes by its model."""
    name = clean_name(cfg.get("name")) or clean_name(cfg.get("model"))
    return "" if name == UNNAMED else name


def _address(cfg: Dict[str, Any]) -> Tuple[str, int]:
    host, _, port = str(cfg.get("base_url", "")).removeprefix("https://").rpartition(":")
    return host.lower(), int(port) if port.isdigit() else 5001
