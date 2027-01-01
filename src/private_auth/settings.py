# src/private_auth/settings.py - What the owner may change from the private page.
#
# Two things, and only these: how long sessions last (the owner's own sign-in to the
# page, and the NAS sessions the broker holds), and what each client may do on each NAS:
# the folders it may reach, with whether it may change files there and, separately, delete
# them, and which of the other tools it may call. Everything else in the policy (who the
# clients are, their token digests, when their grant ends, the denied folders) is carried
# over exactly as the administrator wrote it. The NAS units themselves are the page's devices
# section (devices.py).
#
# A change is worked out on the policy file's JSON, validated by `parse_policy`
# before anything is written, and applied only after the owner has confirmed that
# exact change with a fresh passkey check (the caller does that: `prepare` returns
# the change's digest, which the passkey challenge is bound to, and `commit` takes
# the digest back). Messages name a setting and never repeat a value that was typed.

import copy
import hashlib
import json
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Container, Dict, FrozenSet, Iterable, List, Mapping, Tuple

from broker.file_policy import DELETE, WRITE
from broker.policy import (
    DEFAULT_TOOLS,
    DELETE_TOOLS,
    DISCONNECT_TOOL,
    WRITE_TOOLS,
    ClientPolicy,
    PolicyError,
    SessionPolicy,
    folder_access,
    listed_tools,
    tools_with_folders,
)
from broker.policy_store import PolicyStore
from broker.runtime import BrokerRuntime
from tool_catalog import CATALOG, CATEGORIES, LEVELS


class SettingsError(ValueError):
    """Safe to show to the owner: names a setting, never a value."""


# proposal field -> (policy key, seconds in one unit, least seconds, most seconds, label)
_DAY = 86400
_SESSION_FIELDS: Dict[str, Tuple[str, int, int, int, str]] = {
    "owner_idle_minutes": (
        "owner_idle_seconds",
        60,
        60,
        _DAY,
        "Sign out of this page after being unused for",
    ),
    "owner_absolute_hours": (
        "owner_absolute_seconds",
        3600,
        300,
        _DAY,
        "Sign out of this page after",
    ),
}
# The same, for each NAS (`session.by_nas`); the label follows what the NAS is called.
# How long a session may be unused is not here: that is the NAS's own Logout timer.
_NAS_SESSION_FIELDS: Dict[str, Tuple[str, int, int, int, str]] = {
    "absolute_hours": ("absolute_seconds", 3600, 300, 7 * _DAY, "end a session after"),
    "pending_minutes": ("pending_seconds", 60, 60, _DAY, "keep the sign-in request banner for"),
}
_MAX_FOLDERS = 50
_MAX_FOLDER_LENGTH = 1024


def _seconds_text(seconds: int) -> str:
    if seconds % 3600 == 0:
        hours = seconds // 3600
        return f"{hours} h"
    if seconds % 60 == 0:
        return f"{seconds // 60} min"
    return f"{seconds} s"


def _seconds(value: Any, unit: int, least: int, most: int, label: str) -> int:
    """A number typed for a setting, in seconds."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SettingsError(f"{label}: enter a number")
    seconds = round(value * unit)
    if not least <= seconds <= most:
        raise SettingsError(
            f"{label}: must be between {_seconds_text(least)} and {_seconds_text(most)}"
        )
    return seconds


def _nas_seconds(document: Mapping[str, Any], nas: str, key: str) -> int:
    """What a policy document says of `key` on one NAS: its own value, else the general
    one, else the default."""
    session = document.get("session") or {}
    general = session.get(key, getattr(SessionPolicy(), key))
    return ((session.get("by_nas") or {}).get(nas) or {}).get(key, general)


def _apply_nas_sessions(
    new: Dict[str, Any], given: Any, nas_label: Callable[[str], str], known_nas: Container[str]
) -> None:
    """Put `{nas: {field: number}}` into the policy document `new`. A value that is
    already in force is not written, so a NAS that was never changed follows the general
    one."""
    if not isinstance(given, dict):
        raise SettingsError("NAS sessions: an unexpected setting was given")
    for nas, fields in given.items():
        if not isinstance(fields, dict) or set(fields) - set(_NAS_SESSION_FIELDS):
            raise SettingsError("NAS sessions: an unexpected setting was given")
        if nas not in known_nas:
            # A page opened before the owner removed that NAS.
            raise SettingsError("A device was removed meanwhile. Reload this page.")
        for field, value in fields.items():
            key, unit, least, most, label = _NAS_SESSION_FIELDS[field]
            now = _nas_seconds(new, nas, key)
            # What the page showed is sent back with it, also when a policy written by
            # hand has a value that the page would not take.
            typed = isinstance(value, (int, float)) and not isinstance(value, bool)
            if typed and round(value * unit) == now:
                continue
            seconds = _seconds(value, unit, least, most, f"{nas_label(nas)}: {label}")
            session = new.setdefault("session", {})
            session.setdefault("by_nas", {}).setdefault(nas, {})[key] = seconds


# The tools that are ticked by themselves. Those of files follow the folders instead: a
# client may read in every folder it has, and change or delete where the folder says so.
TICKED_TOOLS = frozenset(name for name, found in CATALOG.items() if found.category != "files")


def ticked_of(entry: Mapping[str, Any], nas: str) -> FrozenSet[str]:
    """Which of `TICKED_TOOLS` a client's entry gives it on one NAS."""
    if nas not in entry.get("nas", []):
        return frozenset()
    own = {DISCONNECT_TOOL} if entry.get("disconnect", True) else set()
    return (listed_tools(entry, nas) - {DISCONNECT_TOOL} | own) & TICKED_TOOLS


def _list_tools(entry: Dict[str, Any], nas: str, tools: Iterable[str]) -> None:
    """Write the tools a client's entry lists for one NAS."""
    if len(entry["nas"]) > 1 or nas in entry.get("tools_by_nas", {}):
        entry.setdefault("tools_by_nas", {})[nas] = sorted(tools)
    else:
        entry["tools"] = sorted(tools)


def _tick_tools(entry: Dict[str, Any], nas: str, label: str, given: List[Any]) -> bool:
    """Give a client exactly the tools `given` of those that are ticked by themselves, on
    one NAS, and say whether that changed anything. Signing out is one setting for all of
    the client's NAS units."""
    if not all(isinstance(name, str) for name in given):
        raise SettingsError(f"{label}: an unexpected tool was given. Reload this page.")
    wanted = frozenset(given)
    if wanted - TICKED_TOOLS:
        raise SettingsError(f"{label}: an unexpected tool was given. Reload this page.")
    if wanted == ticked_of(entry, nas):
        return False
    if (DISCONNECT_TOOL in wanted) != entry.get("disconnect", True):
        entry["disconnect"] = DISCONNECT_TOOL in wanted
    listed = listed_tools(entry, nas)
    new = (listed - TICKED_TOOLS) | (wanted - {DISCONNECT_TOOL})
    if new != listed - {DISCONNECT_TOOL}:
        _list_tools(entry, nas, new)
    return True


def _tools_anywhere(entry: Mapping[str, Any]) -> set:
    """Every tool a client's entry gives it on any of its NAS units. Restricted mode is
    one setting for all of them."""
    return set().union(*(tools_with_folders(entry, nas) for nas in entry.get("nas", [])))


def folders_of(entry: Mapping[str, Any], nas: str) -> Dict[str, Tuple[bool, bool]]:
    """What the page shows of a client's folders on one NAS: by path, whether it may
    change files there and whether it may delete them."""
    tools = tools_with_folders(entry, nas)
    return {
        path: (
            WRITE in allowed and WRITE_TOOLS <= tools,
            DELETE in allowed and DELETE_TOOLS <= tools,
        )
        for path, allowed in folder_access(entry, nas).items()
    }


def client_folders(client: ClientPolicy, nas: str) -> Dict[str, Tuple[bool, bool]]:
    """The same as `folders_of`, of the policy in force."""
    tools = client.tools_on(nas)
    access = client.folder_access.get(nas, {})
    return {
        path: (
            WRITE in access[path] and WRITE_TOOLS <= tools,
            DELETE in access[path] and DELETE_TOOLS <= tools,
        )
        for path in client.folders.get(nas, ())
    }


def _clean_folders(label: str, value: Any) -> Dict[str, Tuple[bool, bool]]:
    if not isinstance(value, list) or len(value) > _MAX_FOLDERS:
        raise SettingsError(f"{label}: give a list of at most {_MAX_FOLDERS} folders")
    folders: Dict[str, Tuple[bool, bool]] = {}
    for item in value:
        if not isinstance(item, dict) or set(item) != {"path", "write", "delete"}:
            raise SettingsError(f"{label}: an unexpected setting was given")
        path, write, delete = item["path"], item["write"], item["delete"]
        if not isinstance(path, str):
            raise SettingsError(f"{label}: each folder must be text")
        if not isinstance(write, bool) or not isinstance(delete, bool):
            raise SettingsError(f"{label}: write and delete must be on or off")
        text = path.strip()
        if not text:
            continue
        if len(text) > _MAX_FOLDER_LENGTH or "\\" in text or any(ord(c) < 32 for c in text):
            raise SettingsError(f"{label}: a folder is too long or has a character not allowed")
        if delete and not write:
            raise SettingsError(f"{label}: a folder that allows delete must allow write too")
        if folders.get(text, (write, delete)) != (write, delete):
            raise SettingsError(f"{label}: a folder is listed twice, with different access")
        folders[text] = (write, delete)
    return folders


def give_nas(entry: Dict[str, Any], nas: str) -> None:
    """Let a client use one more NAS: with the tools that only read, whatever it has on
    the others, and with no folder, so it can open no file there until one is listed."""
    reads = listed_tools(entry, "") & DEFAULT_TOOLS
    entry["nas"] = [*entry.get("nas", []), nas]
    entry.setdefault("tools_by_nas", {})[nas] = sorted(reads)


def apply_proposal(
    document: Mapping[str, Any],
    proposal: Any,
    *,
    restricted_allows: Callable[[str], bool],
    nas_label: Callable[[str], str] = str,
    known_nas: Container[str] = (),
) -> Dict[str, Any]:
    """The policy document with `proposal` applied, as a new dict; `document` is not
    changed. Raises `SettingsError` for anything the page may not change.

    `proposal` is `{"session": {...}, "nas_sessions": {nas: {...}}, "clients": {name:
    {"folders": {nas: [{"path": str, "write": bool, "delete": bool}]}, "tools": {nas:
    [name]}}}}`, every part optional; `tools` is all that is ticked of `TICKED_TOOLS`. A
    NAS of `known_nas` that the client does not have yet is given to it with its first
    folder or tool there."""
    if not isinstance(proposal, dict) or set(proposal) - {"session", "nas_sessions", "clients"}:
        raise SettingsError("the change is not in the expected shape")
    new = copy.deepcopy(dict(document))

    session_in = proposal.get("session", {})
    if not isinstance(session_in, dict) or set(session_in) - set(_SESSION_FIELDS):
        raise SettingsError("session: an unexpected setting was given")
    if session_in:
        session = new.setdefault("session", {})
        if not isinstance(session, dict):
            raise SettingsError("session: the policy's session section is not an object")
        for field, value in session_in.items():
            session[_SESSION_FIELDS[field][0]] = _seconds(value, *_SESSION_FIELDS[field][1:])

    _apply_nas_sessions(new, proposal.get("nas_sessions", {}), nas_label, known_nas)

    clients_in = proposal.get("clients", {})
    if not isinstance(clients_in, dict):
        raise SettingsError("clients: an unexpected setting was given")
    clients = new.get("clients")
    # Left by an earlier version; every NAS is in use now.
    new.pop("active_nas", None)
    touched_tools = False
    for name, change in clients_in.items():
        entry = clients.get(name) if isinstance(clients, dict) else None
        if not isinstance(entry, dict):
            raise SettingsError("a client that is not in the policy was named")
        if not isinstance(change, dict) or set(change) - {"folders", "tools"}:
            raise SettingsError(f"{name}: an unexpected setting was given")

        folders_in = change.get("folders", {})
        if not isinstance(folders_in, dict):
            raise SettingsError(f"{name}: folders must be given per NAS")
        tools_in = change.get("tools", {})
        if not isinstance(tools_in, dict) or not all(
            isinstance(given, list) for given in tools_in.values()
        ):
            raise SettingsError(f"{name}: tools must be given per NAS")
        # With nothing ticked on a NAS that is new to the client, it gets what a new NAS
        # always gets (`give_nas`), if it is given a folder there.
        tools_in = {
            nas: given for nas, given in tools_in.items() if given or nas in entry.get("nas", [])
        }
        for nas in tools_in:
            if nas not in entry.get("nas", []):
                if nas not in known_nas:
                    raise SettingsError("A device was removed meanwhile. Reload this page.")
                give_nas(entry, nas)
                if entry.get("disconnect", True):  # not this NAS's to change
                    tools_in[nas] = [*tools_in[nas], DISCONNECT_TOOL]
        for nas, listed in folders_in.items():
            wanted = _clean_folders(f"{name} on {nas_label(nas)}", listed)
            if nas not in entry.get("nas", []):
                if nas not in known_nas:
                    # A page opened before the owner removed that NAS.
                    raise SettingsError("A device was removed meanwhile. Reload this page.")
                if not wanted:
                    continue
                give_nas(entry, nas)
            if wanted == folders_of(entry, nas):
                continue
            # From here on each folder says what is allowed in it, and the list of tools
            # says nothing about changing files.
            tools = listed_tools(entry, nas)
            rest = tools - WRITE_TOOLS - DELETE_TOOLS
            if rest != tools:
                _list_tools(entry, nas, rest)
            folders = entry.setdefault("folders", {})
            if wanted:
                folders[nas] = [
                    {"path": path, "write": write, "delete": delete}
                    for path, (write, delete) in wanted.items()
                ]
            else:
                folders.pop(nas, None)
            touched_tools = True

        for nas, given in tools_in.items():
            touched_tools |= _tick_tools(entry, nas, f"{name} on {nas_label(nas)}", given)

    if touched_tools:
        # A tool that restricted mode hides needs restricted mode off. The policy says
        # so itself, so a grant made here takes effect without a second file edited.
        needs_unrestricted = any(
            not restricted_allows(tool)
            for entry in (clients or {}).values()
            if isinstance(entry, dict)
            for tool in _tools_anywhere(entry)
        )
        if needs_unrestricted:
            new["restricted_mode"] = False
        elif new.get("restricted_mode") is False:
            del new["restricted_mode"]
    return new


def access_text(write: bool, delete: bool) -> str:
    """What may be done in a folder, in the words the pages use."""
    if delete:
        return "read, write and delete"
    return "read and write" if write else "read only"


def _tool_changes(was: FrozenSet[str], now: FrozenSet[str]) -> List[str]:
    """What differs between two sets of ticked tools, a line per category."""
    lines = []
    for key, category in CATEGORIES:
        names = [name for name, found in CATALOG.items() if found.category == key]
        for change, tools in (("turned on", now - was), ("turned off", was - now)):
            titles = [CATALOG[name].title for name in names if name in tools]
            if titles:
                lines.append(f"{category}, {change}: {', '.join(titles)}")
    return lines


def describe_changes(
    old: Mapping[str, Any],
    new: Mapping[str, Any],
    nas_label: Callable[[str], str] = str,
) -> List[str]:
    """Plain sentences for what differs between two policy documents, in the three
    areas the page edits. Empty means there is nothing to save. `nas_label` gives what
    a NAS is called."""
    lines: List[str] = []
    defaults = SessionPolicy()
    old_session, new_session = old.get("session") or {}, new.get("session") or {}
    for _, (key, _, _, _, label) in _SESSION_FIELDS.items():
        before = old_session.get(key, getattr(defaults, key))
        after = new_session.get(key, getattr(defaults, key))
        if before != after:
            lines.append(f"{label} {_seconds_text(after)} (was {_seconds_text(before)})")

    named = {nas: None for each in (old_session, new_session) for nas in (each.get("by_nas") or {})}
    for nas in named:
        for key, _, _, _, label in _NAS_SESSION_FIELDS.values():
            before, after = _nas_seconds(old, nas, key), _nas_seconds(new, nas, key)
            if before != after:
                lines.append(
                    f"{nas_label(nas)}: {label} {_seconds_text(after)} "
                    f"(was {_seconds_text(before)})"
                )

    old_clients, new_clients = old.get("clients") or {}, new.get("clients") or {}
    for name, entry in new_clients.items():
        before = old_clients.get(name) or {}
        for nas in entry.get("nas", []):
            where = f"{name} on {nas_label(nas)}"
            if nas not in before.get("nas", []):
                lines.append(f"{where}: may use this device")
                before = copy.deepcopy(dict(before))  # from here on, as a new NAS starts
                give_nas(before, nas)
            was, now = folders_of(before, nas), folders_of(entry, nas)
            for path in [*now, *(path for path in was if path not in now)]:
                if path not in now:
                    lines.append(f"{where}: {path} removed")
                elif path not in was:
                    lines.append(f"{where}: {path} added, {access_text(*now[path])}")
                elif now[path] != was[path]:
                    lines.append(
                        f"{where}: {path} is now {access_text(*now[path])} "
                        f"(was {access_text(*was[path])})"
                    )
            lines += [
                f"{where}: {line}"
                for line in _tool_changes(ticked_of(before, nas), ticked_of(entry, nas))
            ]
    if old.get("restricted_mode") != new.get("restricted_mode"):
        lines.append(
            "The broker leaves restricted mode (a client now has tools it hides)"
            if new.get("restricted_mode") is False
            else "The broker's restricted mode is no longer overridden by the policy"
        )
    return lines


def digest_of(document: Mapping[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


@dataclass(frozen=True)
class Prepared:
    digest: str
    changes: List[str]
    # When nothing changes: what to tell the owner, if there is something good to say.
    note: str = ""


class SettingsService:
    """Prepares, and after a passkey confirmation applies, one change at a time."""

    PENDING_SECONDS = 120.0
    MAX_PENDING = 8

    def __init__(
        self,
        store: PolicyStore,
        runtime: BrokerRuntime,
        restricted_allows: Callable[[str], bool],
        *,
        levels: Mapping[str, str],
        clock: Callable[[], float] = time.monotonic,
    ):
        self._store = store
        self._runtime = runtime
        self._restricted_allows = restricted_allows
        # READ, WRITE or DELETE of each tool there is (`tool_catalog.levels`).
        self._levels = levels
        self._clock = clock
        self._lock = threading.Lock()
        # digest -> (new document, the document it was based on, changes, expires)
        self._pending: Dict[str, Tuple[Dict[str, Any], Dict[str, Any], List[str], float]] = {}

    def writable(self) -> bool:
        return self._store.writable()

    def view(self) -> Dict[str, Any]:
        """What the page shows: the live policy, not a re-read of the file."""
        policy = self._runtime.policy
        session = policy.session
        clients = [
            {
                "name": client.name,
                # Every device, also one the client has no access to yet: listing a
                # folder there is how it gets it.
                "nas": [
                    {
                        "alias": nas,
                        "label": label,
                        "folders": [
                            {"path": path, "write": write, "delete": delete}
                            for path, (write, delete) in client_folders(client, nas).items()
                        ],
                        "has": nas in client.nas,
                        "tools": sorted(client.allowed_tools(nas)) if nas in client.nas else [],
                    }
                    for nas, label in self._runtime.nas_labels().items()
                ],
            }
            for client in policy.clients.values()
        ]
        return {
            "owner_idle_minutes": session.owner_idle_seconds / 60,
            "owner_absolute_hours": session.owner_absolute_seconds / 3600,
            # Per NAS in use, by id: what it is called, its Logout timer in minutes (None
            # until a client has signed in there), and the limits that can be changed.
            "nas_sessions": {
                nas: {
                    "label": label,
                    "logout_minutes": None if idle is None else idle // 60,
                    "absolute_hours": session.absolute_on(nas) / 3600,
                    "pending_minutes": session.pending_on(nas) / 60,
                }
                for nas, label in self._runtime.nas_labels().items()
                for idle in [self._runtime.nas_idle_seconds(nas)]
            },
            "clients": clients,
            "categories": self.categories(),
            "restricted_mode": policy.restricted_mode,
        }

    def categories(self) -> List[Dict[str, Any]]:
        """The tools there are, for the page: by category, and there by level."""
        shown = []
        for key, name in CATEGORIES:
            by_level: Dict[str, List[Dict[str, str]]] = {level: [] for level in LEVELS}
            for tool, level in self._levels.items():
                if CATALOG[tool].category == key:
                    by_level[level].append({"tool": tool, "title": CATALOG[tool].title})
            shown.append({"key": key, "name": name, "levels": by_level})
        return shown

    def work_out(self, proposal: Any) -> Tuple[Dict[str, Any], Dict[str, Any], List[str]]:
        """The policy with `proposal` applied, checked; the policy it was based on; and
        what differs. Raises `SettingsError` if it cannot be."""
        try:
            base = self._store.read()
        except PolicyError as error:
            raise SettingsError(str(error)) from None
        label = self._runtime.nas_label
        new = apply_proposal(
            base,
            proposal,
            restricted_allows=self._restricted_allows,
            nas_label=label,
            known_nas=self._runtime.nas_labels(),
        )
        changes = describe_changes(base, new, label)
        if not changes:
            return base, base, []
        if not self._store.writable():
            raise SettingsError(
                "The policy file is read-only here, so settings cannot be saved from this page."
            )
        try:
            self._store.validate(new)
        except PolicyError as error:
            raise SettingsError(str(error)) from None
        return new, base, changes

    def prepare(self, proposal: Any) -> Prepared:
        """Check `proposal` and hold it for the passkey confirmation. An empty digest
        means it changes nothing. Nothing is written yet."""
        new, base, changes = self.work_out(proposal)
        if not changes:
            return Prepared("", [])
        digest = digest_of(new)
        with self._lock:
            now = self._clock()
            self._pending = {k: v for k, v in self._pending.items() if v[3] > now}
            while len(self._pending) >= self.MAX_PENDING:
                del self._pending[next(iter(self._pending))]
            self._pending[digest] = (new, base, changes, now + self.PENDING_SECONDS)
        return Prepared(digest, changes)

    def title_of(self, digest: str) -> str:
        """What the owner's log calls the change `digest` names."""
        with self._lock:
            held = self._pending.get(digest)
        # Folders and tools come with the clients; the rest is on the Security tab.
        access = held is not None and held[0].get("clients") != held[1].get("clients")
        return "Changed what the clients may do" if access else "Changed the security settings"

    def commit(self, digest: str) -> List[str]:
        """Save and apply the change `digest` names, after the passkey confirmed it.
        A digest can be used once."""
        with self._lock:
            held = self._pending.pop(digest, None)
        if held is None or held[3] <= self._clock():
            raise SettingsError(
                "That change has expired, or a newer one from another open Settings page "
                "replaced it. Make it again."
            )
        new, base, changes, _ = held
        try:
            policy = self._store.save(new, based_on=base)
        except PolicyError as error:
            raise SettingsError(str(error)) from None
        except OSError:
            raise SettingsError("The policy file could not be written.") from None
        self._runtime.apply_policy(policy)
        return changes
