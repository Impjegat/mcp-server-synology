# src/nas_names.py - What a NAS is called.
#
# A NAS has an id, its key in settings.json ("nas1"), which the policy, the sessions
# and the folder limits are keyed by and which never changes. What a person or an AI
# client sees is its name: the one the owner typed (`name`, which is "Synology" until
# they type one), else, for a NAS listed before that was so, the model it reported when
# somebody signed in (`model`, for example "DS923+"), else the id.
# Both the name and the id are accepted wherever a NAS is named.

import re
from typing import Any, Dict, Iterable, Mapping, Optional
from urllib.parse import urlsplit

MAX_NAME_LENGTH = 40
MAX_ACCOUNT_LENGTH = 256
# What the owner reads for a NAS until they give it a name.
UNNAMED = "Synology"
# A name goes on pages, in the log and into tool answers, and a model or a host name
# comes from the NAS, so only a short run of plain characters is ever kept.
_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9 .+()_-]{0,38}[A-Za-z0-9+)])?")


def clean_name(value: Any) -> str:
    """`value` as a NAS name, or "" if it cannot be one. Nothing is repaired: a text
    with any other character in it is not used at all."""
    if not isinstance(value, str):
        return ""
    text = value.strip()
    return text if _NAME.fullmatch(text) else ""


def clean_account(value: Any) -> str:
    """`value` as the name of a NAS account, or "" if it cannot be one."""
    if not isinstance(value, str):
        return ""
    text = value.strip()
    return text if len(text) <= MAX_ACCOUNT_LENGTH and text.isprintable() else ""


def clean_minutes(value: Any) -> Optional[int]:
    """`value` as DSM's Logout timer, in minutes, or None if it cannot be one."""
    if isinstance(value, str) and value.isascii() and value.isdigit():
        value = int(value[:9])
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if 1 <= value <= 65535 else None


def _host(cfg: Mapping[str, Any]) -> str:
    try:
        return urlsplit(str(cfg.get("base_url") or "")).hostname or ""
    except ValueError:
        return ""


def nas_labels(
    configs: Mapping[str, Mapping[str, Any]], *, unnamed: Optional[str] = None
) -> Dict[str, str]:
    """The name of every NAS in `configs`, by id. No two are the same (whatever the
    case), and none is another NAS's id, so a name always means one NAS.

    `unnamed` is what to call a NAS that has no name or model yet, in place of its id."""
    configs = dict(configs)  # the owner may add or remove one meanwhile
    base = {
        alias: clean_name(cfg.get("name"))
        or clean_name(cfg.get("model"))
        or (alias if unnamed is None else unnamed)
        for alias, cfg in configs.items()
    }
    ids = {alias.casefold(): alias for alias in configs}

    def clashes(labels: Mapping[str, str]) -> set:
        seen: Dict[str, list] = {}
        for alias, label in labels.items():
            seen.setdefault(label.casefold(), []).append(alias)
        return {
            alias
            for label, aliases in seen.items()
            for alias in aliases
            if len(aliases) > 1 or ids.get(label, alias) != alias
        }

    # Two of one model are told apart by the NAS's own name, then its address, and in
    # the end by the id, which is unique.
    labels = dict(base)
    for tell in (
        lambda alias: clean_name(configs[alias].get("hostname")),
        lambda alias: _host(configs[alias]),
        lambda alias: alias,
    ):
        for alias in clashes(labels):
            extra = tell(alias)
            if extra:
                labels[alias] = f"{base[alias]} ({extra})"
    return labels


def resolve_nas(
    configs: Mapping[str, Mapping[str, Any]], given: Any, allowed: Optional[Iterable[str]] = None
) -> Optional[str]:
    """The id of the NAS that `given`, an id or a name, means, or None. With `allowed`,
    only those ids are ever answered."""
    if not isinstance(given, str):
        return None
    usable = set(configs) if allowed is None else set(configs) & set(allowed)
    if given in usable:
        return given
    wanted = given.strip().casefold()
    for alias, label in nas_labels(configs).items():
        if label.casefold() == wanted and alias in usable:
            return alias
    return None
