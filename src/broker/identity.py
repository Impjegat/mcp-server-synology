# src/broker/identity.py - Learning what a NAS is from the NAS itself.
#
# Just after a private sign-in, the new session is used for two reads: the model
# ("DS923+") and the NAS's own name. They are kept in settings.json, and tell two NAS
# units with one name apart (see nas_names.py). What a NAS is called is the owner's to
# say: one with no name yet is called "Synology" and not by its model.
# It is a convenience, never a condition: it runs in the background, a sign-in has
# already succeeded when it starts, and any failure leaves the name as it was.

import logging
import threading
from typing import Any, Callable, Dict, MutableMapping, Optional

from nas_names import UNNAMED, clean_name

logger = logging.getLogger(__name__)

# (base_url, session id, SynoToken, verify) -> {"model": ..., "hostname": ...}
Reader = Callable[[str, str, Optional[str], Any], Dict[str, str]]


def read_identity(
    base_url: str, session_id: str, syno_token: Optional[str], verify_ssl: Any
) -> Dict[str, str]:
    """What the NAS says it is: `model` and `hostname`, each only if it gave one that
    can be used as a name. May raise what the API client raises."""
    from utils.synology_api import SynologyAPIClient

    api = SynologyAPIClient(base_url, session_id, verify_ssl, syno_token=syno_token)

    def field(name: str, *call: Any) -> str:
        reply = api.get(*call)
        data = reply.get("data") if reply.get("success") else None
        return clean_name(data.get(name)) if isinstance(data, dict) else ""

    found = {
        # The same two calls, in the same order, as `SynologyHealth.system_info`.
        "model": field("model", "SYNO.Core.System", "info")
        or field("model", "SYNO.DSM.Info", "getinfo", 2),
        "hostname": field("hostname", "SYNO.FileStation.Info", "get", 2),
    }
    return {key: value for key, value in found.items() if value}


class IdentityLearner:
    """Reads a NAS's model once per address while the broker runs, and again at the
    next sign-in if that did not work."""

    def __init__(
        self,
        nas_configs: MutableMapping[str, Dict[str, Any]],
        save: Callable[[str, Dict[str, str]], bool],
        *,
        reader: Reader = read_identity,
        background: bool = True,
    ):
        self._nas_configs = nas_configs
        self._save = save
        self._reader = reader
        self._background = background
        self._lock = threading.Lock()
        self._known: set = set()  # (id, address) already read, or being read

    def signed_in(self, nas: str, session_id: str, syno_token: Optional[str]) -> None:
        cfg = self._nas_configs.get(nas)
        if cfg is None:
            return
        key = (nas, cfg["base_url"])
        with self._lock:
            if key in self._known:
                return
            self._known.add(key)
        args = (key, session_id, syno_token, cfg.get("verify_ssl", True))
        if self._background:
            threading.Thread(target=self._learn, args=args, daemon=True).start()
        else:
            self._learn(*args)

    def _learn(self, key: tuple, session_id: str, syno_token: Optional[str], verify: Any) -> None:
        nas, base_url = key
        try:
            found = self._reader(base_url, session_id, syno_token, verify)
        except Exception as error:
            # The type only: the text of a failed request can carry the session id.
            logger.warning("The NAS's model could not be read (%s)", type(error).__name__)
            found = {}
        if not found.get("model"):
            with self._lock:
                self._known.discard(key)
        cfg = self._nas_configs.get(nas)
        if cfg is None or cfg["base_url"] != base_url:
            return  # removed, or now another address: this is not about it any more
        changed = {name: value for name, value in found.items() if cfg.get(name) != value}
        if not changed:
            return
        if not clean_name(cfg.get("name")) and not clean_name(cfg.get("model")):
            changed["name"] = UNNAMED
        cfg.update(changed)
        if not self._save(nas, changed):
            logger.warning("The NAS's model could not be saved, so it is kept until the next start")
