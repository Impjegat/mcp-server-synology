# src/broker/identity.py - Learning what a NAS is from the NAS itself.
#
# Just after a private sign-in, the new session is used for two reads: the model
# ("DS923+") and the NAS's own name. They are kept in settings.json, and tell two NAS
# units with one name apart (see nas_names.py). What a NAS is called is the owner's to
# say: one with no name yet is called "Synology" and not by its model.
# Each sign-in, and a client's use of the NAS once a minute at most, also reads the NAS's
# Logout timer (DSM's Control Panel > Security), which is what decides how long a session may be unused.
# It is a convenience, never a condition: it runs in the background, a sign-in has
# already succeeded when it starts, and any failure leaves what was known as it was.

import logging
import threading
import time
from typing import Any, Callable, Dict, MutableMapping, Optional

from nas_names import UNNAMED, clean_minutes, clean_name

logger = logging.getLogger(__name__)

# (base_url, session id, SynoToken, verify) -> {"model": ..., "hostname": ...}
Reader = Callable[[str, str, Optional[str], Any], Dict[str, str]]
# The same arguments -> the Logout timer in minutes, None if the NAS will not say
TimerReader = Callable[[str, str, Optional[str], Any], Optional[int]]

_NO_SUCH_VERSION = 104
# No such API, no such method, no permission: this account will not be told.
_WILL_NOT_SAY = frozenset({102, 103, 105})
# How often a session in use is asked for the timer, at most.
_TIMER_EVERY_SECONDS = 60.0


def read_logout_timer(
    base_url: str, session_id: str, syno_token: Optional[str], verify_ssl: Any
) -> Optional[int]:
    """DSM's Logout timer in minutes, or None if the NAS answered without giving it (an
    account that may not read it, for example). Raises if there was no answer, or an
    error that says nothing about the timer."""
    from utils.synology_api import SynologyAPIClient

    api = SynologyAPIClient(base_url, session_id, verify_ssl, syno_token=syno_token)
    # The newest version first: which ones there are depends on the DSM version.
    for version in range(6, 0, -1):
        reply = api.get("SYNO.Core.Security.DSM", "get", version)
        if reply.get("success"):
            data = reply.get("data")
            return clean_minutes(data.get("timeout")) if isinstance(data, dict) else None
        code = (reply.get("error") or {}).get("code")
        if code in _WILL_NOT_SAY:
            return None
        if code != _NO_SUCH_VERSION:
            raise ConnectionError("the NAS did not answer the question")
    return None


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
    next sign-in if that did not work. Its Logout timer is read at every sign-in and
    again while a client uses the NAS, since the owner can change it at any time."""

    def __init__(
        self,
        nas_configs: MutableMapping[str, Dict[str, Any]],
        save: Callable[[str, Dict[str, Any]], bool],
        *,
        reader: Reader = read_identity,
        timer_reader: Optional[TimerReader] = None,
        background: bool = True,
        clock: Callable[[], float] = time.monotonic,
    ):
        self._nas_configs = nas_configs
        self._save = save
        self._reader = reader
        self._timer_reader = timer_reader
        self._background = background
        self._lock = threading.Lock()
        self._clock = clock
        self._timer_read: Dict[tuple, float] = {}  # (id, address) -> when it was last asked
        self._silent: set = set()  # the ids of those that do not tell their timer
        self._known: set = set()  # (id, address) already read, or being read

    def signed_in(self, nas: str, session_id: str, syno_token: Optional[str]) -> None:
        cfg = self._nas_configs.get(nas)
        if cfg is None:
            return
        key = (nas, cfg["base_url"])
        with self._lock:
            self._timer_read[key] = self._clock()
            named = key in self._known
            self._known.add(key)
        args = (key, session_id, syno_token, cfg.get("verify_ssl", True), named)
        if self._background:
            threading.Thread(target=self._read, args=args, daemon=True).start()
        else:
            self._read(*args)

    def used(self, nas: str, session_id: str, syno_token: Optional[str]) -> None:
        """A client's call has just used this session. Reading the timer now does not
        keep the session alive any longer than that call did."""
        cfg = self._nas_configs.get(nas)
        if cfg is None or self._timer_reader is None:
            return
        key = (nas, cfg["base_url"])
        with self._lock:
            now = self._clock()
            last = self._timer_read.get(key)
            if last is not None and now - last < _TIMER_EVERY_SECONDS:
                return
            self._timer_read[key] = now
        args = (self._timer_reader, key, session_id, syno_token, cfg.get("verify_ssl", True))
        if self._background:
            threading.Thread(target=self._learn_timer, args=args, daemon=True).start()
        else:
            self._learn_timer(*args)

    def _read(
        self, key: tuple, session_id: str, syno_token: Optional[str], verify: Any, named: bool
    ) -> None:
        if self._timer_reader is not None:
            self._learn_timer(self._timer_reader, key, session_id, syno_token, verify)
        if not named:
            self._learn(key, session_id, syno_token, verify)

    def _learn_timer(
        self,
        reader: TimerReader,
        key: tuple,
        session_id: str,
        syno_token: Optional[str],
        verify: Any,
    ) -> None:
        nas, base_url = key
        try:
            minutes = reader(base_url, session_id, syno_token, verify)
        except Exception as error:
            logger.warning("The NAS's Logout timer could not be read (%s)", type(error).__name__)
            return
        if minutes is None and nas not in self._silent:
            self._silent.add(nas)  # said once, not at every read
            logger.warning("The NAS does not tell this account its Logout timer")
        cfg = self._nas_configs.get(nas)
        if cfg is None or cfg["base_url"] != base_url or cfg.get("logout_minutes") == minutes:
            return
        if minutes is None:
            cfg.pop("logout_minutes", None)
        else:
            cfg["logout_minutes"] = minutes
        if not self._save(nas, {"logout_minutes": minutes}):
            logger.warning(
                "The Logout timer could not be saved, so it is kept until the next start"
            )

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
