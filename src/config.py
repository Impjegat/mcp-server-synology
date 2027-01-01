# src/config.py - Configuration management
# Loads all settings from XDG standard config directory (~/.config/synology-mcp/settings.json).
# Supports multiple NAS and server settings.

import json
import logging
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv

from nas_names import clean_account, clean_minutes, clean_name
from utils.nas_tls import pin_for

# Setup logger
logger = logging.getLogger("synology-mcp")


class InsecureURLError(ValueError):
    """Raised at startup when a configured NAS URL does not use HTTPS."""


class ManualAuthConfigError(ValueError):
    """Raised at startup when broker (manual authentication) mode is combined
    with a stored credential or automatic login. The message names the
    offending settings and never their values."""


# Authentication modes. `legacy` is the long-standing behaviour: credentials
# come from settings.json or .env and the server logs in by itself. `broker`
# is manual authentication: the process holds no NAS password, no OTP and no
# trusted-device token, never logs in on its own and never renews a session
# from a stored secret — a person signs in privately and only the resulting
# session is handed to it (plans/shipped/2026-10-06-manual-authentication/PLAN.md).
AUTH_MODE_LEGACY = "legacy"
AUTH_MODE_BROKER = "broker"
_AUTH_MODES = (AUTH_MODE_LEGACY, AUTH_MODE_BROKER)


def parse_auth_mode(value: Optional[str]) -> str:
    """Parse SYNOLOGY_AUTH_MODE. Unset or empty means `legacy`; anything that
    isn't a known mode is an error rather than a silent fallback, so a typo
    can never quietly turn a manual-authentication deployment into a
    password-holding one."""
    if value is None or not value.strip():
        return AUTH_MODE_LEGACY
    lowered = value.strip().lower()
    if lowered not in _AUTH_MODES:
        raise ManualAuthConfigError(
            f"SYNOLOGY_AUTH_MODE must be one of {', '.join(_AUTH_MODES)}; "
            "the value given is not recognised."
        )
    return lowered


# Before CA-bundle-path support, VERIFY_SSL's parsing was
# `.lower() == "true"`, so any other value — including these common
# boolean aliases — silently meant "disabled". Recognizing them here keeps
# that working rather than turning a working (if insecure) upgrade into a
# hard failure the first time DSM is contacted, while any other string is
# now treated as a CA-bundle path instead of silently disabling
# verification.
_VERIFY_SSL_TRUTHY = {"true", "1", "yes", "on"}
_VERIFY_SSL_FALSY = {"false", "0", "no", "off"}


def _parse_verify_ssl(value: str) -> Any:
    """Parse VERIFY_SSL's env-var string form into what `requests`' own
    `verify=` parameter accepts: True, False, or a path to a CA bundle file
    (e.g. for a private CA or self-signed certificate, without disabling
    verification outright). `REQUESTS_CA_BUNDLE` already works as a global
    override today; this is the equivalent per-server setting."""
    lowered = value.strip().lower()
    if lowered in _VERIFY_SSL_TRUTHY:
        return True
    if lowered in _VERIFY_SSL_FALSY:
        return False
    return value.strip()


_BROKER_TLS_HELP = (
    "Set VERIFY_SSL (or server.verify_ssl in settings.json) to true, or to the path of the "
    "CA bundle (a file, or a directory of certificates) that signed the NAS's certificate."
)


def _broker_tls_problem(value: Any) -> Optional[str]:
    """Why `value`, the final VERIFY_SSL setting, cannot be used in manual
    authentication, or None if it can. Never repeats the value.

    Manual authentication sends the NAS password and one-time code over TLS, and
    only a verified connection makes that safe, so the setting must be `true` or
    the path of a CA bundle that exists. `false`, an empty string (which
    `requests` reads as "do not verify") and anything that is not a boolean or a
    string are refused; so is a path that is not there, which would otherwise
    only fail at the first sign-in."""
    if value is True:
        return None
    if isinstance(value, str) and value.strip():
        path = value.strip()
        if os.path.isfile(path) or os.path.isdir(path):
            return None
        return f"VERIFY_SSL / server.verify_ssl names a CA bundle that cannot be found. {_BROKER_TLS_HELP}"
    return (
        "Manual authentication verifies the NAS's TLS certificate, so verification may not be "
        f"switched off or left empty. {_BROKER_TLS_HELP}"
    )


def _parse_restricted_mode(value: Any) -> bool:
    """Parse RESTRICTED_MODE's env-var or settings.json string form.

    Unlike VERIFY_SSL, there's no non-boolean meaning to fall back to here,
    so this fails closed rather than open: restricted mode is the only
    barrier against write actions from the (necessarily administrator)
    account this server runs as, so a value we don't recognize must never
    silently disable it the way a plain `.lower() == "true"` comparison
    would (e.g. `RESTRICTED_MODE=1` previously left restricted mode off).
    Only an explicit falsy value turns it off; everything else — including
    an unrecognized string — leaves it on and logs a warning.
    """
    if isinstance(value, bool):
        return value
    lowered = str(value).strip().lower()
    if lowered in _VERIFY_SSL_FALSY:
        return False
    if lowered not in _VERIFY_SSL_TRUTHY:
        logger.warning(
            f"RESTRICTED_MODE value {value!r} is not a recognized true/false value "
            "— leaving restricted mode ON. Use one of "
            f"{sorted(_VERIFY_SSL_TRUTHY | _VERIFY_SSL_FALSY)} to be explicit."
        )
    return True


# XDG Base Directory Specification: ~/.config/synology-mcp/
# Looked up lazily: `os.environ.get(name, Path.home() / ...)` evaluates Path.home() even when
# the variable is set, which raises in a process started with a minimal environment (no
# HOME/USERPROFILE), such as the private login worker.
XDG_CONFIG_HOME: Path = (
    Path(os.environ["XDG_CONFIG_HOME"])
    if os.environ.get("XDG_CONFIG_HOME")
    else Path.home() / ".config"
)
CONFIG_DIR = XDG_CONFIG_HOME / "synology-mcp"
SETTINGS_FILE = CONFIG_DIR / "settings.json"

# Example settings.json structure for documentation
SETTINGS_JSON_EXAMPLE = """
{
  "synology": {
    "nas1": {
      "host": "192.168.1.100",
      "port": 5001,
      "username": "admin",
      "password": "your_password",
      "note": "Primary NAS at home"
    },
    "nas2": {
      "host": "192.168.1.200",
      "port": 5001,
      "username": "admin",
      "password": "your_password",
      "note": "Backup NAS"
    }
  },
  "server": {
    "auto_login": true,
    "verify_ssl": true,
    "session_timeout": 3600,
    "debug": false,
    "log_level": "INFO",
    "restricted_mode": true,
    "max_file_content_size": 1000000
  }
}
"""


# What a NAS is called (see nas_names.py). None is a credential.
_IDENTITY_FIELDS = ("name", "model", "hostname")
# The NAS's own Logout timer in minutes, as it said at the last sign-in.
_TIMER_FIELD = "logout_minutes"
_APPROVED_FIELD = "certificate_approved"
_DAY = re.compile(r"\d{4}-\d{2}-\d{2}")


class SynologyConfig:
    """Configuration manager for Synology MCP Server."""

    # Held while settings.json is read, changed and written back, so two changes made
    # at once cannot lose one another.
    _settings_lock = threading.Lock()

    def __init__(self, env_file: Optional[str] = None):
        """Initialize configuration from settings.json."""
        # The mode is read from the real process environment only — never from
        # a .env file, which broker mode must not load at all.
        self.auth_mode = parse_auth_mode(os.environ.get("SYNOLOGY_AUTH_MODE"))
        # Names (never values) of stored-credential settings found in broker
        # mode; reported together once everything has been read.
        self._broker_violations: List[str] = []

        # Legacy .env support (deprecated - use settings.json instead). Broker
        # mode never reads it: no silent fallback to a file that may hold a
        # password.
        if self.auth_mode == AUTH_MODE_LEGACY:
            if env_file:
                load_dotenv(env_file)
            elif os.path.exists(".env"):
                load_dotenv(".env")

        self._load_env_settings()
        self._load_settings()
        self._apply_final_tls_setting()
        if self.auth_mode == AUTH_MODE_BROKER:
            self._finish_broker_mode()

    def _apply_final_tls_setting(self) -> None:
        """Give every NAS entry the one final TLS setting.

        `server.verify_ssl` in settings.json overrides VERIFY_SSL after each NAS
        entry has been built from it. Left alone, the entries would keep the
        earlier value: the services, which read `verify_ssl` from here, would
        trust the configured CA bundle while the private login, which reads it
        from the entry, would use ordinary system trust. A NAS with a certificate of
        its own (`certificate_sha256`, the one the owner approved on the private page, or a
        `ca_file`) is verified against that instead; both paths read it from the entry (`verify_for`).
        """
        for entry in self.nas_configs.values():
            entry["verify_ssl"] = self._own_verify(entry)

    def _own_verify(self, entry: Dict[str, Any]) -> Any:
        """How the certificate of one NAS is verified, by what its entry says."""
        if entry.get("certificate_sha256"):
            return pin_for(entry["certificate_sha256"])
        return entry.get("ca_file") or self.verify_ssl

    def verify_for(self, base_url: str) -> Any:
        """How to verify the certificate of the NAS at `base_url`."""
        for entry in list(self.nas_configs.values()):
            if entry.get("base_url") == base_url:
                return entry.get("verify_ssl", self.verify_ssl)
        return self.verify_ssl

    def _finish_broker_mode(self) -> None:
        """Reject stored credentials and unverified TLS, and turn a bare
        SYNOLOGY_URL into the single endpoint "default" so NAS discovery works
        without a password."""
        if self._broker_violations:
            raise ManualAuthConfigError(
                "SYNOLOGY_AUTH_MODE=broker does not accept stored credentials, one-time "
                "codes, trusted-device tokens or automatic login. Remove these settings: "
                + ", ".join(sorted(set(self._broker_violations)))
                + "."
            )
        tls_problem = _broker_tls_problem(self.verify_ssl)
        if tls_problem:
            raise ManualAuthConfigError(tls_problem)
        if not self.nas_configs and self.synology_url:
            self.nas_configs["default"] = {
                "base_url": self.synology_url,
                "username": self.synology_username or "",
                "verify_ssl": self.verify_ssl,
                "note": "",
            }

    def _load_env_settings(self):
        """Load non-sensitive settings from environment / .env."""
        self.server_name = os.getenv("MCP_SERVER_NAME", "synology-mcp-server")
        self.server_version = os.getenv("MCP_SERVER_VERSION", "1.0.0")
        self.default_session_timeout = int(os.getenv("SESSION_TIMEOUT", "3600"))
        if self.auth_mode == AUTH_MODE_BROKER:
            # Broker mode never logs in by itself; an explicit request to is a
            # configuration error, not something to ignore silently.
            auto_login_env = os.getenv("AUTO_LOGIN")
            if auto_login_env is not None and auto_login_env.strip().lower() in _VERIFY_SSL_TRUTHY:
                self._broker_violations.append("AUTO_LOGIN")
            self.auto_login = False
        else:
            self.auto_login = os.getenv("AUTO_LOGIN", "true").lower() == "true"
        self.verify_ssl = _parse_verify_ssl(os.getenv("VERIFY_SSL", "true"))
        # Restricted mode: the server exposes only browsing and monitoring
        # tools by default (plans/shipped/2026-09-27-remediation-roadmap/
        # PLAN.md's stated objective for the initial installation).
        # Modifying tools (file writes/deletes, user
        # and container management, ...) are hidden from discovery and
        # rejected before any NAS request is made. Set to false deliberately
        # to enable the full tool set.
        self.restricted_mode = _parse_restricted_mode(os.getenv("RESTRICTED_MODE", "true"))
        self.debug = os.getenv("DEBUG", "false").lower() == "true"
        self.log_level = os.getenv("LOG_LEVEL", "INFO").upper()
        # get_file_content refuses to download a file larger than this (checked
        # via file metadata before any download request is made) — file
        # contents are sent to the MCP client's AI provider, and this tool is
        # exposed even in restricted mode.
        self.max_file_content_size = int(os.getenv("MAX_FILE_CONTENT_SIZE", str(1_000_000)))

        # Legacy single-NAS env vars (still supported as fallback)
        self.synology_url = os.getenv("SYNOLOGY_URL")
        if self.synology_url and not self.synology_url.lower().startswith("https://"):
            raise InsecureURLError(
                f"SYNOLOGY_URL must use HTTPS, got: {self.synology_url!r}. "
                "Set SYNOLOGY_URL to https://<your-nas>:5001 and ensure DSM has a "
                "valid TLS certificate (DSM Control Panel > Security > Certificate)."
            )
        self.synology_username = os.getenv("SYNOLOGY_USERNAME")
        self.synology_password = os.getenv("SYNOLOGY_PASSWORD")
        # One-shot 2FA code for legacy .env single-NAS users on first login.
        # Settings.json users store `device_id` per-NAS for ongoing reuse and
        # don't need this. Read-only here; auto-login consumes it but does
        # not clear it (auto-login only runs once per process start today).
        self.synology_otp_code = os.getenv("SYNOLOGY_OTP_CODE")
        if self.auth_mode == AUTH_MODE_BROKER:
            # Reject, and then drop the value so nothing downstream can use it.
            if self.synology_password:
                self._broker_violations.append("SYNOLOGY_PASSWORD")
            if self.synology_otp_code:
                self._broker_violations.append("SYNOLOGY_OTP_CODE")
            self.synology_password = None
            self.synology_otp_code = None

    def _check_file_permissions(self, path: Path) -> bool:
        """Check if secrets file has safe permissions (0600 or stricter).

        Returns True if permissions are safe, False otherwise.
        Prints warning if permissions are too open.

        POSIX only: os.getuid() and the group/other mode bits this check
        relies on don't exist on Windows (NTFS uses ACLs, not POSIX mode
        bits), so on platforms without os.getuid() the check is skipped
        with a warning instead of raising.
        """
        if not hasattr(os, "getuid"):
            logger.warning(
                f"Skipping file-permission check for {path}: not supported on "
                "this platform. Restrict access to this file yourself (it "
                "contains NAS credentials) via your OS's file permissions."
            )
            return True

        try:
            file_stat = path.stat()
            mode = file_stat.st_mode

            # Check if file is owned by current user
            if os.getuid() != file_stat.st_uid:
                logger.warning(f"{path} is owned by a different user (uid={file_stat.st_uid})")
                return False

            # Check for group/other read/write permissions
            if mode & (stat.S_IRWXG | stat.S_IRWXO):
                logger.warning(f"{path} has overly permissive permissions (mode={oct(mode)})")
                logger.warning(f"Recommended: chmod 600 {path}")
                return False

            return True
        except OSError as e:
            logger.warning(f"Could not check permissions for {path}: {e}")
            return False

    def _restrict_file_permissions(self, path: Path) -> bool:
        """Attempt to restrict `path` to the current user only, and report
        whether that attempt is known to have succeeded.

        POSIX: chmod 0600. Windows: shell out to `icacls` to strip
        inherited permissions and grant the current user Full Control,
        since Windows has no POSIX mode bits (NTFS uses ACLs) and Python's
        standard library has no built-in ACL API.

        Returns True if the restriction is known to have succeeded (or
        wasn't attempted because this platform is neither of the two
        handled above — matches this method's original silent-success
        behavior there), False if it's known to have failed. A caller about
        to write secret-bearing content to `path` should treat False as a
        reason not to write yet: reporting success regardless (the previous
        behavior here) can leave secrets sitting in a file other local
        users can read, especially on Windows, where a freshly-created file
        otherwise inherits its containing directory's ACLs rather than
        being unreadable-by-default the way a POSIX 0600 file is.
        """
        try:
            if hasattr(os, "getuid"):
                os.chmod(path, 0o600)
            elif sys.platform == "win32":
                user = os.environ.get("USERNAME") or os.getlogin()
                subprocess.run(
                    [
                        "icacls",
                        str(path),
                        "/inheritance:r",
                        "/grant:r",
                        f"{user}:F",
                    ],
                    capture_output=True,
                    check=True,
                    timeout=10,
                )
            return True
        except Exception as e:
            logger.warning(
                f"Could not restrict permissions on {path}: {e}. "
                "It contains NAS credentials — restrict access to it yourself."
            )
            return False

    def _atomic_write_settings(self, data: Dict[str, Any]) -> bool:
        """Atomically overwrite SETTINGS_FILE with `data`.

        Writes to a uniquely-named temp file in the same directory (so the
        final `os.replace` is on the same filesystem and therefore atomic;
        a unique name — rather than the previous fixed `settings.json.tmp`
        — avoids two concurrent writers colliding on the same temp file).

        Permissions are restricted on the temp file *before* any
        secret-bearing content is written to it, and writing only proceeds
        if that restriction is confirmed to have succeeded. On POSIX this
        makes no practical difference (`tempfile.mkstemp` already creates
        the file at mode 0600, ignoring umask, so `_restrict_file_permissions`
        just reconfirms it), but on Windows — where restriction means
        shelling out to `icacls`, and a freshly-created file otherwise
        inherits the containing directory's ACLs — restricting only after
        writing left every configured NAS's password briefly world/group
        readable, and left it that way indefinitely whenever the `icacls`
        call itself failed, since this method previously reported success
        regardless of that failure.

        Returns True on success, False on any failure (logged, and the temp
        file is always cleaned up on any exit path — never raised, since a
        failed settings write must never crash the server or fall back to
        printing what it was trying to save, and must never leave a
        half-written or insecurely-permissioned temp file behind).
        """
        tmp_path: Optional[Path] = None
        try:
            settings_dir = SETTINGS_FILE.parent
            settings_dir.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(
                dir=settings_dir, prefix="settings.", suffix=".json.tmp"
            )
            tmp_path = Path(tmp_name)
            os.close(fd)

            if not self._restrict_file_permissions(tmp_path):
                logger.warning(
                    f"Refusing to write {SETTINGS_FILE}: could not restrict "
                    f"permissions on the temp file at {tmp_path}. The "
                    "existing settings file, if any, was left unchanged."
                )
                return False

            tmp_path.write_text(json.dumps(data, indent=2))
            os.replace(tmp_path, SETTINGS_FILE)
            tmp_path = None  # moved into place — nothing left to clean up
            return True
        except Exception as e:
            logger.warning(f"Failed to save {SETTINGS_FILE}: {e}")
            return False
        finally:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def save_device_id(self, nas_name: str, device_id: str) -> bool:
        """Persist a freshly-issued DSM trusted-device token for `nas_name`.

        Reads the settings file fresh from disk (not from the parsed
        `self.nas_configs`, which only carries the fields this class knows
        about) so any other keys — other NAS entries, the `server` section,
        anything a future version added — survive untouched. Updates the
        in-memory config on success so the running process sees the new
        token immediately, without needing a restart.

        Returns True on success, False otherwise. Callers must not fall
        back to logging or printing `device_id` when this returns False —
        that would defeat the point of storing it out of logs in the first
        place; instead, the next login simply falls back to OTP again.

        Broker mode never persists a device token: a trusted-device grant is
        a reusable credential, and manual authentication asks for a fresh
        code at every new sign-in.
        """
        if self.auth_mode == AUTH_MODE_BROKER:
            logger.warning("Not saving a trusted-device token: broker mode never persists one.")
            return False

        if not SETTINGS_FILE.exists():
            logger.warning(
                f"Cannot save device token for '{nas_name}': {SETTINGS_FILE} does not exist "
                "(legacy .env configuration does not support persistent device tokens — "
                "migrate to settings.json)."
            )
            return False

        try:
            data = json.loads(SETTINGS_FILE.read_text())
        except (json.JSONDecodeError, OSError) as e:
            logger.warning(f"Cannot save device token for '{nas_name}': {e}")
            return False

        synology_section = data.get("synology", {})
        if nas_name not in synology_section or not isinstance(synology_section[nas_name], dict):
            logger.warning(f"Cannot save device token: '{nas_name}' not found in {SETTINGS_FILE}")
            return False

        synology_section[nas_name]["device_id"] = device_id
        if not self._atomic_write_settings(data):
            return False

        if nas_name in self.nas_configs:
            self.nas_configs[nas_name]["device_id"] = device_id
        return True

    def save_nas_identity(self, nas_name: str, fields: Dict[str, Any]) -> bool:
        """Write what a NAS said of itself (what it is called, and its `logout_minutes`)
        into its entry in settings.json, read fresh from disk so everything else in the
        file survives. A field given as None is taken out. Never a credential, so broker
        mode may do it. Returns whether it was saved."""
        if set(fields) - {*_IDENTITY_FIELDS, _TIMER_FIELD}:
            raise ValueError("only what a NAS said of itself is saved here")
        with self._settings_lock:
            try:
                data = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
                entry = data["synology"][nas_name]
                entry.update(fields)
                for key in [key for key in fields if fields[key] is None]:
                    del entry[key]
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                return False
            return self._atomic_write_settings(data)

    def save_account(self, nas_name: str, client: str, account: str) -> bool:
        """Remember the NAS account a client signed in with, to offer it at its next
        sign-in. Never a credential. Returns whether it is in settings.json too; if not,
        it is remembered until this process ends."""
        account = clean_account(account)
        if not account:
            raise ValueError("not the name of a NAS account")
        with self._settings_lock:
            entry = self.nas_configs.get(nas_name)
            if entry is None:
                return False
            entry["accounts"] = {**(entry.get("accounts") or {}), client: account}
            try:
                data = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
                saved = data["synology"][nas_name]
                known = saved.get("accounts")
                saved["accounts"] = {**(known if isinstance(known, dict) else {}), client: account}
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                return False
            return self._atomic_write_settings(data)

    @staticmethod
    def _entry_extras(nas_info: Dict[str, Any]) -> Dict[str, Any]:
        """The optional parts of a NAS's entry: what it is called, the accounts used on
        it, and the certificate it is verified against if that is its own."""
        extras: Dict[str, Any] = {
            key: clean_name(nas_info.get(key))
            for key in _IDENTITY_FIELDS
            if clean_name(nas_info.get(key))
        }
        minutes = clean_minutes(nas_info.get(_TIMER_FIELD))
        if minutes is not None:
            extras[_TIMER_FIELD] = minutes
        fingerprint = nas_info.get("certificate_sha256")
        if fingerprint:
            # Kept even if it is no fingerprint: every connection then fails, instead of
            # falling back to another check than the owner chose.
            extras["certificate_sha256"] = str(fingerprint)
            # The day the owner approved it, for the page. One approved by an earlier
            # version has none.
            approved = nas_info.get(_APPROVED_FIELD)
            if isinstance(approved, str) and _DAY.fullmatch(approved):
                extras[_APPROVED_FIELD] = approved
        # The NAS account each client signed in with last. Names only, never a credential.
        accounts = nas_info.get("accounts")
        if isinstance(accounts, dict):
            known = {str(client): clean_account(name) for client, name in accounts.items()}
            extras["accounts"] = {client: name for client, name in known.items() if name}
        ca_file = nas_info.get("ca_file")
        if isinstance(ca_file, str) and ca_file.strip():
            # A bare name is a file beside settings.json. One that is missing is not
            # replaced by anything: every connection to that NAS then fails.
            path = CONFIG_DIR / ca_file.strip()
            if not path.exists():
                logger.warning("The certificate file of a NAS (its ca_file) cannot be found")
            extras["ca_file"] = str(path)
        return extras

    def settings_writable(self) -> bool:
        """Whether settings.json is there and can be rewritten by this process."""
        return os.access(SETTINGS_FILE, os.W_OK) and os.access(SETTINGS_FILE.parent, os.W_OK)

    def nas_entries_on_disk(self) -> Dict[str, Any]:
        """The `synology` section of settings.json as it is now, or {}."""
        try:
            section = json.loads(SETTINGS_FILE.read_text(encoding="utf-8")).get("synology")
        except (OSError, ValueError, AttributeError):
            return {}
        return section if isinstance(section, dict) else {}

    def change_nas(self, nas_name: str, fields: Optional[Dict[str, Any]], *, new: bool) -> bool:
        """Broker mode only: add a NAS (`new`), change one, or remove it (`fields` None)
        in settings.json and in this process. A field given as None is taken out of the
        entry, and everything else in the file is kept. The file before the change is
        kept beside it as `settings.json.previous`. Returns whether it was saved; if
        not, nothing changed."""
        if self.auth_mode != AUTH_MODE_BROKER:
            raise ValueError("NAS units are changed this way in broker mode only")
        allowed = {"host", "port", "username", "ca_file", "certificate_sha256", _APPROVED_FIELD}
        allowed |= {*_IDENTITY_FIELDS, _TIMER_FIELD}
        if fields is not None and set(fields) - allowed:
            raise ValueError("a NAS entry has no such setting")
        with self._settings_lock:
            try:
                data = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
                section = data["synology"]
                if new == (nas_name in section):
                    return False
                if fields is None:
                    del section[nas_name]
                else:
                    entry = {**section.get(nas_name, {}), **fields}
                    section[nas_name] = {k: v for k, v in entry.items() if v is not None}
            except (OSError, ValueError, KeyError, TypeError):
                return False
            previous = SETTINGS_FILE.with_name(SETTINGS_FILE.name + ".previous")
            try:
                shutil.copy2(SETTINGS_FILE, previous)
                self._restrict_file_permissions(previous)
            except OSError:
                pass  # a missing backup must not stop a valid change
            if not self._atomic_write_settings(data):
                return False
            if fields is None:
                self.nas_configs.pop(nas_name, None)
            else:
                info = section[nas_name]
                extras = self._entry_extras(info)
                self.nas_configs[nas_name] = {
                    "base_url": f"https://{info['host']}:{info.get('port', 5001)}",
                    "username": info.get("username", ""),
                    "verify_ssl": self._own_verify(extras),
                    "note": info.get("note", ""),
                    **extras,
                }
            return True

    def _load_settings(self):
        """Load all settings from XDG config directory (~/.config/synology-mcp/settings.json)."""
        self.nas_configs: Dict[str, Dict[str, Any]] = {}

        if SETTINGS_FILE.exists():
            # Check file permissions - refuse to load if insecure
            if not self._check_file_permissions(SETTINGS_FILE):
                logger.error("Refusing to load settings with insecure permissions")
                return

            try:
                data = json.loads(SETTINGS_FILE.read_text())

                # Load Synology NAS credentials
                synology_section = data.get("synology", {})

                if not synology_section:
                    logger.warning(f"No 'synology' section found in {SETTINGS_FILE}")

                for nas_name, nas_info in synology_section.items():
                    if not isinstance(nas_info, dict):
                        logger.warning(
                            f"Invalid entry for NAS '{nas_name}' - expected object, got {type(nas_info)}"
                        )
                        continue

                    host = nas_info.get("host", "")
                    # 5001 is DSM's default HTTPS port; 5000 is HTTP-only and
                    # would fail outright given the HTTPS-only base_url below.
                    port = nas_info.get("port", 5001)
                    username = nas_info.get("username", "")
                    broker_mode = self.auth_mode == AUTH_MODE_BROKER
                    identity = self._entry_extras(nas_info)
                    if broker_mode:
                        # Endpoint metadata only. A credential here is a
                        # configuration error; record which field, never its
                        # value, and keep it out of everything below.
                        for secret_key in ("password", "otp_code", "device_id"):
                            if nas_info.get(secret_key):
                                self._broker_violations.append(f"synology.{nas_name}.{secret_key}")
                    password = "" if broker_mode else nas_info.get("password", "")
                    # Optional 2FA/OTP support (DSM Login Web API Guide):
                    #   - `otp_code`: one-shot code from authenticator. Needed
                    #     only on the FIRST login after enabling 2FA on the
                    #     DSM account. After that first login, DSM issues a
                    #     device token (`did`); paste it as `device_id` and
                    #     remove `otp_code`.
                    #   - `device_id`: long-lived trusted-device token. When
                    #     present, DSM skips OTP for this login and for the
                    #     silent re-auth path (DSM error 119 recovery).
                    otp_code = None if broker_mode else (nas_info.get("otp_code") or None)
                    device_id = None if broker_mode else (nas_info.get("device_id") or None)

                    if not host:
                        logger.warning(f"Missing 'host' for NAS '{nas_name}' in {SETTINGS_FILE}")
                        continue
                    if not username and not broker_mode:
                        logger.warning(
                            f"Missing 'username' for NAS '{nas_name}' in {SETTINGS_FILE}"
                        )
                        continue
                    if not password and not broker_mode:
                        logger.warning(
                            f"Missing 'password' for NAS '{nas_name}' in {SETTINGS_FILE}"
                        )
                        continue

                    # HTTPS-only: never fall back to plain http:// based on port
                    # number. If DSM isn't serving HTTPS on this port, the
                    # connection will simply fail rather than transmit in the
                    # clear.
                    base_url = f"https://{host}:{port}"

                    if broker_mode:
                        # A NAS is configured by where it is, not by a secret:
                        # discovery and status work before anyone has signed in.
                        self.nas_configs[nas_name] = {
                            "base_url": base_url,
                            "username": username,
                            "verify_ssl": self.verify_ssl,
                            "note": nas_info.get("note", ""),
                            **identity,
                        }
                        continue

                    self.nas_configs[nas_name] = {
                        "base_url": base_url,
                        "username": username,
                        "password": password,
                        "verify_ssl": self.verify_ssl,
                        "note": nas_info.get("note", ""),
                        "otp_code": otp_code,
                        "device_id": device_id,
                        **identity,
                    }

                # Load server settings (override env vars if present)
                server_section = data.get("server", {})
                if server_section:
                    if "auto_login" in server_section:
                        if self.auth_mode == AUTH_MODE_BROKER:
                            if server_section["auto_login"]:
                                self._broker_violations.append("server.auto_login")
                        else:
                            self.auto_login = server_section["auto_login"]
                    if "verify_ssl" in server_section:
                        value = server_section["verify_ssl"]
                        self.verify_ssl = (
                            _parse_verify_ssl(value) if isinstance(value, str) else value
                        )
                    if "session_timeout" in server_section:
                        self.default_session_timeout = server_section["session_timeout"]
                    if "debug" in server_section:
                        self.debug = server_section["debug"]
                    if "log_level" in server_section:
                        self.log_level = server_section["log_level"].upper()
                    if "restricted_mode" in server_section:
                        self.restricted_mode = _parse_restricted_mode(
                            server_section["restricted_mode"]
                        )
                    if "max_file_content_size" in server_section:
                        self.max_file_content_size = int(server_section["max_file_content_size"])

            except json.JSONDecodeError as e:
                logger.error(f"Failed to parse {SETTINGS_FILE}: {e}")
            except OSError as e:
                logger.error(f"Failed to read {SETTINGS_FILE}: {e}")
        else:
            # No settings file
            logger.info(f"No {SETTINGS_FILE} found")

    # ------------------------------------------------------------------
    # Public helpers
    # ------------------------------------------------------------------

    @staticmethod
    def get_config_dir() -> Path:
        """Return the XDG config directory path."""
        return CONFIG_DIR

    @staticmethod
    def get_settings_file() -> Path:
        """Return the settings file path."""
        return SETTINGS_FILE

    def get_nas_names(self) -> List[str]:
        """Return the list of configured NAS names."""
        return list(self.nas_configs.keys())

    def has_synology_credentials(self) -> bool:
        """Check if at least one NAS has credentials. Never true in broker
        mode, which holds none."""
        if self.auth_mode == AUTH_MODE_BROKER:
            return False
        return bool(self.nas_configs) or bool(
            self.synology_url and self.synology_username and self.synology_password
        )

    def has_nas_endpoints(self) -> bool:
        """Check if at least one NAS is configured, with or without credentials."""
        return bool(self.nas_configs) or bool(self.synology_url)

    def iter_configured_secrets(self):
        """Yield every configured (not necessarily yet-live) secret value
        that's safe to blanket-mask as a verbatim substring wherever it
        appears in logs or tool output.

        Covers passwords and trusted-device tokens from settings.json's
        per-NAS entries, plus the legacy `.env` single-NAS password —
        across both, whether or not a session has ever been established.
        Used to redact these even before login makes them "live" (see
        `auth.iter_live_secrets`, which covers session IDs/SynoTokens/
        device IDs that only exist post-login).

        Deliberately excludes `otp_code`: DSM's 2FA code is always exactly
        6 digits, and blanket-masking a short, purely-numeric value as a
        substring risks corrupting unrelated legitimate output that
        happens to contain the same digits (a file size, a port number, a
        timestamp fragment, ...) rather than protecting anything — it's
        one-shot and typically stale by the time anything would need
        redacting, and its actual leak vector (a login request's URL/body)
        is already covered unconditionally by redact()'s own `otp_code=`
        key=value pattern, independent of this list.

        Always yields `str`: settings.json is user-edited JSON, and nothing
        stops `password`/`device_id` from being written as a bare JSON
        number rather than a quoted string — valid JSON, but redact()'s
        `str.replace()` would raise on a non-string value, which would
        surface as an unhandled exception from inside an error handler
        wherever this feeds `redact()` (see `_call_tool`'s except clauses).
        """
        for nas_cfg in self.nas_configs.values():
            for key in ("password", "device_id"):
                value = nas_cfg.get(key)
                if value:
                    yield str(value)
        if self.synology_password:
            yield self.synology_password

    def get_synology_config(self, nas_name: Optional[str] = None) -> Dict[str, Any]:
        """Get connection config for a specific NAS (or the first/legacy one).

        Args:
            nas_name: Key from settings.json (e.g. 'nas1'). If None, returns
                      the first configured NAS or falls back to .env values.
        """
        if nas_name and nas_name in self.nas_configs:
            return self.nas_configs[nas_name]

        # Return first available from settings.json
        if self.nas_configs:
            first = next(iter(self.nas_configs.values()))
            return first

        # Legacy .env fallback
        return {
            "base_url": self.synology_url,
            "username": self.synology_username,
            "password": self.synology_password,
            "verify_ssl": self.verify_ssl,
            "otp_code": self.synology_otp_code,
            "device_id": None,
        }

    def resolve_base_url(self, nas_name: str) -> Optional[str]:
        """Get the base_url for a NAS name, or None if not found."""
        cfg = self.nas_configs.get(nas_name)
        return cfg["base_url"] if cfg else None

    def validate_config(self) -> list[str]:
        """Validate configuration and return list of errors."""
        errors = []
        if self.auth_mode == AUTH_MODE_BROKER:
            if not self.has_nas_endpoints():
                errors.append("No NAS endpoint configured in settings.json or SYNOLOGY_URL")
        elif not self.has_synology_credentials():
            errors.append("No Synology credentials found in settings.json or .env")
        if self.default_session_timeout < 60:
            errors.append("SESSION_TIMEOUT must be at least 60 seconds")
        return errors

    def __str__(self) -> str:
        nas_names = ", ".join(self.nas_configs.keys()) if self.nas_configs else "none"
        return (
            f"SynologyConfig(nas=[{nas_names}], auth_mode={self.auth_mode}, "
            f"auto_login={self.auto_login}, restricted_mode={self.restricted_mode})"
        )


# Global config instance
config = SynologyConfig()
