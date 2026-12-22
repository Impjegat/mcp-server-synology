# src/private_auth/owner.py - Proving that the person at the browser is the owner.
#
# The owner signs in to the private interface with a passkey (WebAuthn) held on a
# trusted device: a phone or laptop that no AI application can operate. The
# broker stores only the passkey's PUBLIC key and a counter, so the file holds
# nothing that could be used to sign in.
#
# Enrollment is a human administration step on the broker host: `broker_main.py
# enroll new-code` prints a one-time code, the owner opens the enrollment page on
# the trusted device, types it, and registers the passkey. Once a passkey exists,
# a further one can be added in two ways only: by running that command again, on the
# host, or from the private page by an owner who is signed in and has just proved a
# passkey they already hold, for exactly that purpose (`begin_additional_enrollment`)
# (plans/shipped/2026-10-06-manual-authentication/PLAN.md §3.2, §5.1).

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

# The private page's own log, so what is said here is read where its lines are.
logger = logging.getLogger("synology-private-login")

STATE_TTL_SECONDS = 120
MAX_OUTSTANDING_CHALLENGES = 256
DEFAULT_CODE_MINUTES = 10

# What a challenge was made for. Anyone who can reach the page can ask for either
# kind, so each may be redeemed only for its own purpose.
_PURPOSE_SIGN_IN = "sign-in"
_PURPOSE_ENROLL = "enroll"
# A fresh passkey check for one particular change to the broker's settings. Its
# challenge is bound to the digest of that change, and it cannot be redeemed as a
# sign-in (or the other way round).
_PURPOSE_CONFIRM = "confirm"

# What a confirmation is bound to when the thing being approved is "add another
# passkey". A settings change is bound to a 64-digit digest of the change, so neither
# can ever stand in for the other.
ADD_PASSKEY_BINDING = "add-passkey"
# How long the code behind an addition from the page stays open: a little longer than a
# challenge lives, since the new passkey is created straight after the confirmation.
ADD_PASSKEY_MINUTES = 3


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


@dataclass(frozen=True)
class StoredCredential:
    credential_id: bytes
    public_key: bytes
    sign_count: int
    label: str
    created: str
    # Whether the browser last reached it on its own device (Windows Hello, or a password
    # manager Windows knows) and not on a phone or a security key. False until it has.
    on_device: bool = False


class OwnerStore:
    """The owner's passkeys, and the pending enrollment code, in one JSON file.

    Written atomically and readable only by the account running the broker where
    the platform supports that. It holds public keys and the hash of a short-lived
    enrollment code, never a secret that grants access.
    """

    def __init__(self, path: Path):
        self._path = Path(path)
        self._lock = threading.RLock()

    def _read(self) -> Dict[str, Any]:
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {"user_id": None, "credentials": [], "enrollment": None}
        if not isinstance(data, dict):
            raise ValueError("the owner store is not a JSON object")
        data.setdefault("credentials", [])
        data.setdefault("enrollment", None)
        data.setdefault("user_id", None)
        return data

    def _write(self, data: Dict[str, Any]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        handle, temp_name = tempfile.mkstemp(dir=self._path.parent, prefix=".owner-", suffix=".tmp")
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as stream:
                json.dump(data, stream, indent=2)
            try:
                os.chmod(temp_name, 0o600)
            except OSError:
                pass
            os.replace(temp_name, self._path)
        finally:
            if os.path.exists(temp_name):
                os.unlink(temp_name)

    def user_id(self) -> bytes:
        """A stable random handle for the owner, made on first use."""
        with self._lock:
            data = self._read()
            if not data["user_id"]:
                data["user_id"] = _b64(secrets.token_bytes(32))
                self._write(data)
            return _unb64(data["user_id"])

    def credentials(self) -> List[StoredCredential]:
        with self._lock:
            return [
                StoredCredential(
                    _unb64(c["id"]),
                    _unb64(c["public_key"]),
                    int(c["sign_count"]),
                    c.get("label", ""),
                    c.get("created", ""),
                    c.get("on_device") is True,
                )
                for c in self._read()["credentials"]
            ]

    def add_credential(
        self, credential_id: bytes, public_key: bytes, sign_count: int, label: str
    ) -> None:
        with self._lock:
            data = self._read()
            data["credentials"].append(
                {
                    "id": _b64(credential_id),
                    "public_key": _b64(public_key),
                    "sign_count": sign_count,
                    "label": label,
                    "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                }
            )
            self._write(data)

    def update_sign_count(
        self, credential_id: bytes, sign_count: int, *, on_device: Optional[bool] = None
    ) -> None:
        """Record a use of the passkey. `on_device` is where it was reached this time;
        None (the browser did not say) keeps what is known."""
        with self._lock:
            data = self._read()
            for entry in data["credentials"]:
                if entry["id"] == _b64(credential_id):
                    entry["sign_count"] = sign_count
                    if on_device is not None:
                        entry["on_device"] = on_device
            self._write(data)

    def remove_credential(self, credential_id_b64: str) -> bool:
        with self._lock:
            data = self._read()
            kept = [c for c in data["credentials"] if c["id"] != credential_id_b64]
            if len(kept) == len(data["credentials"]):
                return False
            data["credentials"] = kept
            self._write(data)
            return True

    # -- the one-time enrollment code ---------------------------------------

    def new_enrollment_code(
        self, *, minutes: int = DEFAULT_CODE_MINUTES, allow_additional: bool = False
    ) -> str:
        """Make a one-time code, valid for `minutes`, and return it (the only time
        it exists in clear). Refused if a passkey already exists, unless an
        additional device is being added on purpose."""
        with self._lock:
            data = self._read()
            if data["credentials"] and not allow_additional:
                raise PermissionError(
                    "a passkey is already enrolled; pass --add-device to add another"
                )
            code = secrets.token_urlsafe(9)
            data["enrollment"] = {
                "code_sha256": hashlib.sha256(code.encode()).hexdigest(),
                "expires_at": time.time() + minutes * 60,
            }
            self._write(data)
            return code

    def match_enrollment_code(self, code: str, *, now: Optional[float] = None) -> Optional[str]:
        """The digest of the open enrollment code, if `code` is that code and it has
        not expired; otherwise None.

        A begun enrollment keeps this digest, and can finish only while the same
        code is still the open one (see `add_credential_consuming_code`). Without
        that, anything that made a challenge, including a sign-in challenge that
        needs no code at all, could be used to enrol a passkey."""
        with self._lock:
            enrollment = self._read()["enrollment"]
        if not enrollment or (now if now is not None else time.time()) >= enrollment["expires_at"]:
            return None
        if hmac.compare_digest(
            hashlib.sha256(code.encode()).hexdigest(), enrollment["code_sha256"]
        ):
            return str(enrollment["code_sha256"])
        return None

    def check_enrollment_code(self, code: str, *, now: Optional[float] = None) -> bool:
        return self.match_enrollment_code(code, now=now) is not None

    def enrollment_open(self, *, now: Optional[float] = None) -> bool:
        """Whether an enrollment code exists and has not expired or been used."""
        with self._lock:
            enrollment = self._read()["enrollment"]
        return (
            bool(enrollment)
            and (now if now is not None else time.time()) < enrollment["expires_at"]
        )

    def add_credential_consuming_code(
        self,
        credential_id: bytes,
        public_key: bytes,
        sign_count: int,
        label: str,
        *,
        code_sha256: str,
        now: Optional[float] = None,
    ) -> bool:
        """Add a passkey and use up the enrollment code in one step, only if the
        code is still open *and is the code `code_sha256` names*: the one the
        enrollment began with. Checking, adding and consuming under separate lock
        acquisitions would let two enrollments that both began with the same code
        each pass the check and each add a passkey; and without naming the code, an
        enrollment begun under an earlier code (or never begun with one at all)
        would finish against whichever code happens to be open now. False means
        the code was replaced, already used or has expired, and nothing was added.

        `code_sha256` has no default on purpose: a caller that does not say which
        code it holds cannot add a passkey."""
        with self._lock:
            data = self._read()
            enrollment = data["enrollment"]
            current = now if now is not None else time.time()
            if (
                not enrollment
                or current >= enrollment["expires_at"]
                or not hmac.compare_digest(str(enrollment["code_sha256"]), str(code_sha256))
            ):
                return False
            data["credentials"].append(
                {
                    "id": _b64(credential_id),
                    "public_key": _b64(public_key),
                    "sign_count": sign_count,
                    "label": label,
                    "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                }
            )
            data["enrollment"] = None
            self._write(data)
            return True

    def consume_enrollment_code(self) -> None:
        with self._lock:
            data = self._read()
            data["enrollment"] = None
            self._write(data)


class PasskeyOwnerAuth:
    """Registers and checks the owner's passkey with the `webauthn` library.

    Challenges are single-use and expire after two minutes. User verification
    (a fingerprint, face or device PIN) is required, so possession of the device
    alone is not enough. Every failure is reported as a plain False: the reason
    is never given to the caller.
    """

    def __init__(
        self,
        store: OwnerStore,
        *,
        rp_id: str,
        origin: str,
        rp_name: str = "Synology MCP broker",
        clock: Callable[[], float] = time.monotonic,
    ):
        self._store = store
        self._rp_id = rp_id
        self._origin = origin.rstrip("/")
        self._rp_name = rp_name
        self._clock = clock
        # state -> (challenge, expires, what it was made for, what it is bound to)
        self._challenges: Dict[str, Tuple[bytes, float, str, str]] = {}
        self._lock = threading.Lock()

    def has_owner(self) -> bool:
        return bool(self._store.credentials())

    def passkeys(self) -> List[Tuple[str, str]]:
        """The name and the day of enrollment of each passkey, oldest first: what the
        owner is shown. Nothing here could be used to sign in."""
        return [(c.label or "passkey", c.created[:10]) for c in self._store.credentials()]

    # -- challenge bookkeeping ----------------------------------------------

    def _remember(self, challenge: bytes, purpose: str, binding: str = "") -> str:
        """Keep a challenge for later and return the state that names it. It is made
        for one `purpose` and, for an enrollment, bound to the digest of the code
        it began with."""
        state = secrets.token_urlsafe(24)
        now = self._clock()
        with self._lock:
            self._challenges = {k: v for k, v in self._challenges.items() if v[1] > now}
            # A hard cap: the oldest goes first, so a flood of requests can slow
            # nothing down by filling the table (the callers are also rate limited).
            while len(self._challenges) >= MAX_OUTSTANDING_CHALLENGES:
                del self._challenges[next(iter(self._challenges))]
            self._challenges[state] = (challenge, now + STATE_TTL_SECONDS, purpose, binding)
        return state

    def _take(self, state: str, purpose: str) -> Optional[Tuple[bytes, str]]:
        """The challenge and its binding, if `state` is known, has not expired and was
        made for `purpose`. A state is single-use: it is spent even when it is
        presented for the wrong purpose, so a misuse cannot be retried."""
        with self._lock:
            entry = self._challenges.pop(state, None)
        if entry is None:
            return None
        challenge, expires, made_for, binding = entry
        if made_for != purpose or expires <= self._clock():
            return None
        return challenge, binding

    # -- authenticating the owner -------------------------------------------

    def _begin_assertion(
        self, purpose: str, binding: str = ""
    ) -> Optional[Tuple[str, Dict[str, Any]]]:
        from webauthn import generate_authentication_options, options_to_json
        from webauthn.helpers.structs import (
            AuthenticatorTransport,
            PublicKeyCredentialDescriptor,
            UserVerificationRequirement,
        )

        credentials = self._store.credentials()
        if not credentials:
            return None
        options = generate_authentication_options(
            rp_id=self._rp_id,
            # Saying that a passkey is on this device lets Windows go straight to the
            # fingerprint. Without it, a phone or a security key could hold it too, and
            # Windows first shows a "Sign in with a passkey" step to choose.
            allow_credentials=[
                PublicKeyCredentialDescriptor(
                    id=c.credential_id,
                    transports=[AuthenticatorTransport.INTERNAL] if c.on_device else None,
                )
                for c in credentials
            ],
            user_verification=UserVerificationRequirement.REQUIRED,
        )
        return self._remember(options.challenge, purpose, binding), json.loads(
            options_to_json(options)
        )

    def begin_authentication(self) -> Optional[Tuple[str, Dict[str, Any]]]:
        """Options for the browser to sign, or None if no passkey is enrolled."""
        return self._begin_assertion(_PURPOSE_SIGN_IN)

    def finish_authentication(self, state: str, credential: Dict[str, Any]) -> bool:
        taken = self._take(state, _PURPOSE_SIGN_IN)
        return taken is not None and self._verify_assertion(taken[0], credential)

    def begin_confirmation(self, binding: str) -> Optional[Tuple[str, Dict[str, Any]]]:
        """Options for a fresh passkey check that confirms one change, named by
        `binding` (the digest of that change). The owner is already signed in; this
        proves they are still the one at the device, and that it is this change they
        approved."""
        return self._begin_assertion(_PURPOSE_CONFIRM, binding)

    def finish_confirmation(self, state: str, credential: Dict[str, Any]) -> Optional[str]:
        """The binding the confirmation was begun with, if the passkey check passed;
        None otherwise. A challenge is single-use and is spent even when it fails."""
        taken = self._take(state, _PURPOSE_CONFIRM)
        if taken is None or not self._verify_assertion(taken[0], credential):
            return None
        return taken[1]

    def _verify_assertion(self, challenge: bytes, credential: Dict[str, Any]) -> bool:
        from webauthn import verify_authentication_response

        try:
            raw_id = _unb64(str(credential.get("rawId") or credential.get("id")))
            stored = next((c for c in self._store.credentials() if c.credential_id == raw_id), None)
            if stored is None:
                return False
            verified = verify_authentication_response(
                credential=credential,
                expected_challenge=challenge,
                expected_rp_id=self._rp_id,
                expected_origin=self._origin,
                credential_public_key=stored.public_key,
                credential_current_sign_count=stored.sign_count,
                require_user_verification=True,
            )
        except Exception:
            return False
        # Only a hint for the next prompt, never part of the proof.
        on_device = {"platform": True, "cross-platform": False}.get(
            str(credential.get("authenticatorAttachment"))
        )
        self._store.update_sign_count(
            stored.credential_id, verified.new_sign_count, on_device=on_device
        )
        return True

    # -- enrolling a passkey ------------------------------------------------

    def begin_enrollment(self, code: str) -> Optional[Tuple[str, Dict[str, Any]]]:
        """Options for the browser to create a passkey, if `code` is the valid
        one-time code."""
        from webauthn import generate_registration_options, options_to_json
        from webauthn.helpers.structs import (
            AuthenticatorSelectionCriteria,
            PublicKeyCredentialDescriptor,
            ResidentKeyRequirement,
            UserVerificationRequirement,
        )

        digest = self._store.match_enrollment_code(code)
        if digest is None:
            return None
        options = generate_registration_options(
            rp_id=self._rp_id,
            rp_name=self._rp_name,
            user_name="owner",
            user_id=self._store.user_id(),
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.PREFERRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
            exclude_credentials=[
                PublicKeyCredentialDescriptor(id=c.credential_id) for c in self._store.credentials()
            ],
        )
        return self._remember(options.challenge, _PURPOSE_ENROLL, digest), json.loads(
            options_to_json(options)
        )

    def begin_additional_enrollment(self) -> Optional[Tuple[str, Dict[str, Any]]]:
        """Options for the browser to create one more passkey, with no code to type.

        Only for an owner who is signed in and has just confirmed, with a passkey they
        already hold, that this is what they want: the caller checks both (a
        confirmation bound to `ADD_PASSKEY_BINDING`). None if no passkey exists yet:
        the first one is always enrolled with the code printed on the host.

        It is an ordinary enrollment underneath. A one-time code is made here, used at
        once and never shown, so the new passkey is added under the same single-use
        rules as one enrolled from the host, and a code that was open before (one the
        host command printed, say) is replaced and no longer works."""
        if not self._store.credentials():
            return None
        replaced = self._store.enrollment_open()
        code = self._store.new_enrollment_code(minutes=ADD_PASSKEY_MINUTES, allow_additional=True)
        if replaced:
            # Someone who printed a code on the host and finds it refused can see why.
            logger.info(
                "An enrollment code that was still unused was replaced: "
                "a passkey is being added from the private page"
            )
        return self.begin_enrollment(code)

    def finish_enrollment(
        self, state: str, credential: Dict[str, Any], label: str = "passkey"
    ) -> bool:
        from webauthn import verify_registration_response

        # Only a challenge made by `begin_enrollment`, under a code that was valid
        # then, can get this far. A sign-in challenge has a different purpose and is
        # refused here, however it was signed.
        taken = self._take(state, _PURPOSE_ENROLL)
        if taken is None:
            return False
        challenge, digest = taken
        try:
            verified = verify_registration_response(
                credential=credential,
                expected_challenge=challenge,
                expected_rp_id=self._rp_id,
                expected_origin=self._origin,
                require_user_verification=True,
            )
        except Exception:
            return False
        # The code is single-use. Whether it is still open, and still the code this
        # enrollment began with, is decided together with adding the passkey, so
        # that two enrollments begun with the same code cannot both finish, one that
        # outlived the code does not count, and one begun under a code that has since
        # been replaced does not finish against the new one.
        return self._store.add_credential_consuming_code(
            verified.credential_id,
            verified.credential_public_key,
            verified.sign_count,
            label[:64],
            code_sha256=digest,
        )
