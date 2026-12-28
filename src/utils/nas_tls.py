# src/utils/nas_tls.py - HTTPS to a NAS, including one with a self-signed certificate.
#
# How a NAS's certificate is checked is one value, `verify`: true (the system's trust), the
# path of a CA bundle, or a pin, "pin-sha256:" and the SHA-256 fingerprint of the one
# certificate the owner approved. The first two are for `requests` as they are. With a pin
# the certificate must be exactly that one, which is stricter than a CA; what it says about
# itself (the name it was issued for, who signed it, when it ends) then adds nothing and is
# not looked at. The certificate DSM makes for itself is issued to "synology" and never to
# the unit's address, so this is the only way to check it.
#
# The fingerprint is compared after the handshake, in which the NAS proves it has the
# certificate's key, and before any of the request is sent. A pin given to plain `requests`
# by mistake is refused there as a CA file that does not exist, so it fails closed.

import re
import ssl
from typing import Any

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.ssl_ import create_urllib3_context

_PREFIX = "pin-sha256:"


def pin_for(fingerprint: Any) -> str:
    """The `verify` value for the certificate with this SHA-256 fingerprint."""
    return _PREFIX + str(fingerprint).replace(":", "").strip().lower()


def is_pin(verify: Any) -> bool:
    return isinstance(verify, str) and verify.startswith(_PREFIX)


class _PinnedAdapter(HTTPAdapter):
    """Connects only to a server with one certificate."""

    def __init__(self, pin: str):
        self._fingerprint = pin.removeprefix(_PREFIX)
        # A context of its own, with no CAs in it: none has a say here. Left to itself
        # urllib3 loads the system's, and on Windows OpenSSL then looks for a folder that
        # is not there and the failure can surface later as a broken read of the reply.
        self._context = create_urllib3_context(cert_reqs=ssl.CERT_NONE)
        super().__init__()

    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, ssl_context=self._context, **kwargs)

    def proxy_manager_for(self, proxy, **kwargs):
        return super().proxy_manager_for(proxy, ssl_context=self._context, **kwargs)

    def send(self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None):
        if not re.fullmatch(r"[0-9a-f]{64}", self._fingerprint):
            raise requests.exceptions.SSLError(
                "The approved certificate's fingerprint is not valid.", request=request
            )
        # No check against a CA or a name: `cert_verify` puts the fingerprint in its place.
        return super().send(
            request, stream=stream, timeout=timeout, verify=False, cert=cert, proxies=proxies
        )

    def cert_verify(self, conn, url, verify, cert):
        super().cert_verify(conn, url, verify, cert)
        conn.assert_fingerprint = self._fingerprint


def session(verify: Any) -> requests.Session:
    """A session for a NAS checked by `verify`, which each request must be given too."""
    made = requests.Session()
    if is_pin(verify):
        made.adapters.clear()  # nothing but the pinned way out, and no plain HTTP
        made.mount("https://", _PinnedAdapter(verify))
    return made


def get(url: str, *, verify: Any = True, **kwargs: Any) -> requests.Response:
    if not is_pin(verify):
        return requests.get(url, verify=verify, **kwargs)
    with session(verify) as pinned:
        return pinned.get(url, verify=verify, **kwargs)


def post(url: str, *, verify: Any = True, **kwargs: Any) -> requests.Response:
    if not is_pin(verify):
        return requests.post(url, verify=verify, **kwargs)
    with session(verify) as pinned:
        return pinned.post(url, verify=verify, **kwargs)
