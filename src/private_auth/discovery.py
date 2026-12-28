# src/private_auth/discovery.py - Looking for Synology units on the local network.
#
# Only when the owner presses Find, and only to fill in the Add form: what answers is
# neither trusted nor connected to here. The address is checked, certificate and all,
# when the owner adds it, exactly like one that was typed.
#
# Two questions are sent to the local network, and the answers collected for a few
# seconds:
#   - mDNS (Bonjour): who has a web page? DSM's answer carries its maker, model and
#     HTTPS port in a TXT record.
#   - SSDP (UPnP): who is there? A Synology names itself in the SERVER header. It says
#     no model there, so this only adds units that did not answer the first.
#
# The answers come from anyone on the network, so every value is checked before it is
# used, and the address is always the one the answer came from, never one it names.

import ipaddress
import re
import select
import socket
import struct
import time
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Tuple

from nas_names import clean_name

WAIT_SECONDS = 3.0
MAX_FOUND = 20
_MAX_PACKETS = 500
_MDNS = ("224.0.0.251", 5353)
_SSDP = ("239.255.255.250", 1900)
_SERVICE = "_http._tcp.local"
_PTR, _TXT = 12, 16


@dataclass(frozen=True)
class Found:
    host: str
    port: int = 5001
    model: str = ""
    name: str = ""


def _mdns_question() -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode() for p in _SERVICE.split(".")) + b"\0"
    # The top bit of the class asks for the answer to be sent straight back.
    return struct.pack("!6H", 0, 0, 1, 0, 0, 0) + labels + struct.pack("!2H", _PTR, 0x8001)


_SSDP_QUESTION = (
    "M-SEARCH * HTTP/1.1\r\n"
    f"HOST: {_SSDP[0]}:{_SSDP[1]}\r\n"
    'MAN: "ssdp:discover"\r\nMX: 2\r\nST: upnp:rootdevice\r\n\r\n'
).encode()


def _name_at(packet: bytes, at: int) -> Tuple[List[str], int]:
    """The DNS name at `at` and where the packet goes on after it. A pointer may only
    lead backwards, so a name cannot loop."""
    labels: List[str] = []
    after: Optional[int] = None
    limit = at
    while True:
        size = packet[at]
        if size == 0:
            return labels, (at + 1 if after is None else after)
        if size & 0xC0 == 0xC0:
            target = struct.unpack_from("!H", packet, at)[0] & 0x3FFF
            if target >= limit:
                raise ValueError("a DNS name points forwards")
            after = at + 2 if after is None else after
            at = limit = target
            continue
        if size & 0xC0 or len(labels) > 32:
            raise ValueError("not a DNS name")
        labels.append(packet[at + 1 : at + 1 + size].decode("utf-8", "replace"))
        at += 1 + size


def _texts(data: bytes) -> Dict[str, str]:
    values, at = {}, 0
    while at < len(data):
        size = data[at]
        key, _, value = data[at + 1 : at + 1 + size].decode("utf-8", "replace").partition("=")
        values[key.lower()] = value
        at += 1 + size
    return values


def parse_mdns(packet: bytes, sender: str) -> Optional[Found]:
    """The Synology unit an mDNS answer is from, or None."""
    try:
        _, flags, questions, *counts = struct.unpack_from("!6H", packet)
        if not flags & 0x8000:
            return None
        at = 12
        for _ in range(questions):
            at = _name_at(packet, at)[1] + 4
        for _ in range(sum(counts)):
            labels, at = _name_at(packet, at)
            kind, _, _, size = struct.unpack_from("!HHIH", packet, at)
            data = packet[at + 10 : at + 10 + size]
            at += 10 + size
            if kind != _TXT or ".".join(labels[1:]).lower() != _SERVICE:
                continue
            said = _texts(data)
            if not said.get("vendor", "").lower().startswith("synology"):
                continue
            port = said.get("secure_admin_port", "")
            return Found(
                sender,
                int(port) if re.fullmatch(r"[1-9][0-9]{0,4}", port) and int(port) < 65536 else 5001,
                clean_name(said.get("model")),
                clean_name(labels[0]),
            )
    except (IndexError, ValueError, struct.error):
        pass
    return None


def parse_ssdp(packet: bytes, sender: str) -> Optional[Found]:
    """The Synology unit an SSDP answer is from, or None."""
    text = packet[:4096].decode("latin-1")
    if text.startswith("HTTP/1.1 200") and re.search(r"(?im)^server:[^\r\n]*synology", text):
        return Found(sender)
    return None


def _own_addresses() -> List[str]:
    """This computer's IPv4 addresses: the question goes out on each network it is on."""
    try:
        found = {
            info[4][0] for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
        }
    except OSError:
        found = set()
    return sorted(a for a in found if not a.startswith("127.")) or ["0.0.0.0"]


def _ask(address: str) -> Optional[socket.socket]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setblocking(False)
        sock.bind((address, 0))
        if address != "0.0.0.0":
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(address))
        # Stays on this network.
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        sock.sendto(_mdns_question(), _MDNS)
        sock.sendto(_SSDP_QUESTION, _SSDP)
        return sock
    except OSError:
        sock.close()
        return None


def merge(answers: Iterable[Found]) -> List[Found]:
    """One entry per address, the one that says most."""
    best: Dict[str, Found] = {}
    for found in answers:
        held = best.get(found.host)
        if held is None and len(best) >= MAX_FOUND:
            continue
        if held is None or (not held.model and found.model):
            best[found.host] = found
    return sorted(best.values(), key=lambda found: ipaddress.ip_address(found.host))


def find(seconds: float = WAIT_SECONDS) -> List[Found]:
    """The Synology units that answer within `seconds`. Takes that long, and an empty
    list means only that none was heard: a firewall or a router may be in the way."""
    sockets = [sock for sock in map(_ask, _own_addresses()) if sock is not None]
    answers: List[Found] = []
    deadline = time.monotonic() + seconds
    packets = 0
    try:
        while sockets and packets < _MAX_PACKETS:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            for sock in select.select(sockets, [], [], left)[0]:
                packets += 1
                try:
                    packet, sender = sock.recvfrom(9000)
                except OSError:  # Windows reports a refused earlier send here
                    continue
                if not _is_local(sender[0]):
                    continue
                found = parse_mdns(packet, sender[0]) or parse_ssdp(packet, sender[0])
                if found:
                    answers.append(found)
    finally:
        for sock in sockets:
            sock.close()
    return merge(answers)


def _is_local(address: Any) -> bool:
    try:
        return ipaddress.ip_address(address).is_private
    except ValueError:
        return False
