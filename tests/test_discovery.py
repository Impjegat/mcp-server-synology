"""Finding Synology units on the local network: what an answer has to look like, that a
malformed one is harmless, and that the address offered is the one that answered."""

import socket
import struct
import threading

import pytest

from private_auth import discovery
from private_auth.discovery import Found, find, merge, parse_mdns, parse_ssdp
from private_auth.settings import SettingsError
from tests.test_devices import World
from tests.test_devices import world as world  # noqa: PLC0414  (the fixture)

DSM = {
    "vendor": "Synology",
    "model": "DS923+",
    "serial": "X",
    "admin_port": "5000",
    "secure_admin_port": "5443",
}


def name(*labels):
    return b"".join(bytes([len(p)]) + p for p in labels) + b"\0"


def answer(texts=DSM, instance=b"Office", flags=0x8400):
    """What DSM sends: the question again, then a PTR and a TXT, the names compressed."""
    question = name(b"_http", b"_tcp", b"local")
    full = bytes([len(instance)]) + instance + b"\xc0\x0c"
    data = b"".join(bytes([len(t)]) + t for t in (f"{k}={v}".encode() for k, v in texts.items()))
    packet = struct.pack("!6H", 0, flags, 1, 1, 0, 1) + question + struct.pack("!2H", 12, 1)
    packet += b"\xc0\x0c" + struct.pack("!HHIH", 12, 1, 10, len(full)) + full
    where = len(packet) - len(full)
    packet += struct.pack("!H", 0xC000 | where) + struct.pack("!HHIH", 16, 1, 10, len(data)) + data
    return packet


class TestAnswers:
    def test_dsm_says_its_model_name_and_port(self):
        assert parse_mdns(answer(), "10.0.0.5") == Found("10.0.0.5", 5443, "DS923+", "Office")

    def test_what_cannot_be_used_is_left_out(self):
        odd = {**DSM, "model": "<img src=x>", "secure_admin_port": "99999"}
        assert parse_mdns(answer(odd, b"<b>"), "10.0.0.5") == Found("10.0.0.5", 5001, "", "")

    def test_other_makers_and_questions_are_not_answers(self):
        assert parse_mdns(answer({"vendor": "Other", "model": "DS923+"}), "10.0.0.5") is None
        assert parse_mdns(answer({}), "10.0.0.5") is None
        assert parse_mdns(answer(flags=0), "10.0.0.5") is None

    def test_no_cut_or_changed_packet_raises_or_loops(self):
        whole = answer()
        for size in range(len(whole)):
            parse_mdns(whole[:size], "10.0.0.5")
        for at in range(len(whole)):
            for byte in (0x00, 0x3F, 0xC0, 0xFF):
                parse_mdns(whole[:at] + bytes([byte]) + whole[at + 1 :], "10.0.0.5")

    def test_ssdp_gives_only_that_it_is_a_synology(self):
        reply = (
            b"HTTP/1.1 200 OK\r\nSERVER: Synology/DSM/10.0.0.5\r\nLOCATION: http://evil/\r\n\r\n"
        )
        assert parse_ssdp(reply, "10.0.0.5") == Found("10.0.0.5")
        assert parse_ssdp(reply.replace(b"Synology", b"Other"), "10.0.0.5") is None
        assert parse_ssdp(b"NOTIFY * HTTP/1.1\r\nSERVER: Synology\r\n\r\n", "10.0.0.5") is None

    def test_one_entry_per_address_the_fuller_one_and_not_without_end(self):
        full = Found("10.0.0.5", 5443, "DS923+")
        assert merge([Found("10.0.0.5"), full, Found("10.0.0.4")]) == [Found("10.0.0.4"), full]
        assert len(merge(Found(f"10.0.1.{n}") for n in range(100))) == discovery.MAX_FOUND


def test_a_search_asks_and_collects(monkeypatch):
    """Against a stand-in on this machine, over real sockets."""
    nas = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    nas.bind(("127.0.0.1", 0))
    nas.settimeout(5)
    asked = []

    def serve():
        for _ in range(2):
            packet, sender = nas.recvfrom(2000)
            asked.append(packet)
            nas.sendto(b"\xff" * 30, sender)
            nas.sendto(answer(), sender)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    monkeypatch.setattr(discovery, "_MDNS", nas.getsockname())
    monkeypatch.setattr(discovery, "_SSDP", nas.getsockname())
    monkeypatch.setattr(discovery, "_own_addresses", lambda: ["127.0.0.1"])
    assert find(0.5) == [Found("127.0.0.1", 5443, "DS923+", "Office")]
    thread.join(5)
    nas.close()
    assert any(b"\x05_http\x04_tcp\x05local\x00" in packet for packet in asked)
    assert any(packet.startswith(b"M-SEARCH * HTTP/1.1") for packet in asked)


class TestOnThePage:
    def test_one_already_listed_is_marked_and_nothing_is_changed(self, world: World):
        world.do(action="edit", nas="nas1", host="10.0.0.5", port=5001, username="reader", name="")
        before = world.settings_file.read_text()
        world.service._find = lambda: [
            Found("10.0.0.5", 5001, "DS923+", "Office"),
            Found("10.0.0.6"),
        ]
        assert world.service.find() == [
            {"host": "10.0.0.5", "port": 5001, "label": "DS923+ (Office)", "listed": True},
            {"host": "10.0.0.6", "port": 5001, "label": "Synology NAS", "listed": False},
        ]
        assert world.settings_file.read_text() == before

    def test_one_search_at_a_time(self, world: World):
        def again():
            with pytest.raises(SettingsError, match="already running"):
                world.service.find()
            return []

        world.service._find = again
        assert world.service.find() == []
