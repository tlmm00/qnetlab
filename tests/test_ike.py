"""Trocas IKEv2 numa captura sintética: pareamento pedido/resposta, duração do rekey e colisões."""
import struct

from qnetlab.telemetry.ike import collisions, ike_messages, pair_exchanges, parse_ike_header, rekey_summary

A, B = bytes([10, 0, 1, 1]), bytes([10, 0, 1, 2])
SPI_I, SPI_R = b"\x11" * 8, b"\x22" * 8


def _ike(exch: int, flags: int, msg_id: int, spi_r: bytes = SPI_R, natt: bool = False) -> bytes:
    hdr = SPI_I + spi_r + bytes([33, 0x20, exch, flags]) + struct.pack("!II", msg_id, 28)
    return (b"\x00\x00\x00\x00" if natt else b"") + hdr


def _frame(src: bytes, dst: bytes, payload: bytes, port: int = 500) -> bytes:
    udp = struct.pack("!HHHH", port, port, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, src, dst) + udp
    return b"\x00" * 6 + b"\x11" * 6 + b"\x08\x00" + ip


def _pcap(path, frames):
    out = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHiIII", 2, 4, 0, 0, 65535, 1)
    for ts, f in frames:
        sec, usec = int(ts), int(round((ts - int(ts)) * 1e6))
        out += struct.pack("<IIII", sec, usec, len(f), len(f)) + f
    path.write_bytes(out)
    return path


def test_header_parsing_ports_and_non_ike():
    m = parse_ike_header(1.0, "a", "b", 500, 500, _ike(36, 0x08, 5))
    assert (m.exchange, m.response, m.initiator, m.msg_id) == ("CREATE_CHILD_SA", False, True, 5)
    assert parse_ike_header(1.0, "a", "b", 4500, 4500, _ike(36, 0x20, 5, natt=True)).response
    assert parse_ike_header(1.0, "a", "b", 4500, 4500, b"\x01\x02\x03\x04" + b"\x00" * 40) is None   # ESP-em-UDP
    assert parse_ike_header(1.0, "a", "b", 53, 53, _ike(36, 0, 1)) is None
    bad = bytearray(_ike(36, 0, 1))
    bad[17] = 0x10                                                                                    # IKEv1
    assert parse_ike_header(1.0, "a", "b", 500, 500, bytes(bad)) is None


def test_rekeys_from_both_sides_durations_and_collision(tmp_path):
    frames = [
        (100.000, _frame(A, B, _ike(34, 0x08, 0, spi_r=b"\x00" * 8))),   # IKE_SA_INIT pedido (SPIr = 0)
        (100.010, _frame(B, A, _ike(34, 0x20, 0))),                     # resposta (SPIr preenchido)
        (160.000, _frame(A, B, _ike(36, 0x08, 2))),                     # rekey iniciado por A
        (160.000, _frame(A, B, _ike(36, 0x08, 2))),                     # retransmissão: ignorada
        (160.050, _frame(B, A, _ike(36, 0x20, 2))),                     # resposta em 50 ms
        (220.000, _frame(A, B, _ike(36, 0x08, 3))),                     # colisão: os dois lados quase juntos
        (220.500, _frame(B, A, _ike(36, 0x00, 7))),
        (220.040, _frame(B, A, _ike(36, 0x20, 3))),
        (220.580, _frame(A, B, _ike(36, 0x28, 7))),
        (280.000, _frame(B, A, _ike(36, 0x00, 8))),                     # sem resposta
        (281.000, _frame(A, B, _ike(37, 0x08, 4))),                     # INFORMATIONAL
    ]
    msgs = ike_messages(_pcap(tmp_path / "ike.pcap", frames))
    assert len(msgs) == 11
    ex = pair_exchanges(msgs)
    kinds = [e.exchange for e in ex]
    assert kinds.count("CREATE_CHILD_SA") == 4 and kinds.count("IKE_SA_INIT") == 1
    init = next(e for e in ex if e.exchange == "IKE_SA_INIT")
    assert round(init.rtt_ms) == 10
    s = rekey_summary(ex)
    assert s["count"] == 4 and s["answered"] == 3 and s["unanswered"] == 1
    assert s["rtt_p50_ms"] == 50.0 and s["rtt_max_ms"] == 80.0
    assert s["by_requester"] == {"10.0.1.1": 2, "10.0.1.2": 2}
    assert s["collisions"] == 1 and collisions(ex, window_s=0.1) == 0
