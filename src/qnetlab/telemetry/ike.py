"""Trocas IKEv2 numa captura ``.pcap`` (DES-07, REDE-06): quando cada rekey começou, quanto durou e quem iniciou.

Só lê o cabeçalho IKE (RFC 7296 §3.1), que vai em claro mesmo com a carga cifrada: SPIs, tipo de troca, *flags* e
Message ID. Um pedido e a sua resposta têm os mesmos SPIs e Message ID; a resposta tem a *flag* R (0x20). A duração
de um ``CREATE_CHILD_SA`` (pedido -> resposta) inclui o processamento do respondedor, onde o RouterOS busca a chave
QKD no KME (``dec_keys``) quando ``ppk=qkd``: é a medida do custo da KML no rekey.

UDP/500 e UDP/4500 (com o marcador "non-ESP" de 4 zeros) são aceitos.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ..capture import _ip_packet, iter_packets
from ..telemetry.probes import percentile

EXCHANGES = {34: "IKE_SA_INIT", 35: "IKE_AUTH", 36: "CREATE_CHILD_SA", 37: "INFORMATIONAL"}
FLAG_RESPONSE = 0x20
FLAG_INITIATOR = 0x08


@dataclass
class IkeMessage:
    ts: float
    src: str
    dst: str
    spi_i: bytes
    spi_r: bytes
    exchange: str
    response: bool
    initiator: bool
    msg_id: int
    length: int


@dataclass
class IkeExchange:
    exchange: str
    requester: str
    responder: str
    request_ts: float
    response_ts: Optional[float]
    msg_id: int

    @property
    def rtt_ms(self) -> Optional[float]:
        return None if self.response_ts is None else (self.response_ts - self.request_ts) * 1000.0

    def as_dict(self) -> Dict[str, Any]:
        return {"exchange": self.exchange, "requester": self.requester, "responder": self.responder,
                "request_ts": round(self.request_ts, 6), "msg_id": self.msg_id,
                "rtt_ms": None if self.rtt_ms is None else round(self.rtt_ms, 3)}


def _ipv4_udp(ip: bytes) -> Optional[Tuple[str, str, int, int, bytes]]:
    if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 17:
        return None
    ihl = (ip[0] & 0x0F) * 4
    if len(ip) < ihl + 8:
        return None
    frag = struct.unpack("!H", ip[6:8])[0]
    if frag & 0x1FFF:                                   # fragmento não inicial: sem cabeçalho UDP
        return None
    src = ".".join(str(b) for b in ip[12:16])
    dst = ".".join(str(b) for b in ip[16:20])
    sport, dport = struct.unpack("!HH", ip[ihl:ihl + 4])
    return src, dst, sport, dport, ip[ihl + 8:]


def parse_ike_header(ts: float, src: str, dst: str, sport: int, dport: int, payload: bytes) -> Optional[IkeMessage]:
    """Cabeçalho IKEv2 de um datagrama UDP/500 ou UDP/4500 (``None`` se não for IKEv2: ESP-em-UDP, keepalive ...)."""
    if 4500 in (sport, dport):
        if len(payload) < 4 or payload[:4] != b"\x00\x00\x00\x00":
            return None                                 # ESP encapsulado em UDP ou keepalive NAT-T
        payload = payload[4:]
    elif 500 not in (sport, dport):
        return None
    if len(payload) < 28:
        return None
    spi_i, spi_r = payload[0:8], payload[8:16]
    version, exch, flags = payload[17], payload[18], payload[19]
    if version >> 4 != 2 or exch not in EXCHANGES:
        return None
    msg_id, length = struct.unpack("!II", payload[20:28])
    return IkeMessage(ts, src, dst, spi_i, spi_r, EXCHANGES[exch], bool(flags & FLAG_RESPONSE),
                      bool(flags & FLAG_INITIATOR), msg_id, length)


def ike_messages(path: Path) -> List[IkeMessage]:
    out: List[IkeMessage] = []
    for ts, linktype, data in iter_packets(Path(path)):
        l3, ip = _ip_packet(linktype, data)
        if l3 != "ipv4" or ip is None:
            continue
        udp = _ipv4_udp(ip)
        if udp is None:
            continue
        msg = parse_ike_header(ts, *udp)
        if msg is not None:
            out.append(msg)
    return out


def pair_exchanges(messages: Iterable[IkeMessage]) -> List[IkeExchange]:
    """Casa pedido e resposta pelos SPIs + Message ID + sentido; retransmissões do pedido ficam com o 1º envio."""
    pending: Dict[Tuple[bytes, bytes, int, str, str], IkeExchange] = {}
    out: List[IkeExchange] = []
    for m in sorted(messages, key=lambda x: x.ts):
        # IKE_SA_INIT: a resposta já traz o SPI do respondedor, que o pedido não tinha (zeros)
        spi_r = b"" if m.exchange == "IKE_SA_INIT" else m.spi_r
        if not m.response:
            key = (m.spi_i, spi_r, m.msg_id, m.src, m.dst)
            if key not in pending:
                ex = IkeExchange(m.exchange, m.src, m.dst, m.ts, None, m.msg_id)
                pending[key] = ex
                out.append(ex)
        else:
            key = (m.spi_i, spi_r, m.msg_id, m.dst, m.src)
            ex = pending.get(key)
            if ex is not None and ex.response_ts is None:
                ex.response_ts = m.ts
    return out


def collisions(exchanges: Iterable[IkeExchange], window_s: float = 2.0, kind: str = "CREATE_CHILD_SA") -> int:
    """Rekeys simultâneos: pedidos do mesmo tipo vindos dos DOIS lados com menos de ``window_s`` entre si."""
    reqs = sorted((e for e in exchanges if e.exchange == kind), key=lambda e: e.request_ts)
    n, i = 0, 0
    while i < len(reqs) - 1:
        a, b = reqs[i], reqs[i + 1]
        if a.requester != b.requester and b.request_ts - a.request_ts <= window_s:
            n += 1
            i += 2
        else:
            i += 1
    return n


def rekey_summary(exchanges: List[IkeExchange], kind: str = "CREATE_CHILD_SA") -> Dict[str, Any]:
    sel = [e for e in exchanges if e.exchange == kind]
    rtts = [e.rtt_ms for e in sel if e.rtt_ms is not None]
    by: Dict[str, int] = {}
    for e in sel:
        by[e.requester] = by.get(e.requester, 0) + 1
    gaps = [b.request_ts - a.request_ts for a, b in zip(sel, sel[1:])]
    return {"count": len(sel), "answered": len(rtts), "unanswered": len(sel) - len(rtts),
            "rtt_p50_ms": None if not rtts else round(percentile(rtts, 50), 3),
            "rtt_p95_ms": None if not rtts else round(percentile(rtts, 95), 3),
            "rtt_max_ms": None if not rtts else round(max(rtts), 3),
            "interval_p50_s": None if not gaps else round(percentile(gaps, 50), 3),
            "by_requester": by, "collisions": collisions(exchanges, kind=kind),
            "request_ts": [round(e.request_ts, 3) for e in sel]}
