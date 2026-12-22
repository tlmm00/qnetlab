"""Trocas IKEv2 numa captura ``.pcap`` (DES-07, REDE-06): quando cada rekey começou, quanto durou e quem iniciou.

Só lê o cabeçalho IKE (RFC 7296 §3.1), que vai em claro mesmo com a carga cifrada: SPIs, tipo de troca, *flags* e
Message ID. Um pedido e a sua resposta têm os mesmos SPIs e Message ID; a resposta tem a *flag* R (0x20). A duração
de um ``CREATE_CHILD_SA`` (pedido -> resposta) inclui o processamento do respondedor, onde o RouterOS busca a chave
QKD no KME (``dec_keys``) quando ``ppk=qkd``: é a medida do custo da KML no rekey.

UDP/500 e UDP/4500 (com o marcador "non-ESP" de 4 zeros) são aceitos.

As notificações em claro (antes da carga cifrada ``SK``) também são lidas: é assim que a FID-03 vê ``USE_PPK``
(RFC 8784 §3) ou ``USE_PPK_INT`` + ``INTERMEDIATE_EXCHANGE_SUPPORTED`` (RFC 9867, que é o que o RouterOS 7.22
negocia) no ``IKE_SA_INIT``. A identidade da PPK vai cifrada (``IKE_AUTH``/``IKE_INTERMEDIATE``) e NÃO aparece na
captura; o uso efetivo é confirmado pelo RouterOS (``ppk=true`` no peer ativo) e pelas chaves consumidas no KME.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ..capture import _ip_packet, iter_packets
from ..telemetry.probes import percentile

EXCHANGES = {34: "IKE_SA_INIT", 35: "IKE_AUTH", 36: "CREATE_CHILD_SA", 37: "INFORMATIONAL",
             43: "IKE_INTERMEDIATE"}                                    # 43: RFC 9242
NOTIFY_PAYLOAD = 41
SK_PAYLOAD = 46
#: tipos de notificação de interesse (RFC 7296 §3.10.1, RFC 8784 §3)
NOTIFY_TYPES = {16435: "USE_PPK", 16436: "PPK_IDENTITY", 16437: "NO_PPK_AUTH",
                16438: "INTERMEDIATE_EXCHANGE_SUPPORTED", 16445: "USE_PPK_INT",
                16388: "NAT_DETECTION_SOURCE_IP", 16389: "NAT_DETECTION_DESTINATION_IP",
                16430: "IKEV2_FRAGMENTATION_SUPPORTED", 16431: "SIGNATURE_HASH_ALGORITHMS",
                16404: "MULTIPLE_AUTH_SUPPORTED",
                24: "AUTHENTICATION_FAILED", 14: "NO_PROPOSAL_CHOSEN", 17: "INVALID_KE_PAYLOAD"}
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
    notifies: Tuple[int, ...] = ()        # tipos das notificações EM CLARO (o que vem depois de SK não é legível)
    encrypted: bool = False               # a mensagem tem carga SK (cifrada)

    @property
    def notify_names(self) -> List[str]:
        return [NOTIFY_TYPES.get(n, str(n)) for n in self.notifies]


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
    notifies, encrypted = _cleartext_notifies(payload[16], payload[28:])
    return IkeMessage(ts, src, dst, spi_i, spi_r, EXCHANGES[exch], bool(flags & FLAG_RESPONSE),
                      bool(flags & FLAG_INITIATOR), msg_id, length, notifies, encrypted)


def _cleartext_notifies(next_payload: int, body: bytes) -> Tuple[Tuple[int, ...], bool]:
    """Percorre a cadeia de cargas genéricas (RFC 7296 §3.2) até a SK; devolve os tipos de Notify vistos."""
    out: List[int] = []
    off, guard = 0, 0
    while next_payload and guard < 64:
        guard += 1
        if next_payload == SK_PAYLOAD:
            return tuple(out), True
        if len(body) < off + 4:
            break
        nxt, _crit, plen = body[off], body[off + 1], struct.unpack("!H", body[off + 2:off + 4])[0]
        if plen < 4 or len(body) < off + plen:
            break
        if next_payload == NOTIFY_PAYLOAD and plen >= 8:
            out.append(struct.unpack("!H", body[off + 6:off + 8])[0])
        next_payload, off = nxt, off + plen
    return tuple(out), False


def ppk_negotiation(messages: Iterable[IkeMessage]) -> Dict[str, Any]:
    """FID-03: PPK anunciada no ``IKE_SA_INIT`` (pedido e resposta) e quantos ``IKE_AUTH`` seguiram.

    ``use_ppk_*`` contam a PPK por QUALQUER dos mecanismos: ``USE_PPK`` (RFC 8784) ou ``USE_PPK_INT`` (RFC 9867);
    ``mechanism`` diz qual apareceu."""
    messages = list(messages)
    init_req = [m for m in messages if m.exchange == "IKE_SA_INIT" and not m.response]
    init_rsp = [m for m in messages if m.exchange == "IKE_SA_INIT" and m.response]
    auth = [m for m in messages if m.exchange == "IKE_AUTH"]
    ppk = lambda m: 16435 in m.notifies or 16445 in m.notifies                       # noqa: E731
    seen = {n for m in init_req + init_rsp for n in m.notifies}
    mech = [name for code, name in ((16435, "RFC 8784 (USE_PPK)"), (16445, "RFC 9867 (USE_PPK_INT)")) if code in seen]
    return {
        "ike_sa_init_requests": len(init_req), "ike_sa_init_responses": len(init_rsp),
        "use_ppk_in_request": sum(ppk(m) for m in init_req),
        "use_ppk_in_response": sum(ppk(m) for m in init_rsp),
        "mechanism": mech,
        "intermediate_supported": 16438 in seen,
        "ike_intermediate_messages": sum(m.exchange == "IKE_INTERMEDIATE" for m in messages),
        "ike_auth_messages": len(auth), "ike_auth_encrypted": sum(m.encrypted for m in auth),
        "notifies_seen": sorted({n for m in messages for n in m.notify_names}),
    }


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


def rekey_intervals(exchanges: List[IkeExchange], kind: str = "CREATE_CHILD_SA") -> Dict[str, List[float]]:
    """FID-04: intervalos entre rekeys sucessivos do MESMO iniciador (cada lado renova as próprias SAs) e do túnel."""
    sel = sorted((e for e in exchanges if e.exchange == kind), key=lambda e: e.request_ts)
    by: Dict[str, List[float]] = {}
    last: Dict[str, float] = {}
    for e in sel:
        if e.requester in last:
            by.setdefault(e.requester, []).append(round(e.request_ts - last[e.requester], 3))
        last[e.requester] = e.request_ts
    by["_tunnel"] = [round(b.request_ts - a.request_ts, 3) for a, b in zip(sel, sel[1:])]
    return by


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
