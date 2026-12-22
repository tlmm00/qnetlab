"""Sondas do plano de dados para os experimentos de desempenho e de escassez de chaves.

Funções puras (testadas offline) para interpretar a saída das ferramentas que rodam nos NODEs:

* :func:`parse_ping_timeline`: ``ping -n -D`` -> RTTs por pacote, perdas e **interrupções** (sequências de
  ``icmp_seq`` ausentes). É o detector de interrupções de rekey e de esgotamento de chaves (REDE-01/06, DES-07).
* :func:`parse_iperf3`: ``iperf3 -J`` (TCP ou UDP) -> vazão, retransmissões, jitter e perda (DES-06).
* :func:`percentile`: percentil por interpolação linear (sem numpy).

E auxiliares que usam o ``docker exec`` dos NODEs (:class:`BackgroundPing`, :func:`iperf3_run`). O ``ping`` e o
``iperf3`` vêm da imagem-base (``docker/node/Dockerfile``).
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from ..errors import QNetLabError, TelemetryError

_REPLY = re.compile(r"^(?:\[(?P<ts>\d+(?:\.\d+)?)\]\s+)?\d+ bytes from .*?icmp_seq=(?P<seq>\d+).*?time=(?P<rtt>[\d.]+) ms")
_SUMMARY = re.compile(r"(\d+) packets transmitted, (\d+) (?:packets )?received")


# --------------------------------------------------------------------------------------- estatística
def percentile(values: Sequence[float], q: float) -> Optional[float]:
    """Percentil ``q`` (0-100) por interpolação linear entre os pontos ordenados (como numpy, método 'linear')."""
    xs = sorted(values)
    if not xs:
        return None
    if len(xs) == 1:
        return float(xs[0])
    pos = (len(xs) - 1) * q / 100.0
    lo = int(pos)
    hi = min(lo + 1, len(xs) - 1)
    return float(xs[lo] + (xs[hi] - xs[lo]) * (pos - lo))


# --------------------------------------------------------------------------------------------- ping
@dataclass
class Outage:
    """Trecho de pacotes consecutivos sem resposta."""
    first_seq: int
    last_seq: int
    lost: int
    duration_s: float               # lost x intervalo (limite inferior da indisponibilidade)
    start_ts: Optional[float] = None  # carimbo da última resposta antes do buraco (ping -D), se houver

    def as_dict(self) -> Dict[str, Any]:
        return {"first_seq": self.first_seq, "last_seq": self.last_seq, "lost": self.lost,
                "duration_s": round(self.duration_s, 3),
                "start_ts": round(self.start_ts, 3) if self.start_ts is not None else None}


@dataclass
class PingTimeline:
    transmitted: int
    received: int
    interval_s: float
    rtt_ms: List[float] = field(default_factory=list)
    reply_ts: Dict[int, float] = field(default_factory=dict)      # icmp_seq -> carimbo (ping -D)
    outages: List[Outage] = field(default_factory=list)

    @property
    def lost(self) -> int:
        return max(self.transmitted - self.received, 0)

    @property
    def loss_fraction(self) -> float:
        return self.lost / self.transmitted if self.transmitted else 0.0

    @property
    def availability(self) -> float:
        """Fração dos pacotes enviados que tiveram resposta (1,0 = nenhuma perda)."""
        return 1.0 - self.loss_fraction

    def longest_outage_s(self) -> float:
        return max((o.duration_s for o in self.outages), default=0.0)

    def summary(self, min_lost: int = 1) -> Dict[str, Any]:
        outs = [o for o in self.outages if o.lost >= min_lost]
        return {
            "transmitted": self.transmitted, "received": self.received, "lost": self.lost,
            "loss_pct": round(100 * self.loss_fraction, 3), "interval_s": self.interval_s,
            "rtt_p50_ms": _r(percentile(self.rtt_ms, 50)), "rtt_p95_ms": _r(percentile(self.rtt_ms, 95)),
            "rtt_iqr_ms": _r(_iqr(self.rtt_ms)), "rtt_mean_ms": _r(sum(self.rtt_ms) / len(self.rtt_ms)) if self.rtt_ms else None,
            "outages": len(outs), "longest_outage_s": round(max((o.duration_s for o in outs), default=0.0), 3),
            "outage_list": [o.as_dict() for o in outs[:50]],
        }


def _r(x: Optional[float], nd: int = 3) -> Optional[float]:
    return None if x is None else round(x, nd)


def _iqr(values: Sequence[float]) -> Optional[float]:
    p75, p25 = percentile(values, 75), percentile(values, 25)
    return None if p75 is None or p25 is None else p75 - p25


def parse_ping_timeline(output: str, interval_s: float, transmitted: Optional[int] = None) -> PingTimeline:
    """Interpreta a saída **por pacote** do ``ping`` (iputils; ``-D`` opcional) e encontra as interrupções.

    Uma interrupção é uma sequência máxima de ``icmp_seq`` sem resposta. Pacotes perdidos depois da última resposta
    também contam (até ``transmitted``, lido do resumo do ping ou passado explicitamente). Respostas duplicadas
    (``DUP!``) são ignoradas. ``icmp_seq`` começa em 1 e, no iputils, volta a 0 depois de 65535: a sequência é
    "desenrolada" para que um ping longo não pareça ter um buraco gigante.
    """
    seen: Dict[int, float] = {}
    rtts: List[float] = []
    base, prev_raw = 0, None
    for line in output.splitlines():
        if "DUP!" in line:
            continue
        m = _REPLY.search(line.strip())
        if not m:
            continue
        raw = int(m.group("seq"))
        if prev_raw is not None and raw < prev_raw - 30000:      # deu a volta em 65536
            base += 65536
        prev_raw = raw
        seq = base + raw
        if seq in seen:
            continue
        seen[seq] = float(m.group("ts")) if m.group("ts") else float("nan")
        rtts.append(float(m.group("rtt")))
    sm = _SUMMARY.search(output)
    tx = transmitted if transmitted is not None else (int(sm.group(1)) if sm else (max(seen) if seen else 0))
    rx = len(seen)
    tl = PingTimeline(transmitted=tx, received=rx, interval_s=interval_s, rtt_ms=rtts,
                      reply_ts={k: v for k, v in seen.items() if v == v})
    tl.outages = find_outages(sorted(seen), tx, interval_s, tl.reply_ts)
    return tl


def find_outages(received_seqs: Sequence[int], transmitted: int, interval_s: float,
                 reply_ts: Optional[Dict[int, float]] = None) -> List[Outage]:
    """Sequências de ``icmp_seq`` ausentes em ``1..transmitted`` (o iputils numera a partir de 1)."""
    out: List[Outage] = []
    got = sorted(set(s for s in received_seqs if 1 <= s <= max(transmitted, 0)))
    prev = 0
    for s in got + [transmitted + 1]:
        if s - prev > 1:
            first, last = prev + 1, s - 1
            ts = (reply_ts or {}).get(prev)
            out.append(Outage(first, last, last - first + 1, (last - first + 1) * interval_s, ts))
        prev = s
    return out


def ping_command(dst: str, interval_s: float, deadline_s: int, size: Optional[int] = None,
                 count: Optional[int] = None) -> str:
    """Comando ``ping`` com carimbo de tempo (``-D``), sem DNS, com prazo; sempre termina com ``__rc=<código>``.

    O ping sai com 1 quando perde pacotes e o ``DockerExec.exec`` trataria isso como erro (lição da FID-08)."""
    parts = ["ping", "-n", "-D", "-i", f"{interval_s:g}", "-W", "1", "-w", str(int(deadline_s))]
    if size is not None:
        parts += ["-s", str(int(size))]
    if count is not None:
        parts += ["-c", str(int(count))]
    parts.append(dst)
    return " ".join(parts) + " 2>&1; echo __rc=$?"


class BackgroundPing:
    """``ping`` de longa duração num NODE, desacoplado do ``docker exec`` (``exec -d``); a saída fica em /tmp.

    Uso: ``bp = BackgroundPing(docker, "NODE1", "10.0.3.10", 0.2, 600, "rede01-l1").start()`` ... ``bp.fetch()``.
    """

    def __init__(self, docker: Any, node: str, dst: str, interval_s: float, duration_s: float, tag: str):
        self.docker, self.node, self.dst = docker, node, dst
        self.interval_s, self.duration_s = interval_s, duration_s
        self.path = f"/tmp/qnetlab-ping-{re.sub(r'[^A-Za-z0-9_.-]+', '_', tag)}.log"
        self.started: Optional[float] = None

    def start(self) -> "BackgroundPing":
        # as chaves agrupam ping e echo: o '>' vale para os dois (sem elas, só o '__rc' ia para o arquivo e o ping
        # escrevia na saída descartada do 'exec -d' -- defeito da bateria de 08/12/2026)
        cmd = f"rm -f {self.path}; {{ {ping_command(self.dst, self.interval_s, int(self.duration_s))}; }} > {self.path} 2>&1"
        self.docker.exec_detached(self.node, ["sh", "-c", cmd])
        self.started = time.time()
        return self

    def stop(self) -> None:
        """Encerra o ping antes do prazo (o resumo e o ``__rc`` ainda são gravados: SIGINT)."""
        try:
            self.docker.exec(self.node, ["sh", "-c", f"pkill -INT -f '[p]ing .* {re.escape(self.dst)}$' || true"], timeout=20)
        except QNetLabError:
            pass

    def fetch(self, wait_s: float = 15.0) -> PingTimeline:
        """Lê a saída; espera até ``wait_s`` pelo resumo final (o ping grava ``__rc`` ao terminar)."""
        deadline = time.time() + wait_s
        out = ""
        while True:
            out = self.docker.exec(self.node, ["sh", "-c", f"cat {self.path} 2>/dev/null || true"], timeout=60)
            if "__rc=" in out or time.time() >= deadline:
                break
            time.sleep(2)
        if "__rc=" not in out:
            raise TelemetryError(f"{self.node}: o ping em segundo plano para {self.dst} não terminou ({self.path})")
        return parse_ping_timeline(out, self.interval_s)


# ------------------------------------------------------------------------------------------- iperf3
def parse_iperf3(text: str) -> Dict[str, Any]:
    """Resumo de ``iperf3 -J``: TCP -> vazão recebida e retransmissões; UDP -> vazão, jitter e perda."""
    try:
        data = json.loads(text[text.index("{"):]) if "{" in text else {}
    except ValueError as exc:
        raise TelemetryError(f"saída do iperf3 não é JSON: {text[:200]!r}") from exc
    if data.get("error"):
        raise TelemetryError(f"iperf3: {data['error']}")
    end = data.get("end") or {}
    start = data.get("start") or {}
    proto = ((start.get("test_start") or {}).get("protocol") or "").upper()
    cpu = end.get("cpu_utilization_percent") or {}
    if proto == "UDP" or "sum" in end and "jitter_ms" in (end.get("sum") or {}):
        s = end.get("sum") or {}
        return {"protocol": "UDP", "mbps": _r((s.get("bits_per_second") or 0) / 1e6, 3),
                "jitter_ms": _r(s.get("jitter_ms")), "lost_pct": _r(s.get("lost_percent")),
                "packets": s.get("packets"), "lost_packets": s.get("lost_packets"),
                "seconds": _r(s.get("seconds"), 2), "cpu_local_pct": _r(cpu.get("host_total"), 1),
                "cpu_remote_pct": _r(cpu.get("remote_total"), 1)}
    sent, recv = end.get("sum_sent") or {}, end.get("sum_received") or {}
    return {"protocol": "TCP", "mbps": _r((recv.get("bits_per_second") or 0) / 1e6, 3),
            "sent_mbps": _r((sent.get("bits_per_second") or 0) / 1e6, 3), "retransmits": sent.get("retransmits"),
            "seconds": _r(recv.get("seconds"), 2), "cpu_local_pct": _r(cpu.get("host_total"), 1),
            "cpu_remote_pct": _r(cpu.get("remote_total"), 1)}


def iperf3_args(dst: str, seconds: int, udp_mbps: Optional[float] = None, streams: int = 1,
                length: Optional[int] = None, port: int = 5201) -> List[str]:
    argv = ["iperf3", "-c", dst, "-p", str(port), "-J", "-t", str(int(seconds)), "-P", str(int(streams))]
    if udp_mbps is not None:
        argv += ["-u", "-b", f"{udp_mbps:g}M"]
    if length is not None:
        argv += ["-l", str(int(length))]
    return argv


def iperf3_run(docker: Any, server_node: str, client_node: str, dst: str, seconds: int,
               udp_mbps: Optional[float] = None, streams: int = 1, length: Optional[int] = None,
               port: int = 5201) -> Dict[str, Any]:
    """Servidor de uma conexão (``-1``) no NODE de destino e cliente no de origem; devolve :func:`parse_iperf3`."""
    # '[i]perf3' não casa com a própria linha de comando do sh (com 'iperf3 -s' o pkill matava o sh que o executava,
    # o exec saía com 143 e todo DES-06 de vazão falhava -- bateria de 08/12/2026)
    docker.exec(server_node, ["sh", "-c", "pkill -f '[i]perf3 -s' || true"], timeout=20)
    docker.exec_detached(server_node, ["iperf3", "-s", "-1", "-p", str(port)])
    time.sleep(1.0)
    out = docker.exec(client_node, iperf3_args(dst, seconds, udp_mbps, streams, length, port),
                      timeout=int(seconds) + 60)
    return parse_iperf3(out)


# ------------------------------------------------------------------------------- comparação pareada
def paired_difference(a: Sequence[float], b: Sequence[float], n_boot: int = 2000, conf: float = 0.95,
                      seed: int = 14) -> Dict[str, Any]:
    """Diferença ``a - b`` entre medidas **pareadas por rodada** (ex.: RTT p50 com túnel e em claro, medidos em
    rodadas intercaladas) com IC por *bootstrap* da mediana das diferenças (semente fixa: resultado reprodutível).

    Intercalar as rodadas é o que torna a comparação justa: uma mudança no host durante a medição (o patamar de
    ~2,6/4,6 ms da linha de base, por exemplo) afeta as duas condições da mesma rodada e se cancela na diferença."""
    import random

    diffs = [x - y for x, y in zip(a, b) if x is not None and y is not None]
    if not diffs:
        return {"n": 0}
    rng = random.Random(seed)
    boots = []
    for _ in range(n_boot):
        sample = [diffs[rng.randrange(len(diffs))] for _ in diffs]
        boots.append(percentile(sample, 50))
    lo, hi = percentile(boots, 100 * (1 - conf) / 2), percentile(boots, 100 * (1 + conf) / 2)
    med = percentile(diffs, 50)
    base = percentile([y for y in b if y is not None], 50)
    return {"n": len(diffs), "median_diff": round(med, 4), "ci": [round(lo, 4), round(hi, 4)], "conf": conf,
            "relative_pct": None if not base else round(100 * med / base, 2),
            "significant": not (lo <= 0 <= hi)}
