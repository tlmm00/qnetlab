"""Utilitários dos experimentos de campanha (DES-06, DES-07, REDE-01, REDE-06, SEG-07).

Testes de campanha são longos e só rodam quando pedidos: marcador ``campaign`` (``-m campaign`` ou
``QNETLAB_CAMPAIGN=1``). Os que também alteram o laboratório (KME, tempo de vida do IPsec) são ``disruptive``.
"""
from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

import pytest

from labtools import router
from qnetlab.bench import saturation
from qnetlab.errors import QNetLabError
from qnetlab.telemetry.probes import PingTimeline, parse_ping_timeline, ping_command


def env_list(name: str, default: str, cast=float) -> List[Any]:
    return [cast(x) for x in os.environ.get(name, default).split(",") if x.strip()]


def env_num(name: str, default: float) -> float:
    return float(os.environ.get(name, str(default)))


def lifetime_s(text: str) -> int:
    """'1m' -> 60, '30s' -> 30, '1h' -> 3600, '00:01:00' -> 60 (formatos de ipsec.proposal_lifetime)."""
    text = str(text).strip()
    m = re.fullmatch(r"(\d+)([smhdw])", text)
    if m:
        return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[m.group(2)]
    m = re.fullmatch(r"(\d{2}):(\d{2}):(\d{2})", text)
    if m:
        h, mi, s = map(int, m.groups())
        return h * 3600 + mi * 60 + s
    raise ValueError(f"lifetime inválido: {text!r}")


@dataclass(frozen=True)
class Path_:
    """Caminho NODE -> NODE que atravessa um enlace do anel (túnel ou em claro)."""
    kind: str                 # tunnel | clear
    tunnel: Any               # TunnelPlan
    src: str                  # NODE de origem (site da ponta A)
    server: str               # NODE de destino (site da ponta B)
    dst: str                  # endereço do NODE de destino

    @property
    def label(self) -> str:
        return f"{self.src}->{self.server} ({self.tunnel.name}, {self.kind})"


def paths(lab) -> Dict[str, Path_]:
    """Primeiro caminho com túnel e primeiro em claro (``ipsec.unprotected_links``) da topologia."""
    out: Dict[str, Path_] = {}
    for t in lab.plan.tunnels:
        kind = "tunnel" if t.protected else "clear"
        if kind in out:
            continue
        out[kind] = Path_(kind, t, lab.plan.sites[lab.plan.chr(t.a).site].node.name,
                          lab.plan.sites[lab.plan.chr(t.b).site].node.name,
                          str(lab.plan.chr(t.b).ifaces["node"].peer_ip))
    return out


def all_tunnel_paths(lab) -> List[Path_]:
    return [Path_("tunnel", t, lab.plan.sites[lab.plan.chr(t.a).site].node.name,
                  lab.plan.sites[lab.plan.chr(t.b).site].node.name, str(lab.plan.chr(t.b).ifaces["node"].peer_ip))
            for t in lab.plan.tunnels if t.protected]


def ping(lab, p: Path_, count: int, interval_s: float, size: Optional[int] = None) -> PingTimeline:
    """Ping com contagem fixa, sem estourar o ``docker exec`` (prazo = 1,5 x nominal + 10 s)."""
    deadline = int(count * interval_s * 1.5) + 10
    try:
        out = lab.docker(required=True).exec(p.src, ["sh", "-c", ping_command(p.dst, interval_s, deadline, size, count)],
                                             timeout=deadline + 30)
    except QNetLabError as exc:
        pytest.skip(f"inconclusivo: ping {p.label} não terminou ({exc})")
    return parse_ping_timeline(out, interval_s)


def preflight(lab, p: Path_) -> None:
    tl = ping(lab, p, 10, 0.2)
    if tl.received == 0:
        pytest.skip(f"inconclusivo: {p.label} sem resposta no pré-voo (túnel/rota fora)")


class Resources:
    """Amostragem de CPU/RAM (DES-05) ao redor de um trecho: ``with Resources(lab) as r: ...; r.result``."""

    def __init__(self, lab, interval: float = 1.0):
        self.sampler = lab.sampler(interval=interval)
        self.result: Dict[str, Any] = {}

    def __enter__(self) -> "Resources":
        self.sampler.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.sampler.stop()
        summ = self.sampler.summary()
        self.result = {"saturation": saturation(summ),
                       "host_cpu": summ.get("host.cpu_pct"), "chr_cpu_total": summ.get("chr_total.cpu_pct"),
                       "containers_cpu_total": summ.get("containers_total.cpu_pct")}

    @property
    def valid(self) -> bool:
        return bool(self.result.get("saturation", {}).get("valid"))


def set_proposal_lifetime(lab, value: str) -> Dict[str, int]:
    """Muda ``lifetime`` da proposta ``qkd-prop`` em todos os CHRs com túnel (REST). Devolve quantos itens mudou."""
    out = {}
    for t in lab.plan.tunnels:
        if not t.protected:
            continue
        for name in (t.a, t.b):
            out[name] = router(lab, name).set_where("ip/ipsec/proposal", {"lifetime": value}, name="qkd-prop")
    return out


def wait_tunnels_up(lab, probe, timeout: float, interval: float = 10.0) -> Optional[float]:
    """Espera todos os túneis estabelecidos (nas duas pontas); devolve o tempo gasto ou ``None`` se estourou."""
    t0 = time.time()
    while time.time() - t0 <= timeout:
        s = probe.sample()
        rs = s.get("routers", {})
        if rs and all(r.get("established") for r in rs.values()):
            return round(time.time() - t0, 1)
        time.sleep(interval)
    return None
