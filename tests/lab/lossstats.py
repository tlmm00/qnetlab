"""Estatística da FID-08 (perda injetada): funções puras, testadas em tests/test_lossstats.py sem laboratório.

Modelos comparados para um filtro ``packet_loss = p`` no enlace do GNS3:

* ``single``: o filtro descarta cada pacote **uma vez por sentido**  -> perda por sentido = p;
* ``double``: o filtro é aplicado **duas vezes por sentido** (p. ex. nas duas pontas do enlace) -> 1 - (1 - p)².

A perda de ida e volta de um ping é 1 - (1 - d_ab)(1 - d_ba), onde d_ab e d_ba são as perdas por sentido.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

Z95 = 1.959963984540054


def wilson(k: int, n: int, z: float = Z95) -> Tuple[float, float]:
    """Intervalo de Wilson (fração, não %) para k sucessos em n tentativas."""
    if n <= 0:
        raise ValueError("n deve ser > 0")
    if not 0 <= k <= n:
        raise ValueError(f"k={k} fora de [0, n={n}]")
    p = k / n
    den = 1 + z * z / n
    centre = p + z * z / (2 * n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return max(0.0, (centre - half) / den), min(1.0, (centre + half) / den)


def model_loss(p: float, applications: int) -> float:
    """Perda por sentido se o filtro de probabilidade ``p`` for aplicado ``applications`` vezes."""
    return 1 - (1 - p) ** applications


def round_trip(d_ab: float, d_ba: float) -> float:
    return 1 - (1 - d_ab) * (1 - d_ba)


def _loglik(k: int, n: int, q: float) -> float:
    q = min(max(q, 1e-12), 1 - 1e-12)
    return k * math.log(q) + (n - k) * math.log(1 - q)


@dataclass
class DirectionLoss:
    """Perda de um sentido medida pelos contadores (tx de uma ponta, rx da outra)."""
    sent: int
    received: int

    @property
    def lost(self) -> int:
        return self.sent - self.received

    @property
    def fraction(self) -> float:
        return self.lost / self.sent if self.sent else float("nan")

    def ci(self) -> Tuple[float, float]:
        return wilson(max(self.lost, 0), self.sent)

    def as_dict(self, p: Optional[float] = None) -> Dict[str, object]:
        lo, hi = self.ci() if self.sent else (float("nan"), float("nan"))
        d: Dict[str, object] = {"sent": self.sent, "received": self.received, "lost": self.lost,
                                "loss_pct": round(100 * self.fraction, 3),
                                "ci95_pct": [round(100 * lo, 3), round(100 * hi, 3)]}
        if p is not None and self.sent:
            d["fits"] = {m: lo <= model_loss(p, a) <= hi for m, a in (("single", 1), ("double", 2))}
        return d


def best_model(p: float, dirs: "list[DirectionLoss]") -> Dict[str, object]:
    """Compara ``single`` e ``double`` pela log-verossimilhança somada dos dois sentidos."""
    ll = {m: sum(_loglik(max(d.lost, 0), d.sent, model_loss(p, a)) for d in dirs if d.sent)
          for m, a in (("single", 1), ("double", 2))}
    best = max(ll, key=lambda m: ll[m])
    other = "double" if best == "single" else "single"
    return {"best": best, "loglik": {m: round(v, 2) for m, v in ll.items()},
            "likelihood_ratio": round(math.exp(min(ll[best] - ll[other], 700)), 2)}


_PING_RE = re.compile(r"(\d+) packets transmitted, (\d+) (?:packets )?received")


def parse_ping(output: str) -> Tuple[int, int]:
    """(transmitidos, recebidos) da linha-resumo do ``ping`` do iputils."""
    m = _PING_RE.search(output or "")
    if not m:
        raise ValueError(f"saída do ping sem a linha-resumo: {output[-300:]!r}")
    return int(m.group(1)), int(m.group(2))


def counter_delta(before: Dict[str, int], after: Dict[str, int]) -> Dict[str, int]:
    """Diferença dos contadores de interface; estoura se algum diminuiu (contador zerado/CHR reiniciado no meio)."""
    out = {}
    for k in ("tx", "rx"):
        d = after[k] - before[k]
        if d < 0:
            raise ValueError(f"contador {k} diminuiu ({before[k]} -> {after[k]}): CHR reiniciado ou contadores zerados")
        out[k] = d
    return out
