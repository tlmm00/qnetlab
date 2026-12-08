"""Observação e ajuste da KML durante os experimentos de escassez de chaves (REDE-01, REDE-06, SEG-07).

Três partes:

* **Modelo** (funções puras): taxa de geração de chaves por enlace KMA prevista a partir dos parâmetros ``kme.*``
  da topologia, seguindo o algoritmo do KME do KMS-sim (``kma_sync_task``), e tempo previsto até o pool esvaziar.
* **Observação**: :class:`KmlProbe` lê, num instante, o pool de cada KME (sqlite do KME, por ``docker exec``) e o
  estado de cada CHR (cache e chaves recebidas do ``/ip ipsec key qkd``, estado do peer IKE e uso do PPK).
  :class:`KmlSampler` repete a leitura numa *thread* e grava ``kml-<rótulo>.jsonl``.
* **Ajuste**: :func:`retune_kme` reescreve ``peer_sync`` no ``kme_config.yaml`` de um KME no ar e o reinicia (o pool
  fica no sqlite do contêiner e sobrevive ao reinício). É assim que o experimento cria escassez com o laboratório já
  estabilizado: implantado com geração rápida, o anel passa a gerar menos do que consome.

Algoritmo de geração do KMS-sim (``docker/node/kme/main.py``), base do modelo:

1. só o KME de **menor** ID de cada par gera chaves para o par (``if KME_ID >= peer_id: continue``);
2. a cada iteração ele dorme ``sync_interval_s`` e percorre, **em sequência**, os seus pares com o pool abaixo de
   ``sync_threshold``, gerando ``min(10, threshold - pool)`` chaves por par, com ``generation_delay_s`` entre elas;
3. logo, um KME que gera para ``n`` pares tem período ``T + n·(b-1)·d`` e entrega ``b`` chaves a cada par por período.

Com ``T = d`` (o que :func:`params_for_rate` escolhe), as chaves de um KME que gera para um só par saem uma a cada
``d`` segundos: geração contínua, sem rajadas, como num enlace QKD.
"""
from __future__ import annotations

import json
import logging
import math
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from ..errors import QNetLabError

log = logging.getLogger(__name__)

BATCH = 10                                   # chaves por par por iteração no KMS-sim (constante no código)
CONFIG_PATH = "/etc/qnetlab/kme_config.yaml"

POOL_QUERY = (
    "import json,sqlite3,sys;c=sqlite3.connect(sys.argv[1]);"
    "print(json.dumps([list(r) for r in c.execute("
    "'SELECT peer_kme_id,status,COUNT(*) FROM kma_keys GROUP BY 1,2')]))"
)

RETUNE_SCRIPT = (
    "import json,sys,yaml\n"
    "p=sys.argv[1]; new=json.loads(sys.argv[2])\n"
    "c=yaml.safe_load(open(p)); ps=c.setdefault('peer_sync',{})\n"
    "old={k:ps.get(k) for k in new}\n"
    "ps.update(new)\n"
    "open(p,'w').write(yaml.safe_dump(c,sort_keys=False,allow_unicode=True))\n"
    "print(json.dumps(old))\n"
)


# ============================================================================================ modelo
@dataclass(frozen=True)
class KmaLink:
    """Enlace KMA (um par de KMEs) e o túnel IPsec que consome as chaves dele."""
    site_a: int
    site_b: int
    kme_a: str              # nome do nó (KME1)
    kme_b: str
    id_a: str               # kme-id (kme-sim-1)
    id_b: str
    tunnel: Optional[str]   # nome do túnel (ex.: MKT12-MKT21), se houver
    chrs: Tuple[str, ...]   # CHRs das pontas do túnel

    @property
    def generator_id(self) -> str:
        return min(self.id_a, self.id_b)

    @property
    def generator(self) -> str:
        return self.kme_a if self.id_a <= self.id_b else self.kme_b

    @property
    def label(self) -> str:
        return f"{self.kme_a}-{self.kme_b}"


def kma_links(plan: Any) -> List[KmaLink]:
    """Enlaces KMA do plano, cada um associado ao túnel entre os mesmos dois sites (um por enlace num anel)."""
    out: List[KmaLink] = []
    for a, b in plan.kma_links:
        sa, sb = plan.sites[a], plan.sites[b]
        tun = next((t for t in plan.tunnels
                    if {plan.chr(t.a).site, plan.chr(t.b).site} == {a, b}), None)
        out.append(KmaLink(a, b, sa.kme.name, sb.kme.name, sa.kme.kme_id, sb.kme.kme_id,
                           tun.name if tun else None, (tun.a, tun.b) if tun else ()))
    return out


def generation_rates(links: Sequence[KmaLink], sync_interval_s: float, generation_delay_s: float,
                     batch: int = BATCH, per_kme: Optional[Mapping[str, Tuple[float, float]]] = None) -> Dict[str, float]:
    """Chaves/s previstas por enlace KMA (pools abaixo do limiar). ``per_kme``: ``{kme-id: (T, d)}`` por gerador."""
    load: Dict[str, int] = {}
    for l in links:
        load[l.generator_id] = load.get(l.generator_id, 0) + 1
    out: Dict[str, float] = {}
    for l in links:
        t, d = (per_kme or {}).get(l.generator_id, (sync_interval_s, generation_delay_s))
        period = t + load[l.generator_id] * (batch - 1) * d
        out[l.label] = batch / period if period > 0 else math.inf
    return out


def params_for_rate(rate_per_s: float, links_of_generator: int, batch: int = BATCH) -> Tuple[float, float]:
    """``(sync_interval_s, generation_delay_s)`` com ``T = d`` que dão ``rate_per_s`` chaves/s a CADA par do gerador."""
    if rate_per_s <= 0:
        raise ValueError("taxa de geração deve ser > 0")
    d = batch / (rate_per_s * (1 + links_of_generator * (batch - 1)))
    return round(d, 3), round(d, 3)


def predicted_exhaustion_s(pool: float, gen_per_s: float, cons_per_s: float) -> Optional[float]:
    """Segundos até o pool zerar com geração < consumo; ``None`` se a geração cobre o consumo."""
    deficit = cons_per_s - gen_per_s
    if deficit <= 0:
        return None
    return max(pool, 0) / deficit


def rate(points: Sequence[Tuple[float, float]]) -> Optional[float]:
    """Inclinação (unidades/s) por mínimos quadrados de ``[(t, valor), ...]``; ``None`` com menos de 2 pontos."""
    pts = [(t, v) for t, v in points if v is not None and t is not None]
    if len(pts) < 2:
        return None
    n = len(pts)
    mt = sum(t for t, _ in pts) / n
    mv = sum(v for _, v in pts) / n
    den = sum((t - mt) ** 2 for t, _ in pts)
    if den == 0:
        return None
    return sum((t - mt) * (v - mv) for t, v in pts) / den


# ========================================================================================= observação
def _int(x: Any) -> Optional[int]:
    try:
        return int(str(x).strip())
    except (TypeError, ValueError):
        return None


def _flag(x: Any) -> Optional[bool]:
    if isinstance(x, bool):
        return x
    s = str(x).strip().lower() if x is not None else ""
    return True if s in ("true", "yes") else False if s in ("false", "no") else None


class KmlProbe:
    """Leitura instantânea da KML e dos CHRs. Erros de leitura viram campos ``error`` (o experimento continua)."""

    def __init__(self, lab: Any, router_factory: Optional[Callable[[str], Any]] = None, docker: Any = None):
        self.lab = lab
        self.docker = docker if docker is not None else lab.docker(required=True)
        self.links = kma_links(lab.plan)
        if router_factory is None:
            from ..dataplane.routeros import RouterOsClient

            def router_factory(name: str) -> Any:
                c = lab.plan.chr(name)
                return RouterOsClient(str(c.mgmt_ip), lab.topo.router.admin_user, lab.topo.router.admin_password,
                                      timeout=8)
        self._router = router_factory

    # ----------------------------------------------------------------- KMEs
    def pool(self, kme_name: str) -> Dict[str, Dict[str, int]]:
        """``{peer-kme-id: {status: n}}`` do sqlite do KME (``synchronized`` = disponível, ``used`` = entregue)."""
        kme = next(sp.kme for sp in self.lab.plan.sites.values() if sp.kme.name == kme_name)
        out = self.docker.exec(kme_name, ["python3", "-c", POOL_QUERY, f"/opt/kme/data/{kme.kme_id.lower()}.db"],
                               timeout=30)
        pools: Dict[str, Dict[str, int]] = {}
        for peer, status, n in json.loads(out or "[]"):
            pools.setdefault(peer, {})[status] = int(n)
        return pools

    # ----------------------------------------------------------------- CHRs
    def router(self, name: str, remote_addr: Optional[str] = None) -> Dict[str, Any]:
        r = self._router(name)
        out: Dict[str, Any] = {}
        try:
            q = r.qkd_status() or {}
            out["cache"] = _int(q.get("cache-state"))
            out["received"] = _int(q.get("total-keys-received"))
        except QNetLabError as exc:
            out["error_qkd"] = str(exc)[:160]
        try:
            peers = r.ipsec_active_peers() or []
            if remote_addr:
                peers = [p for p in peers if str(p.get("remote-address", "")).split("/")[0] == remote_addr]
            est = [p for p in peers if str(p.get("state", "")).lower() == "established"]
            out["peer_state"] = (est[0] if est else (peers[0] if peers else {})).get("state", "absent")
            out["established"] = bool(est)
            out["ppk"] = _flag(est[0].get("ppk")) if est else None
        except QNetLabError as exc:
            out["error_ipsec"] = str(exc)[:160]
        return out

    def sample(self) -> Dict[str, Any]:
        snap: Dict[str, Any] = {"ts": round(time.time(), 3), "pools": {}, "routers": {}}
        for sp in self.lab.plan.sites.values():
            try:
                snap["pools"][sp.kme.name] = self.pool(sp.kme.name)
            except (QNetLabError, ValueError) as exc:
                snap["pools"][sp.kme.name] = {"error": str(exc)[:160]}
        for t in self.lab.plan.tunnels:
            if not t.protected:
                continue
            for name in (t.a, t.b):
                snap["routers"][name] = self.router(name, str(t.remote_addr(name)))
        return snap


class KmlSampler:
    """Amostra a KML a cada ``interval`` s numa *thread*; grava cada amostra em JSONL (se ``path``)."""

    def __init__(self, probe: Any, interval: float = 10.0, path: Optional[Path] = None,
                 clock: Callable[[], float] = time.time):
        self.probe, self.interval, self.path, self.clock = probe, interval, path, clock
        self.samples: List[Dict[str, Any]] = []
        self.events: List[Dict[str, Any]] = []
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def mark(self, event: str, **data: Any) -> None:
        """Marca um evento do experimento (ex.: ``retune``, ``restore``) na linha do tempo."""
        ev = {"ts": round(self.clock(), 3), "event": event, **data}
        self.events.append(ev)
        self._write(ev)

    def _write(self, rec: Dict[str, Any]) -> None:
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, default=str) + "\n")

    def take(self) -> Dict[str, Any]:
        s = self.probe.sample()
        self.samples.append(s)
        self._write(s)
        return s

    def _loop(self) -> None:
        while not self._stop.is_set():
            t0 = self.clock()
            try:
                self.take()
            except Exception as exc:                              # noqa: BLE001 - amostrador nunca derruba o teste
                log.warning("amostra da KML falhou: %s", exc)
            self._stop.wait(max(0.0, self.interval - (self.clock() - t0)))

    def start(self) -> "KmlSampler":
        self._thread = threading.Thread(target=self._loop, name="kml-sampler", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=self.interval + 60)


# ============================================================================================ ajuste
def retune_kme(docker: Any, faults: Any, kme_name: str, params: Mapping[str, Any], restart: bool = True,
               wait_s: float = 10.0) -> Dict[str, Any]:
    """Altera ``peer_sync`` no ``kme_config.yaml`` do contêiner e reinicia o KME. Devolve os valores anteriores
    (para restaurar com outra chamada). O pool continua no sqlite (``/opt/kme/data``), que fica no contêiner."""
    out = docker.exec(kme_name, ["python3", "-c", RETUNE_SCRIPT, CONFIG_PATH, json.dumps(dict(params))], timeout=30)
    old = json.loads(out.strip().splitlines()[-1])
    if restart:
        faults.node(kme_name, "restart")
        time.sleep(wait_s)
    return old


# ========================================================================================= análise
def link_series(samples: Sequence[Mapping[str, Any]], link: KmaLink) -> Dict[str, List[Tuple[float, Any]]]:
    """Séries temporais de um enlace KMA a partir das amostras do :class:`KmlSampler`.

    * ``pool``: chaves disponíveis no KME **gerador** para o outro KME (o pool que o túnel consome);
    * ``generated``: total de chaves do par no gerador (disponíveis + usadas): sua inclinação é a geração real;
    * ``received``: soma das chaves recebidas pelos dois CHRs do túnel / 2 (uma chave por rekey, vista dos 2 lados):
      sua inclinação é o consumo real;
    * ``up``: túnel estabelecido nas duas pontas; ``ppk_ok``: nenhuma ponta estabelecida sem PPK.
    """
    gen = link.generator
    other_id = link.id_b if gen == link.kme_a else link.id_a
    pool, generated, received, up, ppk_ok = [], [], [], [], []
    for s in samples:
        ts = s.get("ts")
        p = ((s.get("pools") or {}).get(gen) or {})
        st = p.get(other_id) if isinstance(p, dict) else None
        if isinstance(st, dict):
            pool.append((ts, st.get("synchronized", 0)))
            generated.append((ts, sum(v for v in st.values() if isinstance(v, (int, float)))))
        routers = s.get("routers") or {}
        rs = [routers.get(c) or {} for c in link.chrs]
        if rs and all(r.get("received") is not None for r in rs):
            received.append((ts, sum(r["received"] for r in rs) / len(rs)))
        if rs and all("established" in r for r in rs):
            up.append((ts, all(r["established"] for r in rs)))
            ppk_ok.append((ts, not any(r.get("established") and r.get("ppk") is False for r in rs)))
    return {"pool": pool, "generated": generated, "received": received, "up": up, "ppk_ok": ppk_ok}


def _between(series: Sequence[Tuple[float, Any]], t0: float, t1: float) -> List[Tuple[float, Any]]:
    return [(t, v) for t, v in series if t0 <= t <= t1]


def first_time(series: Sequence[Tuple[float, Any]], pred: Callable[[Any], bool], after: float) -> Optional[float]:
    for t, v in series:
        if t >= after and pred(v):
            return t
    return None


def analyze_exhaustion(samples: Sequence[Mapping[str, Any]], link: KmaLink, t_warm: float, t_scarce: float,
                       t_restore: Optional[float], t_end: float) -> Dict[str, Any]:
    """REDE-01 para um enlace: taxas reais, previsão e tempos observados entre a escassez e a restauração.

    * demanda ``C``: consumo do túnel no aquecimento (``t_warm`` .. ``t_scarce``), quando ainda sobra chave: depois
      que o pool zera, o consumo observado cai para a geração e deixaria de medir a demanda;
    * geração ``G``: inclinação do total de chaves do par no gerador durante a escassez;
    * tempos em segundos desde ``t_scarce`` (o instante em que o KME passou a gerar menos)."""
    s = link_series(samples, link)
    stop = t_restore if t_restore is not None else t_end
    win_gen = _between(s["generated"], t_scarce + 30, stop)        # 30 s: o KME reiniciando não conta
    g, c = rate(win_gen), rate(_between(s["received"], t_warm, t_scarce))
    c_during = rate(_between(s["received"], t_scarce, stop))
    pool0 = next((v for t, v in s["pool"] if t >= t_scarce), None)
    t_empty = first_time(s["pool"], lambda v: v == 0, t_scarce)
    t_down = first_time(s["up"], lambda v: v is False, t_scarce)
    if t_down is not None and t_restore is not None and t_down > t_restore:
        t_down = None
    t_back = None
    if t_restore is not None:
        t_back = first_time(s["up"], lambda v: v is True, t_restore) if t_down is not None else t_restore
    pred = predicted_exhaustion_s(pool0, g, c) if None not in (pool0, g, c) else None
    rel = lambda t: None if t is None else round(t - t_scarce, 1)  # noqa: E731
    win_up = _between(s["up"], t_scarce, stop)
    return {
        "link": link.label, "tunnel": link.tunnel, "generator": link.generator,
        "gen_per_min": None if g is None else round(60 * g, 3), "cons_per_min": None if c is None else round(60 * c, 3),
        "cons_during_scarcity_per_min": None if c_during is None else round(60 * c_during, 3),
        "ratio": None if not g or not c else round(g / c, 3),
        "pool_at_scarcity": pool0, "predicted_empty_s": None if pred is None else round(pred, 1),
        "observed_empty_s": rel(t_empty), "first_down_s": rel(t_down),
        "recovered_after_restore_s": None if (t_back is None or t_restore is None) else round(t_back - t_restore, 1),
        "up_fraction": None if not win_up else round(sum(1 for _, v in win_up if v) / len(win_up), 3),
        "ppk_violations": sum(1 for _, v in s["ppk_ok"] if v is False),
        "samples": len(s["pool"]),
    }
