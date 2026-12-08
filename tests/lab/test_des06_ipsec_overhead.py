"""DES-06 — sobrecarga do IPsec sobre latência e vazão, comparando caminhos com túnel e em claro.

Experimento de **quantificação**: não há valor "correto" para a sobrecarga; o teste reprova só quando a medição é
impossível ou revela defeito (perda num caminho que deveria ser limpo) e pula como inconclusivo quando a CPU do host
satura (DES-05). O resultado vai para a evidência e é consolidado entre repetições pela bateria (``--campaign ipsec``).

Comparação:

* na ``ring4-control`` (um enlace em claro, três com túnel), túnel e em claro são medidos no MESMO laboratório, em
  rodadas intercaladas (túnel, claro, claro, túnel, ...): uma mudança do host durante a medição afeta as duas
  condições e se cancela na diferença pareada (ver a linha de base bimodal de 02/12/2026);
* na ``ring4`` (só túneis) e na ``ring4-plain`` (só em claro), cada condição é medida sozinha; a comparação entre
  laboratórios é feita sobre as evidências de várias repetições.

Execução (cerca de 6 min por topologia):

    export QNETLAB_TOPOLOGY=topologies/ring4-control.yaml
    python -m pytest tests/lab/test_des06_ipsec_overhead.py -m campaign -v -rs

Variáveis: ``QNETLAB_DES06_SIZES`` (bytes do pacote IP; padrão "64,512,1400"), ``QNETLAB_DES06_ROUNDS`` (padrão 6),
``QNETLAB_DES06_UDP_MBPS`` (padrão "10,50"), ``QNETLAB_DES06_SECONDS`` (iperf3; padrão 10),
``QNETLAB_DES06_UDP_LEN`` (carga UDP; padrão 1200 B, abaixo do MTU mesmo com o cabeçalho ESP).
"""
from __future__ import annotations

from typing import Dict, List

import pytest

from campaign import Resources, env_list, env_num, paths, ping, preflight
from qnetlab.errors import QNetLabError
from qnetlab.telemetry.probes import iperf3_run, paired_difference

SIZES = env_list("QNETLAB_DES06_SIZES", "64,512,1400", int)
ROUNDS = int(env_num("QNETLAB_DES06_ROUNDS", 6))
PER_ROUND = 100                       # pings por rodada e condição (20 ms -> 2 s)
INTERVAL_S = 0.02
UDP_MBPS = env_list("QNETLAB_DES06_UDP_MBPS", "10,50")
SECONDS = int(env_num("QNETLAB_DES06_SECONDS", 10))
UDP_LEN = int(env_num("QNETLAB_DES06_UDP_LEN", 1200))
MAX_LOSS = 0.01                       # perda máxima aceitável do ping num caminho sem falha injetada
IP_ICMP_HEADER = 28                   # ping -s = tamanho do pacote IP - 28 (20 IP + 8 ICMP)

pytestmark = [pytest.mark.campaign, pytest.mark.plan("DES-06")]


def _kinds(lab) -> Dict[str, object]:
    ps = paths(lab)
    if not ps:
        pytest.skip("topologia sem enlaces no anel")
    return ps


def _order(rnd: int, kinds: List[str]) -> List[str]:
    return kinds if rnd % 2 == 0 else list(reversed(kinds))


@pytest.mark.parametrize("ip_size", SIZES)
def test_des06_latency_overhead(lab, evidence, ip_size):
    """Hipótese: o túnel IPsec acrescenta uma latência pequena e mensurável ao RTT NODE<->NODE.
    Critério (decidido antes da execução):
    1. cada caminho responde a >= 99 % dos pings em todos os tamanhos (perda maior com 1400 B só no túnel indica
       problema de MTU/fragmentação do ESP: reprova);
    2. CPU do host com p95 <= 80 % durante a medição (DES-05); senão, inconclusivo;
    3. sobrecarga = mediana das diferenças pareadas (túnel - claro) do RTT p50 por rodada, com IC 95 % por bootstrap;
       é registrada, não aprovada/reprovada (a comparação entre laboratórios usa as evidências)."""
    ps = _kinds(lab)
    for p in ps.values():
        preflight(lab, p)
    kinds = sorted(ps)                                                      # clear, tunnel
    rounds: Dict[str, List[dict]] = {k: [] for k in kinds}
    with Resources(lab) as res:
        for rnd in range(ROUNDS):
            for k in _order(rnd, kinds):
                tl = ping(lab, ps[k], PER_ROUND, INTERVAL_S, size=ip_size - IP_ICMP_HEADER)
                rounds[k].append(tl.summary())
    per_kind = {}
    for k, rs in rounds.items():
        tx = sum(r["transmitted"] for r in rs)
        lost = sum(r["lost"] for r in rs)
        per_kind[k] = {"path": ps[k].label, "rounds_p50_ms": [r["rtt_p50_ms"] for r in rs],
                       "rounds_p95_ms": [r["rtt_p95_ms"] for r in rs], "transmitted": tx, "lost": lost,
                       "loss_pct": round(100 * lost / tx, 3) if tx else None}
    overhead = None
    if len(kinds) == 2:
        overhead = {"p50": paired_difference(per_kind["tunnel"]["rounds_p50_ms"], per_kind["clear"]["rounds_p50_ms"]),
                    "p95": paired_difference(per_kind["tunnel"]["rounds_p95_ms"], per_kind["clear"]["rounds_p95_ms"])}
    evidence.record("ip_size_bytes", ip_size)
    evidence.record("per_kind", per_kind)
    evidence.record("overhead_ms", overhead)
    evidence.record("resources", res.result)
    for k, v in per_kind.items():
        assert v["lost"] <= MAX_LOSS * v["transmitted"], (
            f"{v['path']}: {v['loss_pct']}% de perda com pacotes de {ip_size} B sem falha injetada"
            + (" (MTU/fragmentação do ESP?)" if k == "tunnel" and ip_size >= 1400 else ""))
    if not res.valid:
        pytest.skip(f"inconclusivo (DES-05): CPU do host p95 = {res.result['saturation'].get('host_cpu_p95')} %")


@pytest.mark.parametrize("mbps", UDP_MBPS)
def test_des06_udp_fixed_rate(lab, evidence, mbps):
    """Hipótese: abaixo da saturação, o túnel entrega a mesma vazão UDP com perda e jitter pouco maiores.
    Critério: o iperf3 roda nos dois caminhos (2 rodadas intercaladas cada); CPU do host p95 <= 80 % (senão,
    inconclusivo). Vazão, perda e jitter por caminho são registrados para a comparação (quantificação)."""
    ps = _kinds(lab)
    kinds = sorted(ps)
    out: Dict[str, List[dict]] = {k: [] for k in kinds}
    docker = lab.docker(required=True)
    with Resources(lab) as res:
        for rnd in range(2):
            for k in _order(rnd, kinds):
                p = ps[k]
                try:
                    out[k].append(iperf3_run(docker, p.server, p.src, p.dst, SECONDS, udp_mbps=mbps, length=UDP_LEN))
                except QNetLabError as exc:
                    pytest.fail(f"iperf3 UDP {mbps} Mbit/s em {p.label} falhou: {exc}")
    evidence.record("offered_mbps", mbps)
    evidence.record("udp_payload_bytes", UDP_LEN)
    evidence.record("per_kind", {k: {"path": ps[k].label, "runs": v} for k, v in out.items()})
    evidence.record("resources", res.result)
    if not res.valid:
        pytest.skip(f"inconclusivo (DES-05): CPU do host p95 = {res.result['saturation'].get('host_cpu_p95')} %")


@pytest.mark.parametrize("streams", [1, 4])
def test_des06_tcp_capacity(lab, evidence, streams):
    """Capacidade TCP máxima por caminho (``iperf3``). Aqui a CPU do host satura por construção (a cifra do CHR roda
    no host): o resultado é o **teto do emulador** neste host, não o desempenho de um enlace real, e a saturação é
    registrada em vez de invalidar o teste. Critério: o iperf3 roda nos dois caminhos e entrega vazão > 0."""
    ps = _kinds(lab)
    kinds = sorted(ps)
    docker = lab.docker(required=True)
    out: Dict[str, dict] = {}
    with Resources(lab) as res:
        for k in kinds:
            p = ps[k]
            try:
                out[k] = {"path": p.label, **iperf3_run(docker, p.server, p.src, p.dst, SECONDS, streams=streams)}
            except QNetLabError as exc:
                pytest.fail(f"iperf3 TCP ({streams} fluxos) em {p.label} falhou: {exc}")
    if len(out) == 2 and out["clear"]["mbps"]:
        out["tunnel_over_clear"] = round(out["tunnel"]["mbps"] / out["clear"]["mbps"], 3)
    evidence.record("streams", streams)
    evidence.record("per_kind", out)
    evidence.record("resources", res.result)
    assert all(v["mbps"] > 0 for k, v in out.items() if isinstance(v, dict)), f"vazão zero: {out}"
