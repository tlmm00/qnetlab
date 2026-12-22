"""FID-08 — a perda injetada pelo filtro do GNS3 é a pedida? (investigação do desvio de 24/11/2026)

Achado que motiva este arquivo: com ``packet_loss=1`` no enlace MKT12–MKT21, as sondas NODE<->NODE perderam 3,5 %
(IC 95 % 2,5–4,9 %, 32/911), contra ~1,99 % esperados para 1 % por sentido. As perdas eram isoladas e uniformes no
tempo (não rajadas de rekey) e o atraso injetado bateu (+40,8 ms para 20 ms/sentido).

Método: a perda é medida **por sentido**, pelos contadores de pacotes da interface do anel nas duas pontas
(``tx`` de um CHR menos ``rx`` do outro), com tráfego de ping NODE->NODE a 50 pps. Entre esses dois contadores só
existe o enlace do GNS3, então o resultado não depende das sondas, do gerador de carga nem do IPsec. O ping dá, em
paralelo, a perda de ida e volta, que tem de ser coerente com a dos contadores.

Hipóteses (escritas antes da execução, plano §3.2):

* H0 (``single``): o filtro descarta cada pacote uma vez por sentido -> perda por sentido = p.
* H1 (``double``): o filtro é aplicado duas vezes por sentido -> perda por sentido = 1 - (1 - p)².
* H2: o excesso vem do IPsec/rekey -> o enlace em claro (``ring4-control``, enlace 2) segue H0 e o túnel não.

Execução (cerca de 15 min por topologia; o laboratório tem de estar sem filtros):

    export QNETLAB_TOPOLOGY=topologies/ring4-control.yaml   # tem um enlace com túnel E um em claro
    python -m pytest tests/lab/test_fid08_loss.py -m disruptive -v -rs
    python -m pytest tests/lab/test_fid08_loss.py -k calibration -v -rs   # só a calibração (não disruptiva)

Variáveis: ``QNETLAB_FID08_COUNT`` (pacotes por nível; padrão 3000) e ``QNETLAB_FID08_LEVELS`` (padrão "1,5,10").

Método revisado (FID-02 do TCC, Fase 5 do plano de ação): ``test_fid08_loss_ci95_contains_target`` pede ao filtro
p - 1 (compensação do defeito do ubridge, ``QNETLAB_FID08_COMPENSATE=0`` desliga) e exige que o IC 95 % de Wilson de
cada sentido contenha p. O número de pacotes vem da precisão desejada: n = z² p (1 - p) / e², com
``QNETLAB_FID08_HALF_WIDTH_PP`` (meia largura do IC, em pontos percentuais; padrão 0,16 -> ~15.000 pacotes a 1 %).
"""
from __future__ import annotations

import os
import time
from typing import Dict

import pytest

from labtools import router
from lossstats import DirectionLoss, best_model, counter_delta, model_loss, parse_ping, round_trip, wilson
from qnetlab.errors import QNetLabError

COUNT = int(os.environ.get("QNETLAB_FID08_COUNT", "3000"))
LEVELS = [float(x) for x in os.environ.get("QNETLAB_FID08_LEVELS", "1,5,10").split(",") if x.strip()]
INTERVAL_S = 0.02                     # 50 pps: 3000 pacotes em ~60 s
MIN_PACKETS = 1000                    # abaixo disso o teste não distingue os modelos a 1 % (ver tests/test_lossstats.py)
SETTLE_S = 3.0                        # pacotes em trânsito chegam antes da leitura final dos contadores
CALIBRATION_SLACK = 3                 # OSPF/DPD podem cruzar o enlace entre as leituras das duas pontas
SETTLE_GAP_S = 1.0                    # contadores "em repouso": duas leituras iguais com este intervalo
SETTLE_TRIES = 10
MIN_LIKELIHOOD_RATIO = 100            # decisão entre `single` e `double` (simulação: 0 % de falso negativo, poder 100 %)
Z_SANITY = 3.290526731491926          # IC 99,9 % só como limite de sanidade: com 6 testes, IC 95 % reprovaria ~50 % das
                                      # sessões por acaso; o critério principal é a razão de verossimilhança


# ---------------------------------------------------------------------------------------- utilitários
def _tunnel(lab, kind: str):
    """``tunnel``: primeiro enlace protegido; ``clear``: primeiro em ``ipsec.unprotected_links`` (senão, pula)."""
    want = kind == "tunnel"
    ts = [t for t in lab.plan.tunnels if t.protected == want]
    if not ts:
        pytest.skip("topologia sem enlace em ipsec.unprotected_links: rode com topologies/ring4-control.yaml"
                    if kind == "clear" else "topologia sem túneis protegidos")
    return ts[0]


def _counters(lab, chr_name: str) -> Dict[str, int]:
    iface = lab.plan.chr(chr_name).ifaces["ring"].name
    try:
        rows = router(lab, chr_name).get("interface", name=iface)
    except QNetLabError as exc:
        pytest.skip(f"inconclusivo: sem REST em {chr_name} ({exc})")
    row = (rows or [{}])[0]
    if "tx-packet" not in row or "rx-packet" not in row:
        pytest.skip(f"inconclusivo: o RouterOS de {chr_name} não expõe tx-packet/rx-packet em /interface ({sorted(row)})")
    return {"tx": int(row["tx-packet"]), "rx": int(row["rx-packet"])}


def _settled(lab, a: str, b: str) -> Dict[str, object]:
    """Lê os contadores das duas pontas só quando o enlace está em repouso (duas leituras seguidas iguais).

    Bateria de 02/12/2026: lidos logo após o pré-voo, os contadores de uma ponta ficaram 8 pares atrás da outra (cada
    roteador fechou entrada = saída, mas 3002 x 2994) e a calibração reprovou com ida +8 / volta -8 sem perda nenhuma."""
    prev = (_counters(lab, a), _counters(lab, b))
    for i in range(SETTLE_TRIES):
        time.sleep(SETTLE_GAP_S)
        cur = (_counters(lab, a), _counters(lab, b))
        if cur == prev:
            return {"a": cur[0], "b": cur[1], "settled": True, "reads": i + 2}
        prev = cur
    return {"a": prev[0], "b": prev[1], "settled": False, "reads": SETTLE_TRIES + 1}


def _require_clean(lab, faults_view, ref) -> None:
    st = next((s for s in faults_view.link_state() if s["id"] == ref.id), None)
    if st and (st["filters"] or st["suspended"]):
        pytest.skip(f"inconclusivo: o enlace {ref.label} já tem filtros/suspensão {st['filters']}: "
                    "rode 'qnetlab fault clear --all' antes")


def _ping(lab, node: str, dst: str, count: int, deadline_s: int) -> Dict[str, object]:
    """``ping`` do NODE com prazo máximo (``-w``) e sem DNS (``-n``); nunca estoura o timeout do ``docker exec``.

    O ``ping`` sai com código 1 sempre que perde algum pacote, e ``DockerExec.exec`` trata código != 0 como erro;
    por isso o código de saída vai no fim da saída (``__rc=``) e o comando sempre termina com 0. 1ª versão deste teste
    (01/12/2026): sem ``-w``/``-n``, 3000 pings a 50 pps passaram de 120 s em todas as chamadas."""
    cmd = (f"ping -n -q -c {int(count)} -i {INTERVAL_S} -W 1 -w {int(deadline_s)} {dst} 2>&1; "
           f"echo __rc=$?")
    t0 = time.time()
    try:
        out = lab.docker(required=True).exec(node, ["sh", "-c", cmd], timeout=int(deadline_s) + 30)
    except QNetLabError as exc:
        pytest.skip(f"inconclusivo: o ping em {node} não terminou nem com prazo de {deadline_s}s ({exc})")
    elapsed = time.time() - t0
    try:
        tx, rx = parse_ping(out)
    except ValueError:
        pytest.skip(f"inconclusivo: saída do ping em {node} sem resumo: {out[-300:]!r}")
    return {"transmitted": tx, "received": rx, "elapsed_s": round(elapsed, 1),
            "effective_pps": round(tx / elapsed, 1) if elapsed > 0 else None,
            "target_pps": round(1 / INTERVAL_S), "rc": out.rsplit("__rc=", 1)[-1].strip()}


def _measure(lab, t, count: int) -> Dict[str, object]:
    """Ping NODE(site de t.a) -> NODE(site de t.b) e contadores do enlace t antes/depois."""
    src_node = lab.plan.sites[lab.plan.chr(t.a).site].node.name
    dst = str(lab.plan.chr(t.b).ifaces["node"].peer_ip)
    pre = _ping(lab, src_node, dst, 20, 10)                    # pré-voo: caminho e taxa, em segundos
    if pre["received"] == 0:
        pytest.skip(f"inconclusivo: {src_node} não alcança {dst} (0/{pre['transmitted']} no pré-voo): túnel/rota fora")
    deadline = int(count * INTERVAL_S * 1.5) + 10              # folga de 50 % sobre o tempo nominal
    time.sleep(SETTLE_S)                                       # o pré-voo acabou de passar pelo enlace
    s0 = _settled(lab, t.a, t.b)
    a0, b0 = s0["a"], s0["b"]
    ping = _ping(lab, src_node, dst, count, deadline)
    time.sleep(SETTLE_S)
    s1 = _settled(lab, t.a, t.b)
    a1, b1 = s1["a"], s1["b"]
    da, db = counter_delta(a0, a1), counter_delta(b0, b1)
    if ping["transmitted"] < MIN_PACKETS:
        pytest.skip(f"inconclusivo: o ping só enviou {ping['transmitted']} pacotes em {ping['elapsed_s']}s "
                    f"({ping['effective_pps']} pps de {ping['target_pps']} pedidos); mínimo {MIN_PACKETS}. "
                    "Rode o diagnóstico de tests/lab/README.md (FID-08)")
    if da["tx"] < 0.9 * ping["transmitted"]:
        pytest.skip(f"inconclusivo: só {da['tx']} pacotes saíram de {t.a} para {ping['transmitted']} pings: o tráfego "
                    f"{src_node}->{dst} não está passando por este enlace")
    return {
        "ab": DirectionLoss(da["tx"], db["rx"]),          # t.a -> t.b (ida do ping)
        "ba": DirectionLoss(db["tx"], da["rx"]),          # t.b -> t.a (volta)
        "ping": {k: ping[k] for k in ("transmitted", "received")},
        "ping_run": ping, "preflight": pre, "duration_s": ping["elapsed_s"],
        "counters_settled": {"before": {k: s0[k] for k in ("settled", "reads")},
                             "after": {k: s1[k] for k in ("settled", "reads")}},
        "src": src_node, "dst": dst,
    }


def sample_size(p: float, half_width: float, z: float = 1.959963984540054) -> int:
    """Pacotes para um IC de meia largura ``half_width`` (fração) em torno de ``p`` (aproximação normal)."""
    return int(-(-z * z * p * (1 - p) // (half_width * half_width)))


HALF_WIDTH_PP = float(os.environ.get("QNETLAB_FID08_HALF_WIDTH_PP", "0.16"))
COMPENSATE = os.environ.get("QNETLAB_FID08_COMPENSATE", "1") != "0"


# ------------------------------------------------------------------------------------------- testes
@pytest.mark.plan("FID-08")
@pytest.mark.parametrize("kind", ["tunnel", "clear"])
def test_fid08_calibration_counters_balance_without_filter(lab, evidence, kind):
    """Calibração (não disruptiva). Hipótese: sem filtro, nada se perde entre os contadores das duas pontas.
    Critério: |tx(A) - rx(B)| <= 3 e |tx(B) - rx(A)| <= 3 pacotes em 3000 pings, nos dois sentidos; e o ping perde no
    máximo 2 (pacotes em voo quando o prazo `-w` encerra o ping).
    Se falhar, o método dos contadores não serve para medir a perda do filtro (o host está descartando UDP do Qemu,
    por exemplo) e os demais testes deste arquivo são inconclusivos."""
    t = _tunnel(lab, kind)
    view = lab.faults()
    ref = view.links.one(t.a, t.b, kind="ring")
    _require_clean(lab, view, ref)
    m = _measure(lab, t, COUNT)
    evidence.record("link", {"label": ref.label, "kind": kind})
    evidence.record("result", {"ab": m["ab"].as_dict(), "ba": m["ba"].as_dict(), "ping": m["ping"],
                               "ping_run": m["ping_run"], "preflight": m["preflight"],
                               "counters_settled": m["counters_settled"]})
    assert abs(m["ab"].lost) <= CALIBRATION_SLACK and abs(m["ba"].lost) <= CALIBRATION_SLACK, (
        f"contadores não fecham sem filtro em {ref.label}: ida {m['ab'].lost}, volta {m['ba'].lost} pacotes")
    lost = m["ping"]["transmitted"] - m["ping"]["received"]
    assert lost <= 2, f"o ping perdeu {lost} pacotes sem filtro (até 2 podem estar em voo no fim do prazo): {m['ping']}"


@pytest.mark.plan("FID-08")
@pytest.mark.disruptive
@pytest.mark.parametrize("kind", ["tunnel", "clear"])
@pytest.mark.parametrize("loss_pct", LEVELS)
def test_fid08_loss_is_applied_once_per_direction(lab, faults, evidence, kind, loss_pct):
    """Hipótese H0: com packet_loss=p, a perda POR SENTIDO medida pelos contadores é p (modelo `single`).
    Critério de aprovação (decidido antes da execução):
    1. o modelo `single` é mais verossímil que `double` (1-(1-p)²) com razão de verossimilhança >= 100, somando os
       dois sentidos;
    2. em cada sentido, o IC 99,9 % de Wilson contém p (pega perda que não segue nenhum dos dois modelos);
    3. a perda de ida e volta do ping é compatível (IC 99 %) com 1-(1-d_ab)(1-d_ba) dos contadores (senão há perda
       fora do enlace: CHR, IPsec ou NODE).
    Leitura: `model.best` = `double` confirma H1 (filtro aplicado duas vezes). Rodando `tunnel` e `clear` na mesma
    topologia, H2 (excesso causado pelo IPsec) só se sustenta se `clear` passar e `tunnel` não."""
    t = _tunnel(lab, kind)
    ref = faults.links.one(t.a, t.b, kind="ring")
    _require_clean(lab, faults, ref)
    p = loss_pct / 100
    applied = faults.set_link(ref, loss_pct=loss_pct)
    time.sleep(2)                                               # o filtro entra em vigor
    try:
        m = _measure(lab, t, COUNT)
    finally:
        faults.clear(ref)
    dirs = [m["ab"], m["ba"]]
    predicted_rt = round_trip(m["ab"].fraction, m["ba"].fraction)
    ping_lost = m["ping"]["transmitted"] - m["ping"]["received"]
    ping_ci = wilson(ping_lost, m["ping"]["transmitted"])
    model = best_model(p, dirs)
    evidence.record("link", {"label": ref.label, "kind": kind, "filters": applied})
    evidence.record("expected", {"single_pct": round(100 * model_loss(p, 1), 3),
                                 "double_pct": round(100 * model_loss(p, 2), 3)})
    evidence.record("result", {
        "ab": m["ab"].as_dict(p), "ba": m["ba"].as_dict(p), "model": model, "ping_run": m["ping_run"],
        "counters_settled": m["counters_settled"],
        "ping": {**m["ping"], "loss_pct": round(100 * ping_lost / m["ping"]["transmitted"], 3),
                 "ci95_pct": [round(100 * ping_ci[0], 3), round(100 * ping_ci[1], 3)],
                 "predicted_from_counters_pct": round(100 * predicted_rt, 3)},
    })
    assert model["best"] == "single" and model["likelihood_ratio"] >= MIN_LIKELIHOOD_RATIO, (
        f"{ref.label}: perda por sentido ida {100 * m['ab'].fraction:.2f}% / volta {100 * m['ba'].fraction:.2f}% "
        f"para packet_loss={loss_pct}%: modelo mais verossímil `{model['best']}` (razão {model['likelihood_ratio']}); "
        f"esperado `single` = {100 * model_loss(p, 1):.2f}%, `double` = {100 * model_loss(p, 2):.2f}%")
    for name, d in (("ida", m["ab"]), ("volta", m["ba"])):
        lo, hi = wilson(max(d.lost, 0), d.sent, Z_SANITY)
        assert lo <= p <= hi, (f"{name} ({ref.label}): perda {100 * d.fraction:.2f}% (IC 99,9 % "
                               f"{100 * lo:.2f}–{100 * hi:.2f}%) não contém o pedido {loss_pct}%")
    lo, hi = wilson(ping_lost, m["ping"]["transmitted"], 2.5758293035489)
    assert lo <= predicted_rt <= hi, (
        f"perda de ida e volta do ping ({100 * ping_lost / m['ping']['transmitted']:.2f}%) incoerente com a prevista "
        f"pelos contadores ({100 * predicted_rt:.2f}%): há perda fora do enlace (CHR, IPsec, NODE)")


@pytest.mark.plan("FID-08")
@pytest.mark.disruptive
@pytest.mark.parametrize("kind", ["tunnel", "clear"])
@pytest.mark.parametrize("loss_pct", LEVELS)
def test_fid08_loss_ci95_contains_target(lab, faults, evidence, kind, loss_pct):
    """Critério revisado (registrado antes da execução, Fase 5 do plano de ação):
    com o filtro pedindo p - 1 (compensação do ubridge), o IC 95 % de Wilson da perda medida em CADA sentido contém
    p; o número de pacotes é dimensionado pela meia largura ``QNETLAB_FID08_HALF_WIDTH_PP``.
    Sem compensação (``QNETLAB_FID08_COMPENSATE=0``), o alvo passa a ser p + 1 (perda efetiva do ubridge).
    Registra também a assimetria ida x volta (diferença e se os dois IC se sobrepõem)."""
    t = _tunnel(lab, kind)
    ref = faults.links.one(t.a, t.b, kind="ring")
    _require_clean(lab, faults, ref)
    target = loss_pct / 100 if COMPENSATE else (loss_pct + 1) / 100
    count = max(sample_size(target, HALF_WIDTH_PP / 100), MIN_PACKETS)
    applied = faults.set_link(ref, loss_pct=loss_pct, compensate_ubridge=COMPENSATE)
    time.sleep(2)
    try:
        m = _measure(lab, t, count)
    finally:
        faults.clear(ref)
    res = {}
    for name, d in (("ab", m["ab"]), ("ba", m["ba"])):
        lo, hi = wilson(max(d.lost, 0), d.sent)
        res[name] = {**d.as_dict(target), "ci95_pct": [round(100 * lo, 3), round(100 * hi, 3)],
                     "contains_target": lo <= target <= hi}
    (alo, ahi), (blo, bhi) = (wilson(max(m[k].lost, 0), m[k].sent) for k in ("ab", "ba"))
    evidence.record("link", {"label": ref.label, "kind": kind, "filters": applied, "compensated": COMPENSATE})
    evidence.record("target_pct", round(100 * target, 3))
    evidence.record("packets_planned", count)
    evidence.record("result", res)
    evidence.record("asymmetry", {"ab_minus_ba_pp": round(100 * (m["ab"].fraction - m["ba"].fraction), 3),
                                  "ci_overlap": not (ahi < blo or bhi < alo)})
    bad = {k: v["ci95_pct"] for k, v in res.items() if not v["contains_target"]}
    assert not bad, (f"{ref.label}: IC 95 % da perda não contém o alvo {100 * target:.2f}% "
                     f"(filtro {applied}): {bad}")
