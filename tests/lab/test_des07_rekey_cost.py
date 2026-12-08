"""DES-07 — custo de obter a PPK da KML a cada rekey (e cadência do rekey, FID-04).

Mede, num túnel, durante pelo menos três rekeys:

* a duração de cada ``CREATE_CHILD_SA`` (pedido -> resposta) na captura do enlace: inclui o processamento do
  respondedor, onde o RouterOS busca a chave QKD no KME (``dec_keys``) quando ``ipsec.ppk_mode = qkd``;
* o intervalo entre rekeys (comparado com ``ipsec.proposal_lifetime``) e as colisões (os dois lados ao mesmo tempo);
* as interrupções do tráfego NODE<->NODE (ping a cada 10 ms) e se elas coincidem com rekeys.

O mesmo teste roda nas três variantes do anel para a comparação do plano: ``ring4.yaml`` (PPK da KML),
``ring4-ppk-static.yaml`` (PPK estático) e ``ring4-ppk-none.yaml`` (sem PPK). A bateria (``--campaign ipsec``)
repete cada uma e consolida.

    export QNETLAB_TOPOLOGY=topologies/ring4.yaml
    python -m pytest tests/lab/test_des07_rekey_cost.py -m campaign -v -rs

Variáveis: ``QNETLAB_DES07_WINDOW_S`` (padrão: 3,5 x proposal_lifetime, mínimo 120 s, máximo 900 s).
"""
from __future__ import annotations

import time

import pytest

from campaign import env_num, lifetime_s, paths, preflight
from qnetlab.errors import QNetLabError
from qnetlab.telemetry.ike import ike_messages, pair_exchanges, rekey_summary
from qnetlab.telemetry.probes import BackgroundPing

PING_INTERVAL_S = 0.01
MAX_OUTAGE_S = 0.1            # hipótese: o rekey não interrompe o tráfego (no máximo ~9 pings seguidos perdidos)
REKEY_MARGIN_S = 2.0          # interrupção "no rekey" = começa até 2 s antes/depois de um pedido CREATE_CHILD_SA
MIN_REKEYS = 2

pytestmark = [pytest.mark.campaign, pytest.mark.plan("DES-07")]


def _window(lab) -> float:
    life = lifetime_s(lab.topo.ipsec.proposal_lifetime)
    default = min(max(3.5 * life, 120.0), 900.0)
    return env_num("QNETLAB_DES07_WINDOW_S", default)


def test_des07_rekey_duration_and_interruption(lab, capture, evidence):
    """Hipóteses (registradas antes da execução):
    H1: todo rekey (CREATE_CHILD_SA) recebe resposta;
    H2: o tráfego não é interrompido pelo rekey: nenhuma interrupção do ping >= 100 ms na janela;
    H3 (quantificação, sem limiar): duração do rekey (p50/p95) e intervalo entre rekeys por modo de PPK.
    Inconclusivo se a janela tiver menos de 2 rekeys (proposal_lifetime maior que a janela)."""
    p = paths(lab).get("tunnel")
    if p is None:
        pytest.skip("topologia sem túnel IPsec")
    preflight(lab, p)
    window = _window(lab)
    ref = capture.links.one(p.tunnel.a, p.tunnel.b, kind="ring")
    bp = BackgroundPing(lab.docker(required=True), p.src, p.dst, PING_INTERVAL_S, window + 5, "des07").start()
    time.sleep(1)
    try:
        pcap = capture.run(ref, window, label="des07")
    except QNetLabError as exc:
        bp.stop()
        pytest.skip(f"inconclusivo: captura de {ref.label} falhou ({exc})")
    tl = bp.fetch(wait_s=30)
    evidence.attach(pcap)
    ex = pair_exchanges(ike_messages(pcap))
    rk = rekey_summary(ex)
    near = []
    for o in tl.outages:
        if o.start_ts is None:
            continue
        d = min((abs(o.start_ts - t) for t in rk["request_ts"]), default=None)
        near.append({**o.as_dict(), "nearest_rekey_s": None if d is None else round(d, 3),
                     "at_rekey": d is not None and d <= REKEY_MARGIN_S})
    life = lifetime_s(lab.topo.ipsec.proposal_lifetime)
    evidence.record("ppk_mode", lab.topo.ipsec.ppk_mode)
    evidence.record("proposal_lifetime_s", life)
    evidence.record("window_s", window)
    evidence.record("link", ref.label)
    evidence.record("rekeys", rk)
    evidence.record("cadence_error_pct", None if not rk["interval_p50_s"] else round(100 * (rk["interval_p50_s"] - life) / life, 1))
    evidence.record("other_exchanges", {k: sum(1 for e in ex if e.exchange == k) for k in ("IKE_SA_INIT", "IKE_AUTH", "INFORMATIONAL")})
    evidence.record("ping", {**tl.summary(), "outage_list": near[:50]})
    if rk["count"] < MIN_REKEYS:
        pytest.skip(f"inconclusivo: {rk['count']} rekey(s) em {window:.0f}s (proposal_lifetime = {life}s)")
    assert rk["unanswered"] == 0, f"{rk['unanswered']} de {rk['count']} rekeys sem resposta em {ref.label}"
    worst = tl.longest_outage_s()
    assert worst < MAX_OUTAGE_S, (
        f"interrupção de {worst:.2f}s no tráfego {p.label} ({sum(1 for n in near if n['at_rekey'])} de {len(near)} "
        f"interrupções junto a rekeys; colisões de rekey: {rk['collisions']})")
