"""REDE-01 — esgotamento de chaves: consumo maior que a geração, com o laboratório já estabilizado.

Roteiro de cada execução (razão ``G/C`` em ``QNETLAB_REDE01_RATIOS``, padrão "0.5"):

1. **aquecimento** (``QNETLAB_REDE01_WARMUP_S``, padrão 300 s): mede a demanda ``C`` de cada túnel (chaves/min);
2. **escassez**: reconfigura os KMEs geradores para entregar ``G = razão x C`` a cada par (``kml.params_for_rate``:
   ``sync_interval_s = generation_delay_s = d``) e os reinicia com stop + start (o ``reload`` do GNS3 deixou os KMEs
   mudos na bateria de 08/12/2026); o pool continua no sqlite. A escassez só começa a contar quando todos os túneis
   voltam (até ``QNETLAB_REDE01_SETTLE_S``, 180 s); se não voltarem, o teste é inconclusivo: o reinício, e não a
   falta de chave, derrubou os túneis;
3. **observação**: até o pool dos pares com ``G < C`` zerar e os túneis caírem (com folga), no máximo
   ``QNETLAB_REDE01_MAX_S`` (padrão 2700 s); com ``G >= C``, ``QNETLAB_REDE01_STABLE_S`` (padrão 1200 s);
4. **restauração**: parâmetros originais dos KMEs; espera os túneis voltarem (``QNETLAB_REDE01_RECOVERY_S``, 900 s).

Durante tudo, o amostrador da KML (10 s) grava ``logs/kml-rede01-<razão>.jsonl`` (pools dos DOIS KMEs de cada par,
cache e chaves dos CHRs, estado do IKE e uso do PPK) e há um ping de 200 ms em cada túnel.

Geração e consumo são os **medidos**, não os pedidos: no KMS-sim o gerador repõe olhando só o próprio pool, e o
consumo pode acontecer no KME do outro lado (quem inicia o rekey). Quando o gerador fica cheio enquanto o outro pool
esvazia, o enlace é marcado ``refill_blind`` (achado do simulador) e a previsão usa a geração real (zero).

Exige um anel com pool pequeno, para o esgotamento levar minutos e não horas: ``topologies/ring4-scarce.yaml``
(``kme.sync_threshold: 30``).

    export QNETLAB_TOPOLOGY=topologies/ring4-scarce.yaml
    QNETLAB_REDE01_RATIOS=0.5 python -m pytest tests/lab/test_rede01_exhaustion.py -m "campaign and disruptive" -v -rs
"""
from __future__ import annotations

import statistics
import time
from typing import Dict, List

import pytest

from campaign import all_tunnel_paths, env_list, env_num, lifetime_s, preflight, wait_tunnels_up
from qnetlab.errors import QNetLabError
from qnetlab.telemetry.kml import (KmlProbe, KmlSampler, analyze_exhaustion, generation_rates, kma_links,
                                   link_series, params_for_rate, predicted_exhaustion_s, rate, retune_kme)
from qnetlab.telemetry.probes import BackgroundPing

RATIOS = env_list("QNETLAB_REDE01_RATIOS", "0.5")
WARMUP_S = env_num("QNETLAB_REDE01_WARMUP_S", 300)
MAX_S = env_num("QNETLAB_REDE01_MAX_S", 2700)
STABLE_S = env_num("QNETLAB_REDE01_STABLE_S", 1200)
RECOVERY_S = env_num("QNETLAB_REDE01_RECOVERY_S", 900)
SETTLE_S = env_num("QNETLAB_REDE01_SETTLE_S", 180)
SAMPLE_S = 10.0
PING_INTERVAL_S = 0.2
MAX_POOL = 60                       # acima disso o esgotamento leva horas: use ring4-scarce.yaml
LOW, HIGH = 0.85, 1.15              # faixa ambígua da razão G/C: só registra
EMPTY_TOLERANCE = 0.20              # tempo até o pool zerar: ±20 % da previsão (ou 3 amostras)
RECOVERY_LIMIT_S = 180.0            # após restaurar, o túnel volta em até 3 min
TRANSITION_MARGIN_S = 15.0          # respostas de ping a menos disso de uma mudança de estado não contam como vazamento

pytestmark = [pytest.mark.campaign, pytest.mark.disruptive, pytest.mark.plan("REDE-01")]


def _replies_while_down(series_up, ping_tl) -> int:
    """Respostas de ping em intervalos em que o amostrador viu o túnel fora (com margem nas transições)."""
    downs, start = [], None
    for t, up in series_up:
        if not up and start is None:
            start = t
        elif up and start is not None:
            downs.append((start, t))
            start = None
    if start is not None:
        downs.append((start, float("inf")))
    n = 0
    for ts in ping_tl.reply_ts.values():
        if any(a + TRANSITION_MARGIN_S <= ts <= b - TRANSITION_MARGIN_S for a, b in downs):
            n += 1
    return n


@pytest.mark.parametrize("ratio", RATIOS)
def test_rede01_key_exhaustion(lab, faults, evidence, ratio):
    """Hipóteses (registradas antes da execução), por enlace KMA, com a razão REAL G/C medida:
    1. nunca há túnel estabelecido sem PPK (falha fechada, sem cair para a PSK estática);
    2. G/C >= 1,15: o túnel não cai;
    3. G/C <= 0,85: o pool do par zera em P0 / (C - G) ± 20 % (ou ± 3 amostras de 10 s);
    4. todo túnel que caiu volta em até 180 s depois que a geração é restaurada;
    5. com o túnel fora, o tráfego NODE<->NODE não passa (nenhuma resposta de ping longe das transições).
    Entre 0,85 e 1,15 os resultados são só registrados."""
    if lab.topo.kme.sync_threshold > MAX_POOL:
        pytest.skip(f"kme.sync_threshold = {lab.topo.kme.sync_threshold} (> {MAX_POOL}): o esgotamento levaria horas; "
                    "use topologies/ring4-scarce.yaml")
    links = [l for l in kma_links(lab.plan) if l.tunnel]
    tunnels = all_tunnel_paths(lab)
    if not links or not tunnels:
        pytest.skip("topologia sem túneis IPsec alimentados pela KML")
    for p in tunnels:
        preflight(lab, p)
    life = lifetime_s(lab.topo.ipsec.proposal_lifetime)
    docker = lab.docker(required=True)
    probe = KmlProbe(lab)
    jsonl = lab.ws.logs_dir / f"kml-rede01-{ratio:g}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.jsonl"
    sampler = KmlSampler(probe, SAMPLE_S, jsonl).start()
    horizon = WARMUP_S + MAX_S + RECOVERY_S + 120
    pings = [BackgroundPing(docker, p.src, p.dst, PING_INTERVAL_S, horizon, f"rede01-{p.tunnel.name}").start()
             for p in tunnels]
    generators = sorted({l.generator for l in links})
    old: Dict[str, dict] = {}
    t_warm = time.time()
    t_scarce = t_restore = None
    finished = False
    try:
        # 1. aquecimento: demanda por túnel
        time.sleep(WARMUP_S)
        demand = {l.label: rate(link_series(sampler.samples, l)["received"]) for l in links}
        if not all(demand.values()):
            pytest.skip(f"inconclusivo: sem consumo mensurável no aquecimento ({demand}); os CHRs leem o QKD?")
        # 2. escassez: G = razão x C para cada par (média dos pares do mesmo gerador)
        per_kme, plan_gen = {}, {}
        for g in generators:
            mine = [l for l in links if l.generator == g]
            target = ratio * statistics.mean(demand[l.label] for l in mine)
            t, d = params_for_rate(target, len(mine))
            per_kme[mine[0].generator_id] = (t, d)
            plan_gen[g] = {"target_per_min": round(60 * target, 3), "sync_interval_s": t, "generation_delay_s": d,
                           "links": [l.label for l in mine]}
        predicted_g = generation_rates(links, 0, 0, per_kme=per_kme)
        pool0 = {l.label: (link_series(sampler.samples, l)["pool"] or [(None, None)])[-1][1] for l in links}
        for g in generators:
            old[g] = retune_kme(docker, faults, g, {"sync_interval_s": plan_gen[g]["sync_interval_s"],
                                                    "generation_delay_s": plan_gen[g]["generation_delay_s"]})
        sampler.mark("retuned", plan=plan_gen)
        settled = wait_tunnels_up(lab, probe, SETTLE_S, SAMPLE_S)
        if settled is None:
            pytest.skip(f"inconclusivo: os túneis não voltaram em {SETTLE_S:.0f}s depois de reiniciar os KMEs "
                        f"({', '.join(generators)}); o reinício, não a falta de chave, os derrubou")
        t_scarce = time.time()
        sampler.mark("scarce", ratio=ratio, plan=plan_gen, settle_s=settled)
        # 3. observação
        short = [l for l in links if predicted_exhaustion_s(1, predicted_g[l.label], demand[l.label]) is not None]
        preds = [predicted_exhaustion_s(pool0[l.label] or 0, predicted_g[l.label], demand[l.label]) for l in short]
        observe = STABLE_S if not short else min(MAX_S, 1.5 * max(preds) + lab.topo.ipsec.qkd_cache_size * life + 120)
        deadline = t_scarce + observe
        while time.time() < deadline:
            time.sleep(30)
            if short:                                    # encerra cedo: todos os pares com G < C já caíram há 2 min
                downs = [next((ts for ts, up in link_series(sampler.samples, l)["up"] if ts >= t_scarce and not up),
                              None) for l in short]
                if all(d is not None and time.time() - d > 120 for d in downs):
                    break
        finished = True
    finally:
        # 4. restauração (sempre, mesmo com falha ou Ctrl+C)
        for g, values in old.items():
            try:
                retune_kme(docker, faults, g, values)
            except QNetLabError as exc:
                print(f"AVISO: não foi possível restaurar {g}: {exc}")
        if old:
            t_restore = time.time()
            sampler.mark("restore", params=old)
        if not finished:
            sampler.stop()
            for bp in pings:
                bp.stop()
    back = wait_tunnels_up(lab, probe, RECOVERY_S, SAMPLE_S)
    time.sleep(SAMPLE_S)
    sampler.stop()
    t_end = time.time()
    for bp in pings:
        bp.stop()
    tls = {p.tunnel.name: bp.fetch(wait_s=30) for p, bp in zip(tunnels, pings)}
    evidence.attach(jsonl)

    results: List[dict] = []
    for l in links:
        r = analyze_exhaustion(sampler.samples, l, t_warm, t_scarce, t_restore, t_end,
                               threshold=lab.topo.kme.sync_threshold)
        r["predicted_gen_per_min"] = round(60 * predicted_g[l.label], 3)
        tl = tls.get(l.tunnel)
        if tl is not None:
            r["ping"] = tl.summary(min_lost=5)
            r["replies_while_down"] = _replies_while_down(link_series(sampler.samples, l)["up"], tl)
        results.append(r)
    evidence.record("ratio_target", ratio)
    evidence.record("demand_per_min", {k: round(60 * v, 3) for k, v in demand.items()})
    evidence.record("generators", plan_gen)
    evidence.record("timeline_s", {"warmup": round(t_scarce - t_warm, 1), "scarcity": round(t_restore - t_scarce, 1),
                                   "recovery_wait": back})
    evidence.record("links", results)
    blind = [r["link"] for r in results if r.get("refill_blind")]
    evidence.record("findings", [f"KMS-sim: o gerador de {b} ficou cheio e não repôs enquanto o outro KME esvaziava"
                                 for b in blind])

    problems = []
    for r in results:
        name, g_c = f"{r['link']} ({r['tunnel']})", r["ratio"]
        if r["ppk_violations"]:
            problems.append(f"{name}: {r['ppk_violations']} amostras com túnel estabelecido SEM PPK")
        if r.get("replies_while_down"):
            problems.append(f"{name}: {r['replies_while_down']} respostas de ping com o túnel fora (vazamento?)")
        if g_c is None:
            problems.append(f"{name}: sem taxas mensuráveis (G={r['gen_per_min']}, C={r['cons_per_min']})")
            continue
        if g_c >= HIGH and r["first_down_s"] is not None:
            problems.append(f"{name}: G/C = {g_c} e o túnel caiu em {r['first_down_s']} s")
        if g_c <= LOW:
            pred, obs = r["predicted_empty_s"], r["observed_empty_s"]
            if obs is None:
                problems.append(f"{name}: G/C = {g_c} e o pool não zerou em {r['samples']} amostras (previsto {pred} s)")
            elif pred is not None and abs(obs - pred) > max(EMPTY_TOLERANCE * pred, 3 * SAMPLE_S):
                problems.append(f"{name}: pool zerou em {obs} s, previsto {pred} s (tolerância ±{EMPTY_TOLERANCE:.0%})")
        if r["first_down_s"] is not None and (r["recovered_after_restore_s"] is None
                                              or r["recovered_after_restore_s"] > RECOVERY_LIMIT_S):
            problems.append(f"{name}: não voltou em {RECOVERY_LIMIT_S:.0f} s após restaurar a geração "
                            f"({r['recovered_after_restore_s']})")
    assert not problems, "REDE-01 (G/C alvo {}):\n- ".format(ratio) + "\n- ".join(problems)
