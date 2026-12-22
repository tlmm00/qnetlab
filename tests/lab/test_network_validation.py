"""Rede em laboratório (Fases 4 e 5 do plano de ação; Tabela 25 do TCC).

* REDE-02 (revisada) — KME parado: a verificação se repete até TODOS os CHRs afetados reprovarem (limite 20 min),
  medindo o tempo até a falha de cada túnel e, pela captura, quem iniciou cada rekey. É também a unidade da REDE-10
  (reprodutibilidade): a bateria repete este teste ``--rede10-reps`` vezes, cada uma num laboratório recriado;
* REDE-03 — enlace KMA suspenso com o plano de dados ativo;
* REDE-04 — enlace de dados suspenso com o KMA ativo (registra também se o tráfego desviado sai em claro);
* REDE-05 — canal clássico degradado: perda, atraso e jitter no enlace de dados e, separadamente, no KMA.

Todos são ``campaign`` e ``disruptive``. Exemplo:

    export QNETLAB_TOPOLOGY=topologies/ring4.yaml
    python -m pytest tests/lab/test_network_validation.py -k rede02 -m "campaign and disruptive" -v -rs

Variáveis: ``QNETLAB_REDE02_LIMIT_S`` (1200), ``QNETLAB_REDE03_DURATIONS`` ("120,600"), ``QNETLAB_REDE04_DOWN_S``
(120), ``QNETLAB_REDE05_LOSS`` ("1,5,10"), ``QNETLAB_REDE05_DELAY`` ("5,20,50"), ``QNETLAB_REDE05_JITTER_MS`` (5),
``QNETLAB_REDE05_WINDOW_S`` (300), ``QNETLAB_REDE05_TARGETS`` ("data,kma").

Nota sobre a REDE-03: com a correção C1, ``enc_keys`` reserva a chave no KME par PELO enlace KMA. Sem esse enlace
nenhuma chave nova é entregue (falha fechada); os túneis vivem do cache do RouterOS (``qkd_cache_size`` chaves).
"""
from __future__ import annotations

import time
from typing import Any, Dict, List

import pytest

from campaign import all_tunnel_paths, env_list, env_num, lifetime_s, preflight
from labtools import (affected_by_kme, first_tunnel, kme_of, peer_ppk_states, qkd_counters, require_complete_ping,
                      router_verdict, wait_until)
from qnetlab.capture import summarize
from qnetlab.errors import QNetLabError
from qnetlab.telemetry.ike import ike_messages, pair_exchanges, rekey_summary
from qnetlab.telemetry.kml import KmlProbe, KmlSampler
from qnetlab.telemetry.probes import BackgroundPing

pytestmark = [pytest.mark.campaign, pytest.mark.disruptive]


def _verify_all_ok(lab, timeout=300):
    rep = lab.verify(timeout=timeout)
    return rep.get("_ok"), rep


# ------------------------------------------------------------------------------------------------ REDE-02
@pytest.mark.plan("REDE-02")
def test_rede02_kme_outage_time_to_failure(lab, faults, capture, evidence):
    """Critério (registrado antes), com o KME do 2º site parado:
    * todos os CHRs afetados (os do site e as pontas opostas dos túneis deles) reprovam no ``verify`` em até
      ``QNETLAB_REDE02_LIMIT_S`` (20 min); o tempo até a falha é medido POR CHR (leitura a cada 15 s), com o
      motivo. Mede-se À PARTE o tempo até o TÚNEL cair (peer sem ``established``), porque o ``verify`` reprova já
      pelo critério QKD enquanto o túnel ainda renova com chaves do cache (bateria de 21/12/2026);
    * nenhum CHR afetado fica ``established`` com ``ppk=false``;
    * CHRs NÃO afetados continuam aprovados: uma reprovação só conta se aparecer em DUAS leituras seguidas (estados
      transitórios de renegociação, como ``crypto``/``message-1-sent``, não contam);
    * depois de religar o KME, todos aprovam de novo em <= 30 s após o contêiner subir (+ o 1º ciclo do verify).
    A captura dos enlaces dos túneis afetados diz quem iniciou cada rekey (hipótese do TCC: o túnel só cai quando o
    lado sem chaves precisa iniciar a renegociação)."""
    site = sorted(lab.plan.sites)[1]
    kme = kme_of(lab, site).name
    affected = affected_by_kme(lab, site)
    others = sorted({c.name for c in lab.plan.chrs()} - set(affected))
    limit = env_num("QNETLAB_REDE02_LIMIT_S", 1200)
    ok, rep = _verify_all_ok(lab, 240)
    if not ok:
        pytest.skip(f"inconclusivo: laboratório não aprovado antes da falha ({rep.get('_not_ready')})")
    tunnels = [t for t in lab.plan.tunnels if t.protected and ({t.a, t.b} & set(affected))]
    caps = [(t, capture.start(capture.links.one(t.a, t.b, kind="ring"), label=f"rede02-{t.name}")) for t in tunnels]
    t0 = time.time()
    failed_at: Dict[str, float] = {}
    failed_why: Dict[str, Any] = {}
    tunnel_down_at: Dict[str, float] = {}
    collateral: Dict[str, Any] = {}
    transient: Dict[str, List[Any]] = {}
    strikes: Dict[str, int] = {}
    no_ppk: List[str] = []
    try:
        faults.node(kme, "stop")
        while time.time() - t0 < limit and (set(failed_at) != set(affected) or set(tunnel_down_at) != set(affected)):
            now = lambda: round(time.time() - t0, 1)                      # noqa: E731
            for n in affected:
                if n not in failed_at:
                    v = router_verdict(lab, n)
                    if not v["ok"]:
                        failed_at[n], failed_why[n] = now(), v.get("reasons") or v.get("error")
            for t in tunnels:
                for n in (t.a, t.b):
                    states = peer_ppk_states(lab, n, str(t.remote_addr(n)))
                    if any(st == "established" and str(p).lower() in ("false", "no") for st, p in states):
                        no_ppk.append(n)
                    if n in affected and n not in tunnel_down_at and not any(st == "established" for st, _ in states):
                        tunnel_down_at[n] = now()
            for n in others[:4]:
                v = router_verdict(lab, n)
                if v["ok"]:
                    strikes[n] = 0
                    continue
                strikes[n] = strikes.get(n, 0) + 1
                transient.setdefault(n, []).append([now(), v.get("reasons")])
                if strikes[n] >= 2:
                    collateral.setdefault(n, v.get("reasons"))
            time.sleep(15)
    finally:
        t_fail_end = time.time()
        faults.node(kme, "start")
        pcaps = []
        for t, _ in caps:
            try:
                pcaps.append((t, capture.stop(capture.links.one(t.a, t.b, kind="ring"))))
            except QNetLabError as exc:
                print(f"AVISO: captura de {t.name} não encerrada: {exc}")
    t_up = time.time()
    try:
        wait_until(lambda: all(router_verdict(lab, n)["ok"] for n in affected), timeout=300, interval=5,
                   what="CHRs afetados aprovarem de novo")
        recovery = round(time.time() - t_up, 1)
    except AssertionError:
        recovery = None
    initiators = {}
    for t, p in pcaps:
        ex = pair_exchanges(ike_messages(evidence.attach(p)))
        s = rekey_summary(ex)
        initiators[t.name] = {"by_requester": s["by_requester"], "count": s["count"],
                              "unanswered": s["unanswered"], "request_ts": [round(x - t0, 1) for x in s["request_ts"]]}
    evidence.record("kme", kme)
    evidence.record("affected", affected)
    evidence.record("time_to_failure_s", failed_at)
    evidence.record("failure_reasons", failed_why)
    evidence.record("time_to_tunnel_down_s", tunnel_down_at)
    evidence.record("transient_failures_unaffected", transient)
    evidence.record("window_s", round(t_fail_end - t0, 1))
    evidence.record("collateral_failures", collateral)
    evidence.record("established_without_ppk", sorted(set(no_ppk)))
    evidence.record("recovery_s", recovery)
    evidence.record("rekey_initiators", initiators)
    evidence.record("cache_x_lifetime_s", lab.topo.ipsec.qkd_cache_size * lifetime_s(lab.topo.ipsec.proposal_lifetime))
    assert not no_ppk, f"peer estabelecido sem PPK com o KME parado: {sorted(set(no_ppk))}"
    assert not collateral, f"CHRs não afetados reprovaram: {collateral}"
    missing = sorted(set(affected) - set(failed_at))
    assert not missing, f"CHRs afetados ainda aprovados após {limit:.0f} s: {missing} (falharam: {failed_at})"
    assert recovery is not None and recovery <= 30 + 60, f"recuperação lenta ou ausente: {recovery} s"


# ------------------------------------------------------------------------------------------------ REDE-03
@pytest.mark.plan("REDE-03")
@pytest.mark.parametrize("down_s", env_list("QNETLAB_REDE03_DURATIONS", "120,600", int))
def test_rede03_kma_link_down_with_data_plane_up(lab, faults, evidence, down_s):
    """Critério (registrado antes), com o enlace KMA do par do primeiro túnel suspenso por ``down_s``:
    * enquanto houver chaves no cache dos CHRs, o tráfego NODE<->NODE do túnel não tem interrupção >= 1 s;
    * se houver impacto, ele começa depois de ~ (menor cache no início) x lifetime, ± 1 rekey (falha fechada: o
      túnel NUNCA fica sem PPK);
    * os túneis dos OUTROS pares não são afetados;
    * depois de religar o enlace, o túnel volta a receber chaves e a aprovar no verify em <= 2 x lifetime, sem
      intervenção."""
    t = first_tunnel(lab)
    sa, sb = lab.plan.chr(t.a).site, lab.plan.chr(t.b).site
    life = lifetime_s(lab.topo.ipsec.proposal_lifetime)
    p = next(x for x in all_tunnel_paths(lab) if x.tunnel.name == t.name)
    preflight(lab, p)
    ref = faults.links.one(kme_of(lab, sa).name, kme_of(lab, sb).name, kind="kma")
    probe = KmlProbe(lab)
    sampler = KmlSampler(probe, interval=10, path=lab.ws.root / "logs" / f"kml-rede03-{down_s}.jsonl")
    c0 = qkd_counters(lab, (t.a, t.b))
    bp = BackgroundPing(lab.docker(required=True), p.src, p.dst, 0.05, down_s + 3 * life, f"rede03-{down_s}").start()
    sampler.start()
    t0 = time.time()
    try:
        sampler.mark("kma-down", link=ref.label)
        faults.down(ref)
        time.sleep(down_s)
    finally:
        faults.up(ref)
        sampler.mark("kma-up", link=ref.label)
    t_up = time.time()
    try:
        wait_until(lambda: router_verdict(lab, t.a)["ok"] and router_verdict(lab, t.b)["ok"], timeout=2 * life + 60,
                   interval=5, what="túnel aprovado depois de religar o KMA")
        recovery = round(time.time() - t_up, 1)
    except AssertionError:
        recovery = None
    sampler.stop()
    ping_end = bp.started + down_s + 3 * life
    tl = bp.fetch(wait_s=max(60.0, ping_end - time.time() + 60))   # o ping dura down_s + 3 x lifetime
    caches = [c0[n].get("cache") for n in (t.a, t.b)]
    try:
        min_cache = min(int(str(c).split("/")[0]) for c in caches if c is not None)
    except ValueError:
        min_cache = None
    no_ppk = [s for s in sampler.samples for n, r in s.get("routers", {}).items()
              if n in (t.a, t.b) and r.get("established") and r.get("ppk") is False]
    others = {n: r for n, r in (sampler.samples[-1].get("routers", {}) if sampler.samples else {}).items()
              if n not in (t.a, t.b) and not r.get("established")}
    summary = tl.summary(min_lost=20)
    evidence.record("link", ref.label)
    evidence.record("down_s", down_s)
    evidence.record("ping", summary)
    require_complete_ping(summary, 0.05, down_s + 3 * life, f"{p.src}->{p.dst}")
    evidence.record("cache_at_start", caches)
    evidence.record("predicted_impact_after_s", None if min_cache is None else min_cache * life)
    evidence.record("ping", summary)
    evidence.record("recovery_s", recovery)
    evidence.record("pools", [{"ts": round(s["ts"] - t0, 1), "pools": s.get("pools")} for s in sampler.samples])
    assert not no_ppk, "túnel estabelecido sem PPK durante a queda do KMA"
    assert not others, f"túneis de outros pares fora: {sorted(others)}"
    if min_cache is not None and down_s < min_cache * life - life:
        assert summary.get("longest_outage_s", 0) < 1.0, (
            f"interrupção {summary.get('longest_outage_s')} s antes de esgotar o cache ({min_cache} x {life} s)")
    assert recovery is not None, "o túnel não voltou a aprovar depois de religar o enlace KMA"


# ------------------------------------------------------------------------------------------------ REDE-04
@pytest.mark.plan("REDE-04")
def test_rede04_data_link_down_with_kma_up(lab, faults, capture, evidence):
    """Critério (registrado antes), com o enlace de dados do primeiro túnel suspenso por ``QNETLAB_REDE04_DOWN_S``:
    * os pools do par continuam sendo repostos (o KMA não depende do enlace de dados): o pool do gerador no fim da
      queda é >= 80 % do início, salvo consumo pelo próprio túnel;
    * o OSPF desvia o tráfego entre os NODEs pelo outro lado do anel (ping volta em <= dead interval + 10 s);
    * depois de religar, o túnel volta com PPK em <= 2 x lifetime.
    Achado registrado, não critério: se o tráfego desviado atravessa outro enlace EM CLARO (as políticas IPsec só
    cobrem os pares de sites adjacentes), conta os ICMP em claro numa captura do enlace oposto do anel."""
    t = first_tunnel(lab)
    sa, sb = lab.plan.chr(t.a).site, lab.plan.chr(t.b).site
    life = lifetime_s(lab.topo.ipsec.proposal_lifetime)
    down = env_num("QNETLAB_REDE04_DOWN_S", 120)
    p = next(x for x in all_tunnel_paths(lab) if x.tunnel.name == t.name)
    preflight(lab, p)
    ref = faults.links.one(t.a, t.b, kind="ring")
    detour = next((x for x in lab.plan.tunnels if x.name != t.name and sa in (lab.plan.chr(x.a).site,
                                                                             lab.plan.chr(x.b).site)), None)
    probe = KmlProbe(lab)
    pool0 = probe.pool(kme_of(lab, sa).name).get(kme_of(lab, sb).kme_id, {})
    bp = BackgroundPing(lab.docker(required=True), p.src, p.dst, 0.1, down + 2 * life + 30, "rede04").start()
    time.sleep(3)
    cap_path = None
    try:
        faults.down(ref)
        if detour is not None:
            with capture.capturing(capture.links.one(detour.a, detour.b, kind="ring"), "rede04-detour") as cap:
                time.sleep(down)
            cap_path = cap.path
        else:
            time.sleep(down)
        pool1 = probe.pool(kme_of(lab, sa).name).get(kme_of(lab, sb).kme_id, {})
    finally:
        faults.up(ref)
    t_up = time.time()
    try:
        wait_until(lambda: [s for s in peer_ppk_states(lab, t.a, str(t.b_addr))
                            if s[0] == "established" and str(s[1]).lower() in ("true", "yes")],
                   timeout=2 * life + 60, interval=5, what="túnel de volta com PPK")
        back = round(time.time() - t_up, 1)
    except AssertionError:
        back = None
    ping_end = bp.started + down + 2 * life + 30
    tl = bp.fetch(wait_s=max(60.0, ping_end - time.time() + 60))
    det = summarize(evidence.attach(cap_path)) if cap_path else None
    evidence.record("link", ref.label)
    evidence.record("pool_generator_side", {"before": pool0, "end_of_outage": pool1})
    evidence.record("ping", tl.summary(min_lost=5))
    evidence.record("tunnel_back_s", back)
    evidence.record("detour_capture", det)
    if det and det["ip_protocols"].get("icmp", 0):
        evidence.record("finding", f"{det['ip_protocols']['icmp']} ICMP em claro no enlace {detour.name} durante o "
                                   "desvio: o modelo 'um túnel por par de sites' não protege o caminho alternativo")
    require_complete_ping(tl.summary(min_lost=5), 0.1, down + 2 * life + 30, f"{p.src}->{p.dst}")
    avail0 = pool0.get("synchronized", 0)
    assert pool1.get("synchronized", 0) >= 0.8 * avail0 - lab.topo.ipsec.qkd_cache_size, (
        f"pool do par caiu durante a queda do enlace de dados: {pool0} -> {pool1}")
    dead = env_num("QNETLAB_OSPF_DEAD_S", 40)
    assert tl.longest_outage_s() <= dead + 10, f"o tráfego não foi desviado: interrupção de {tl.longest_outage_s()} s"
    assert back is not None, "o túnel não voltou com PPK depois de religar o enlace"


# ------------------------------------------------------------------------------------------------ REDE-05
def _conditions() -> List[Dict[str, Any]]:
    out = []
    for target in env_list("QNETLAB_REDE05_TARGETS", "data,kma", str):
        for loss in env_list("QNETLAB_REDE05_LOSS", "1,5,10", int):
            out.append(pytest.param(target, {"loss_pct": loss, "compensate_ubridge": True},
                                    id=f"{target}-loss{loss}"))
        for d in env_list("QNETLAB_REDE05_DELAY", "5,20,50", int):
            out.append(pytest.param(target, {"delay_ms": d, "jitter_ms": min(int(env_num("QNETLAB_REDE05_JITTER_MS", 5)), d)},
                                    id=f"{target}-delay{d}"))
    return out


@pytest.mark.plan("REDE-05")
@pytest.mark.parametrize("target, filters", _conditions())
def test_rede05_degraded_classical_channel(lab, faults, capture, evidence, target, filters):
    """Critério (registrado antes), uma condição por vez, por ``QNETLAB_REDE05_WINDOW_S``:
    H1: com perda <= 5 % ou atraso <= 50 ms (no enlace de dados OU no KMA), o túnel termina a janela estabelecido COM
        PPK e todo rekey capturado tem resposta;
    H2 (quantificação, sem limiar): RTT p95/p99 e perda do ping NODE<->NODE, duração do rekey (o rekey inclui a
        reserva da chave no KME par pelo KMA) e nível dos pools.
    A perda é pedida com compensação do ubridge (efetiva = pedida)."""
    t = first_tunnel(lab)
    sa, sb = lab.plan.chr(t.a).site, lab.plan.chr(t.b).site
    window = env_num("QNETLAB_REDE05_WINDOW_S", 300)
    p = next(x for x in all_tunnel_paths(lab) if x.tunnel.name == t.name)
    preflight(lab, p)
    data_ref = faults.links.one(t.a, t.b, kind="ring")
    ref = data_ref if target == "data" else faults.links.one(kme_of(lab, sa).name, kme_of(lab, sb).name, kind="kma")
    probe = KmlProbe(lab)
    before = probe.sample()
    bp = BackgroundPing(lab.docker(required=True), p.src, p.dst, 0.05, window + 5, f"rede05-{target}").start()
    applied = faults.set_link(ref, **filters)
    try:
        pcap = capture.run(capture.links.one(t.a, t.b, kind="ring"), window, label=f"rede05-{target}")
    finally:
        faults.clear(ref)
    after = probe.sample()
    tl = bp.fetch(wait_s=60)
    rk = rekey_summary(pair_exchanges(ike_messages(evidence.attach(pcap))))
    end_state = {n: after["routers"].get(n, {}) for n in (t.a, t.b)}
    evidence.record("target", {"kind": target, "link": ref.label, "filters": applied, "requested": filters})
    evidence.record("ping", tl.summary(min_lost=2))
    evidence.record("rekeys", rk)
    evidence.record("routers_end", end_state)
    evidence.record("pools", {"before": before.get("pools"), "after": after.get("pools")})
    require_complete_ping(tl.summary(min_lost=2), 0.05, window, f"{p.src}->{p.dst}")
    severe = filters.get("loss_pct", 0) > 5 or filters.get("delay_ms", 0) > 50
    if severe:
        return
    down = [n for n, r in end_state.items() if not r.get("established") or r.get("ppk") is False]
    assert not down, f"túnel fora ou sem PPK ao fim da janela com {filters} em {target}: {end_state}"
    assert rk["unanswered"] == 0, f"{rk['unanswered']} rekey(s) sem resposta com {filters} em {target}"
