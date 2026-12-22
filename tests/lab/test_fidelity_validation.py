"""Fidelidade em laboratório (Fase 2 do plano de ação; Tabela 25 do TCC).

* FID-02 — igualdade de chave ponta a ponta durante 1 h (campanha);
* FID-03 — PPK no IKEv2: ``USE_PPK`` no ``IKE_SA_INIT`` da captura + ``ppk=true`` no RouterOS;
* FID-04 — cadência de rekey: intervalo medido x ``proposal_lifetime`` (campanha; uma topologia por tempo de vida);
* FID-07 — convergência do OSPF após a queda e a volta de um enlace do anel (disruptivo).

Os critérios estão nos docstrings, escritos antes da execução. Exemplos:

    export QNETLAB_TOPOLOGY=topologies/ring4.yaml
    python -m pytest tests/lab/test_fidelity_validation.py -k fid03 -v -rs                       # ~2 min
    python -m pytest tests/lab/test_fidelity_validation.py -k fid07 -m disruptive -v -rs          # ~15 min
    python -m pytest tests/lab/test_fidelity_validation.py -k fid02 -m campaign -v -rs            # 1 h
    QNETLAB_TOPOLOGY=topologies/ring4-life30s.yaml python -m pytest tests/lab/test_fidelity_validation.py \\
        -k fid04 -m campaign -v -rs

Variáveis: ``QNETLAB_FID02_WINDOW_S`` (3600), ``QNETLAB_FID04_REKEYS`` (30), ``QNETLAB_FID04_TOL_PCT`` (10: toler.
da cadência sem PPK; ajuste pela FID-00), ``QNETLAB_FID07_REPS`` (10), ``QNETLAB_OSPF_DEAD_S`` (40, padrão do
RouterOS v7 para interfaces sem ``dead-interval``).
"""
from __future__ import annotations

import ipaddress
import statistics
import time

import pytest

from campaign import env_num, lifetime_s
from labtools import (bootstrap_ci, first_tunnel, kill_ipsec, kme_keys_since, ospf_full, peer_ppk_states, qkd_counters,
                      router, wait_until)
from qnetlab.errors import QNetLabError
from qnetlab.telemetry.ike import ike_messages, pair_exchanges, ppk_negotiation, rekey_intervals, rekey_summary


def _sites(lab, t):
    return lab.plan.chr(t.a).site, lab.plan.chr(t.b).site


# ------------------------------------------------------------------------------------------------ FID-02
@pytest.mark.campaign
@pytest.mark.plan("FID-02")
def test_fid02_same_key_material_on_both_kmes(lab, evidence):
    """Critério (registrado antes): em ``QNETLAB_FID02_WINDOW_S`` (padrão 1 h) de operação, para o par de KMEs do
    primeiro túnel: 0 divergências de SHA-256 entre o material de um mesmo ``key_ID`` nas duas pontas; 0 ``key_ID``
    entregues como ``used`` num lado sem estarem ``used`` (ou ``reserved``, em trânsito) no outro; nº de chaves
    recebidas pelos dois CHRs do túnel igual ± 1 (rekey em andamento na leitura). Requer o KME com a correção C1."""
    t = first_tunnel(lab)
    sa, sb = _sites(lab, t)
    window = env_num("QNETLAB_FID02_WINDOW_S", 3600)
    t0 = time.time()
    c0 = qkd_counters(lab, (t.a, t.b))
    time.sleep(window)
    c1 = qkd_counters(lab, (t.a, t.b))
    try:
        # a janela seleciona as chaves ALTERADAS nela; a outra ponta é consultada no pool inteiro, porque uma chave
        # pré-buscada antes de t0 (cache do RouterOS) só é resolvida pelo dec_keys depois de t0 (bateria de 21/12/2026)
        ka_all = {k["key_ID"]: k for k in kme_keys_since(lab, sa, sb, 0)}
        kb_all = {k["key_ID"]: k for k in kme_keys_since(lab, sb, sa, 0)}
        ka = {k: v for k, v in ka_all.items() if float(v.get("updated_at") or 0) >= t0}
        kb = {k: v for k, v in kb_all.items() if float(v.get("updated_at") or 0) >= t0}
    except (QNetLabError, ValueError) as exc:
        pytest.skip(f"inconclusivo: não foi possível ler os pools ({exc})")
    if ka_all and "updated_at" not in next(iter(ka_all.values())):
        pytest.skip("inconclusivo: o KME do laboratório não tem a correção C1 (sem a coluna updated_at): reconstrua as "
                    "imagens com o KMS-sim corrigido ('make images' / 'bench up --recreate')")
    used_a = {k for k, v in ka.items() if v["status"] == "used"}
    used_b = {k for k, v in kb.items() if v["status"] == "used"}
    common = (used_a | used_b) & set(ka_all) & set(kb_all)
    diverge = sorted(k for k in common if ka_all[k]["sha256"] != kb_all[k]["sha256"])
    lone_a = sorted(k for k in used_a if kb_all.get(k, {}).get("status") not in ("used", "reserved"))
    lone_b = sorted(k for k in used_b if ka_all.get(k, {}).get("status") not in ("used", "reserved"))
    rx = {n: (c1[n].get("received", 0) - c0[n].get("received", 0)) for n in (t.a, t.b) if "error" not in c1[n]}
    evidence.record("tunnel", t.name)
    evidence.record("window_s", window)
    evidence.record("keys", {"kme_a_used": len(used_a), "kme_b_used": len(used_b), "compared": len(common),
                             "divergent": diverge, "used_only_a": lone_a, "used_only_b": lone_b,
                             "other_side_status": {k: (ka_all.get(k, {}).get("status"), kb_all.get(k, {}).get("status"))
                                                   for k in lone_a + lone_b}})
    evidence.record("router_keys_received", rx)
    assert used_a or used_b, "nenhuma chave entregue na janela: os túneis estão consumindo da KML?"
    assert not diverge, f"material diferente para o mesmo key_ID: {diverge[:5]}"
    assert not lone_a and not lone_b, f"key_ID entregue só num lado: {lone_a[:3]} / {lone_b[:3]}"
    if len(rx) == 2:
        assert abs(rx[t.a] - rx[t.b]) <= 1, f"chaves recebidas diferentes nas pontas do túnel: {rx}"


# ------------------------------------------------------------------------------------------------ FID-03
@pytest.mark.plan("FID-03")
def test_fid03_use_ppk_is_negotiated(lab, capture, evidence):
    """Critério (registrado antes), conforme ``ipsec.ppk_mode`` da topologia, num IKE_SA_INIT forçado
    (kill-connections) e capturado no enlace do túnel:
    * ``qkd``/``static``: PPK anunciada no pedido E na resposta do IKE_SA_INIT -- ``USE_PPK`` (RFC 8784) ou
      ``USE_PPK_INT`` (RFC 9867, o que o RouterOS 7.22 usa; registrado em ``negotiation.mechanism``) --, IKE_AUTH
      cifrado presente e o peer
      volta ``established`` com ``ppk=true`` em até 120 s; ``qkd``: ``total-keys-received`` cresce;
    * ``none`` (controle negativo: ``ring4-ppk-none``): nenhuma das duas notificações.
    A identidade da PPK vai cifrada e não é visível na captura: o uso da PPK é provado pelo ``ppk=true`` do RouterOS,
    pela notificação no IKE_SA_INIT e (qkd) pelas chaves consumidas da KML."""
    t = first_tunnel(lab)
    mode = lab.topo.ipsec.ppk_mode
    ref = capture.links.one(t.a, t.b, kind="ring")
    c0 = qkd_counters(lab, (t.a, t.b))
    with capture.capturing(ref, "fid03") as cap:
        time.sleep(2)
        kill_ipsec(lab, t.a, t.b)
        try:
            states = wait_until(lambda: [s for s in peer_ppk_states(lab, t.a, str(t.b_addr)) if s[0] == "established"],
                                timeout=120, interval=3, what=f"{t.a} reestabelecer o peer com {t.b}")
        except AssertionError:
            states = peer_ppk_states(lab, t.a, str(t.b_addr))
        time.sleep(5)
    pcap = evidence.attach(cap.path)
    neg = ppk_negotiation(ike_messages(pcap))
    c1 = qkd_counters(lab, (t.a, t.b))
    evidence.record("ppk_mode", mode)
    evidence.record("negotiation", neg)
    evidence.record("peer_after", states)
    evidence.record("qkd_before_after", {"before": c0, "after": c1})
    assert neg["ike_sa_init_requests"] >= 1, "nenhum IKE_SA_INIT na captura: o kill-connections não reiniciou a IKE SA"
    if mode == "none":
        assert neg["use_ppk_in_request"] == 0 and neg["use_ppk_in_response"] == 0, f"PPK anunciada com ppk_mode=none: {neg}"
        return
    assert neg["use_ppk_in_request"] >= 1 and neg["use_ppk_in_response"] >= 1, f"nem USE_PPK nem USE_PPK_INT no IKE_SA_INIT: {neg}"
    assert neg["ike_auth_encrypted"] >= 1, "IKE_AUTH não observado depois do IKE_SA_INIT"
    est = [s for s in states if s[0] == "established"]
    assert est and str(est[0][1]).lower() in ("true", "yes"), f"peer sem ppk=true depois da renegociação: {states}"
    if mode == "qkd":
        grew = [n for n in (t.a, t.b) if c1[n].get("received", 0) > c0[n].get("received", 0)]
        assert grew, f"nenhum CHR recebeu chave nova da KML na renegociação: {c0} -> {c1}"


# ------------------------------------------------------------------------------------------------ FID-04
@pytest.mark.campaign
@pytest.mark.plan("FID-04")
def test_fid04_rekey_cadence(lab, capture, evidence):
    """Critério (registrado antes), na topologia implantada (uma variante por tempo de vida: ring4-life30s, ring4,
    ring4-life5m e as ``-ppk-none`` correspondentes), com >= ``QNETLAB_FID04_REKEYS`` rekeys capturados:
    * sem PPK (``ppk_mode: none``): mediana do intervalo entre rekeys do mesmo iniciador dentro de
      ``QNETLAB_FID04_TOL_PCT`` % do ``proposal_lifetime``;
    * com PPK: antecipação (1 - intervalo/lifetime) medida com IC 95 % por bootstrap; não reprova (quantificação),
      mas falha se algum rekey ficar sem resposta.
    Registra também quem inicia cada rekey (explica a REDE-02 e as colisões da operação longa)."""
    t = first_tunnel(lab)
    life = lifetime_s(lab.topo.ipsec.proposal_lifetime)
    n = int(env_num("QNETLAB_FID04_REKEYS", 30))
    tol = env_num("QNETLAB_FID04_TOL_PCT", 10) / 100
    window = min(n * life + 2 * life, 4 * 3600)
    ref = capture.links.one(t.a, t.b, kind="ring")
    pcap = evidence.attach(capture.run(ref, window, label=f"fid04-{life}s"))
    ex = pair_exchanges(ike_messages(pcap))
    summ = rekey_summary(ex)
    iv = rekey_intervals(ex)
    per_side = [x for k, xs in iv.items() if k != "_tunnel" for x in xs]
    med = statistics.median(per_side) if per_side else None
    ci = bootstrap_ci(per_side)
    antic = None if med is None else round(1 - med / life, 4)
    evidence.record("lifetime_s", life)
    evidence.record("ppk_mode", lab.topo.ipsec.ppk_mode)
    evidence.record("summary", summ)
    evidence.record("intervals", {k: v for k, v in iv.items()})
    evidence.record("median_interval_s", med)
    evidence.record("median_interval_ci95_s", ci)
    evidence.record("anticipation", {"median": antic, "ci95": [round(1 - c / life, 4) for c in reversed(ci)] if ci else []})
    if summ["count"] < max(3, n // 2):
        pytest.skip(f"inconclusivo: só {summ['count']} rekeys na janela de {window} s")
    assert summ["unanswered"] == 0, f"{summ['unanswered']} rekey(s) sem resposta"
    if lab.topo.ipsec.ppk_mode == "none":
        assert abs(med - life) <= tol * life, (f"intervalo mediano {med:.1f} s fora de ±{100 * tol:.0f}% de {life} s "
                                               f"(IC 95 % {ci})")


# ------------------------------------------------------------------------------------------------ FID-07
def _node_route_gateway(lab, chr_name: str, node_ip: str):
    """Gateway da rota ativa do CHR que leva ao endereço do NODE remoto."""
    ip = ipaddress.ip_address(node_ip)
    for r in router(lab, chr_name).get("ip/route") or []:
        try:
            if ip in ipaddress.ip_network(str(r.get("dst-address")), strict=False) and str(r.get("active")) == "true":
                if str(r.get("dst-address")) != "0.0.0.0/0":
                    return str(r.get("gateway") or r.get("immediate-gw"))
        except ValueError:
            continue
    return None


@pytest.mark.disruptive
@pytest.mark.plan("FID-07")
def test_fid07_ospf_convergence(lab, faults, evidence):
    """Critério (registrado antes), em ``QNETLAB_FID07_REPS`` (10) quedas do enlace do anel do primeiro túnel:
    * detecção: o CHR perde a adjacência Full em <= dead interval + 1 s (``QNETLAB_OSPF_DEAD_S``, padrão 40 s);
    * reconvergência: a rota para o NODE do site vizinho troca de gateway (outro lado do anel) em <= dead + 5 s;
    * volta: Full de novo em <= 60 s após religar, em todas as repetições;
    * depois de cada volta, o túnel do enlace reestabelece com ``ppk=true`` (nenhum túnel sem PPK no evento)."""
    t = first_tunnel(lab)
    reps = int(env_num("QNETLAB_FID07_REPS", 10))
    dead = env_num("QNETLAB_OSPF_DEAD_S", 40)
    ref = faults.links.one(t.a, t.b, kind="ring")
    node_ip = str(lab.plan.chr(t.b).ifaces["node"].peer_ip)
    full0 = ospf_full(lab, t.a)
    gw0 = _node_route_gateway(lab, t.a, node_ip)
    if full0 < 2 or gw0 is None:
        pytest.skip(f"inconclusivo: {t.a} com {full0} vizinho(s) Full / sem rota para {node_ip} antes do teste")
    runs = []
    for i in range(reps):
        t0 = time.time()
        faults.down(ref)
        det = conv = back = None
        try:
            while time.time() - t0 < dead + 30:
                now = time.time() - t0
                if det is None and ospf_full(lab, t.a) < full0:
                    det = round(now, 2)
                if conv is None:
                    gw = _node_route_gateway(lab, t.a, node_ip)
                    if gw is not None and gw != gw0:
                        conv = round(now, 2)
                if det is not None and conv is not None:
                    break
                time.sleep(0.5)
        finally:
            t1 = time.time()
            faults.up(ref)
        while time.time() - t1 < 90:
            if ospf_full(lab, t.a) >= full0:
                back = round(time.time() - t1, 2)
                break
            time.sleep(0.5)
        try:
            states = wait_until(lambda: [s for s in peer_ppk_states(lab, t.a, str(t.b_addr)) if s[0] == "established"],
                                timeout=180, interval=5, what=f"túnel {t.name} de volta")
        except AssertionError:
            states = peer_ppk_states(lab, t.a, str(t.b_addr))
        runs.append({"rep": i + 1, "detect_s": det, "reroute_s": conv, "full_again_s": back,
                     "tunnel_after": states})
        time.sleep(15)
    evidence.record("link", ref.label)
    evidence.record("dead_interval_s", dead)
    evidence.record("runs", runs)
    for k in ("detect_s", "reroute_s", "full_again_s"):
        xs = [r[k] for r in runs if r[k] is not None]
        evidence.record(f"{k}_median", statistics.median(xs) if xs else None)
        evidence.record(f"{k}_ci95", bootstrap_ci(xs))
    bad_det = [r for r in runs if r["detect_s"] is None or r["detect_s"] > dead + 1]
    bad_conv = [r for r in runs if r["reroute_s"] is None or r["reroute_s"] > dead + 5]
    bad_back = [r for r in runs if r["full_again_s"] is None or r["full_again_s"] > 60]
    no_ppk = [r for r in runs if not any(s[0] == "established" and str(s[1]).lower() in ("true", "yes")
                                         for s in r["tunnel_after"])]
    assert not bad_det, f"detecção acima de {dead + 1} s: {bad_det}"
    assert not bad_conv, f"rota não trocou em {dead + 5} s: {bad_conv}"
    assert not bad_back, f"adjacência não voltou a Full em 60 s: {bad_back}"
    assert not no_ppk, f"túnel não voltou com PPK: {no_ppk}"
