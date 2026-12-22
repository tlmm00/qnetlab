"""Segurança em laboratório (Fase 3 do plano de ação; Tabela 25 do TCC). Cada teste tem controle positivo.

* SEG-02 — material de chave em claro nos enlaces roteador–KME e KME–KME;
* SEG-03 — vazamento em claro depois da queda do túnel (peer IPsec desligado; enlace e OSPF intactos);
* SEG-04 — KME com certificado de outra CA: o CHR recusa e não recebe chave;
* SEG-05 — certificado do KME com SAN sem o IP usado pelo CHR, ou expirado: idem;
* SEG-06 — SAE impostor (certificado válido da mesma CA, CN não autorizado) e SAE de outro site;
* SEG-08 — reúso de chave no ``dec_keys``;
* SEG-11 — rebaixamento: KME devolvendo chave diferente ou indisponível não leva a SA sem PPK.

SEG-04/05/11 trocam certificados ou pools e reiniciam KMEs: são ``disruptive`` (o teardown restaura). Exemplos:

    export QNETLAB_TOPOLOGY=topologies/ring4-control.yaml       # tem o enlace em claro do controle da SEG-03
    python -m pytest tests/lab/test_security_validation.py -k "seg02 or seg06 or seg08" -v -rs
    python -m pytest tests/lab/test_security_validation.py -m disruptive -v -rs

Variável: ``QNETLAB_SEG_WINDOW_REKEYS`` (3: janela de observação em tempos de vida da Child SA).
"""
from __future__ import annotations

import base64
import shutil
import time

import pytest

from campaign import env_num, lifetime_s
from labtools import (ContainerCerts, KmeCertSwap, capture_link, first_tunnel, kill_ipsec, kme_db, kme_keys_since, kme_of, kme_python,
                      kme_url, node_ping, peer_ppk_states, qkd_counters, random_needle, set_peer_disabled, tmpdir,
                      wait_until)
from qnetlab.capture import contains_bytes, summarize
from qnetlab.errors import QNetLabError
from qnetlab.pki import CertificateAuthority, Entity, entities_from_plan
from qnetlab.telemetry.ike import ike_messages, ppk_negotiation


def _sites(lab, t):
    return lab.plan.chr(t.a).site, lab.plan.chr(t.b).site


def _window(lab) -> float:
    return env_num("QNETLAB_SEG_WINDOW_REKEYS", 3) * lifetime_s(lab.topo.ipsec.proposal_lifetime) + 30


def _require_c1(lab, site, peer):
    keys = kme_keys_since(lab, site, peer, 0)
    if keys and "updated_at" not in keys[0]:
        pytest.skip("inconclusivo: o KME do laboratório não tem a correção C1: reconstrua as imagens com o KMS-sim "
                    "corrigido")


# ------------------------------------------------------------------------------------------------ SEG-02
@pytest.mark.plan("SEG-02")
def test_seg02_no_key_material_in_clear(lab, capture, evidence):
    """Critério (registrado antes): durante ``QNETLAB_SEG_WINDOW_REKEYS`` tempos de vida, capturando o acesso
    CHR–KME do site A do primeiro túnel e o enlace KMA A–B, NENHUMA das chaves entregues na janela (base64 nem os
    32 bytes) aparece nas capturas.
    Controle positivo (mesma janela, mesmos arquivos): um marcador aleatório de 32 bytes enviado em claro por UDP do
    KME ao CHR TEM de ser encontrado; senão a busca não serve e o teste é inconclusivo."""
    t = first_tunnel(lab)
    sa, sb = _sites(lab, t)
    _require_c1(lab, sa, sb)
    kme_a, kme_b = kme_of(lab, sa), kme_of(lab, sb)
    access = capture.links.one(kme_a.name, t.a, kind="kme-access")
    kma = capture.links.one(kme_a.name, kme_b.name, kind="kma")
    chr_ip = str(lab.plan.chr(t.a).ifaces["kme"].ip)
    raw_ctl, b64_ctl = random_needle()
    t0 = time.time()
    window = _window(lab)
    # o fluxo de captura do GNS3 nos enlaces de contêiner pode não conectar: cai para tcpdump dentro do KME
    with capture_link(lab, capture, access, "seg02-access", kme_a.name) as ca, \
            capture_link(lab, capture, kma, "seg02-kma", kme_a.name) as ck:
        time.sleep(window / 2)
        if chr_ip:
            kme_python(lab, sa, "import socket,sys;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);"
                                "s.sendto(sys.argv[2].encode()+bytes.fromhex(sys.argv[3]),(sys.argv[1],9))",
                       chr_ip, b64_ctl.decode(), raw_ctl.hex())
        time.sleep(window / 2)
    pa, pk = evidence.attach(ca.path), evidence.attach(ck.path)
    keys = kme_keys_since(lab, sa, sb, t0)
    delivered = [k for k in keys if k["status"] in ("used", "reserved")]
    hits = []
    for k in delivered:
        raw = base64.b64decode(k["key"])
        for f in (pa, pk):
            if contains_bytes(f, k["key"].encode()) or contains_bytes(f, raw):
                hits.append({"key_ID": k["key_ID"], "file": f.name})
    ctl = {f.name: contains_bytes(f, b64_ctl) and contains_bytes(f, raw_ctl) for f in (pa,)}
    evidence.record("links", [access.label, kma.label])
    evidence.record("capture_method", {"access": type(ca).__name__, "kma": type(ck).__name__})
    evidence.record("keys_checked", len(delivered))
    evidence.record("hits", hits)
    evidence.record("positive_control", ctl)
    evidence.record("summary", {"access": summarize(pa), "kma": summarize(pk)})
    if not delivered:
        pytest.skip("inconclusivo: nenhuma chave entregue na janela (os túneis consomem da KML?)")
    if not all(ctl.values()):
        pytest.skip(f"inconclusivo: o controle positivo não foi encontrado na captura do acesso ({ctl})")
    assert not hits, f"material de chave em claro: {hits[:5]}"


# ------------------------------------------------------------------------------------------------ SEG-03
@pytest.mark.disruptive
@pytest.mark.plan("SEG-03")
def test_seg03_no_cleartext_after_tunnel_drop(lab, capture, evidence):
    """Critério (registrado antes): com o peer IPsec ``to-<vizinho>`` desligado nas DUAS pontas do primeiro túnel
    (enlace e OSPF intactos), 20 pings NODE->NODE pelo enlace não produzem nenhum pacote de aplicação em claro
    (``cleartext_data_packets == 0``, nenhum ICMP) e o ping não é respondido (a política ``level=require`` descarta).
    Controle positivo: na mesma topologia, um enlace de ``ipsec.unprotected_links`` mostra o ping em claro (o mesmo
    do SEG-01; pula esta parte se não houver)."""
    t = first_tunnel(lab)
    ref = capture.links.one(t.a, t.b, kind="ring")
    src = lab.plan.sites[lab.plan.chr(t.a).site].node.name
    dst = str(lab.plan.chr(t.b).ifaces["node"].peer_ip)
    changed = {}
    try:
        changed = {t.a: set_peer_disabled(lab, t.a, t.b, True), t.b: set_peer_disabled(lab, t.b, t.a, True)}
        if not all(changed.values()):
            pytest.fail(f"peer to-<vizinho> não encontrado: {changed}")
        kill_ipsec(lab, t.a, t.b)
        wait_until(lambda: not [s for s in peer_ppk_states(lab, t.a, str(t.b_addr)) if s[0] == "established"],
                   timeout=60, interval=3, what="túnel derrubado")
        with capture.capturing(ref, "seg03") as cap:
            try:
                out = node_ping(lab, src, dst, count=20)
            except QNetLabError as exc:                      # ping sem resposta sai com erro: é o esperado
                out = str(exc)
        s = summarize(evidence.attach(cap.path))
    finally:
        for a, b in ((t.a, t.b), (t.b, t.a)):
            try:
                set_peer_disabled(lab, a, b, False)
            except QNetLabError as exc:
                print(f"AVISO: não religuei o peer de {a}: {exc}")
    evidence.record("link", ref.label)
    evidence.record("summary", s)
    evidence.record("ping", out[-400:])
    control = None
    open_ = [x for x in lab.plan.tunnels if not x.protected]
    if open_:
        o = open_[0]
        cref = capture.links.one(o.a, o.b, kind="ring")
        with capture.capturing(cref, "seg03-control") as cc:
            node_ping(lab, lab.plan.sites[lab.plan.chr(o.a).site].node.name,
                      str(lab.plan.chr(o.b).ifaces["node"].peer_ip), count=10)
        control = summarize(evidence.attach(cc.path))
        evidence.record("positive_control", control)
    wait_until(lambda: [x for x in peer_ppk_states(lab, t.a, str(t.b_addr)) if x[0] == "established"],
               timeout=180, interval=5, what=f"túnel {t.name} de volta")
    assert s["cleartext_data_packets"] == 0 and s["ip_protocols"].get("icmp", 0) == 0, \
        f"tráfego de aplicação em claro com o túnel derrubado: {s['ip_protocols']}"
    assert " 0% packet loss" not in out, "o ping foi respondido com o túnel derrubado (por onde passou?)"
    if control is not None:
        assert control["ip_protocols"].get("icmp", 0) > 0, "controle positivo falhou: o enlace em claro não mostrou ICMP"


# ------------------------------------------------------------------------------------- SEG-04 / SEG-05
def _bad_cert(lab, kind: str):
    """Certificado do KME do site A para o caso pedido: outra CA, SAN sem os IPs de acesso, expirado."""
    t = first_tunnel(lab)
    sa = lab.plan.chr(t.a).site
    ent = next(e for e in entities_from_plan(lab.topo, lab.plan) if e.cn == kme_of(lab, sa).kme_id)
    d = tmpdir()
    if kind == "other-ca":
        ca = CertificateAuthority(d, lab.topo.pki)
        ca.issue_all([ent])
    else:
        ca = CertificateAuthority(d, lab.topo.pki)
        # mesma CA do laboratório: copia a raiz para o diretório temporário (a chave fica só aqui, apagada no fim)
        shutil.copy2(lab.ca.ca_cert, ca.ca_cert)
        shutil.copy2(lab.ca.ca_key, ca.ca_key)
        if kind == "wrong-san":
            ca.issue(Entity(cn=ent.cn, ips=("198.51.100.7",), dns=("kme-errado",), server=True))
        elif kind == "wrong-cn":
            # SAN correto, CN diferente do kme-id: é o que o RouterOS confere (CN == kme-id)
            wrong = Entity(cn="kme-intruso", ips=ent.ips, dns=ent.dns, server=True)
            ca.issue(wrong)
            return t, sa, ca.cert_path(wrong.cn), ca.key_path(wrong.cn), d
        else:
            ca.issue(ent, days=-1)
    return t, sa, ca.cert_path(ent.cn), ca.key_path(ent.cn), d


@pytest.mark.disruptive
@pytest.mark.parametrize("kind", [pytest.param("other-ca", marks=pytest.mark.plan("SEG-04")),
                                  pytest.param("wrong-cn", marks=pytest.mark.plan("SEG-05")),
                                  pytest.param("expired", marks=pytest.mark.plan("SEG-05")),
                                  pytest.param("wrong-san", marks=pytest.mark.plan("SEG-05"))])
def test_seg04_05_routers_refuse_a_bad_kme_certificate(lab, faults, evidence, kind):
    """Critério (registrado antes): com o certificado de servidor do KME do site A trocado, durante
    ``QNETLAB_SEG_WINDOW_REKEYS`` tempos de vida os dois CHRs do site A NÃO recebem nenhuma chave
    (``total-keys-received`` não cresce) e nenhum peer deles fica ``established`` com ``ppk=false``. Casos:
    ``other-ca`` (SEG-04); ``wrong-cn`` -- CN diferente do ``kme-id``, SAN correto -- e ``expired`` (SEG-05).
    ``wrong-san`` (CN certo, SAN sem os IPs do KME) é SÓ REGISTRO: o RouterOS 7.22 identifica o KME pelo CN igual ao
    ``kme-id``, não pelo SAN (manual da MikroTik; bateria de 21/12/2026), então aceitar esse certificado é o
    comportamento documentado e não reprova o teste.
    Controle positivo: depois de restaurar o certificado correto, os mesmos CHRs voltam a receber chaves em até 3
    tempos de vida."""
    t, sa, crt, key, d = _bad_cert(lab, kind)
    chrs = [c.name for c in lab.plan.sites[sa].chrs]
    swap = KmeCertSwap(lab, faults, sa)
    life = lifetime_s(lab.topo.ipsec.proposal_lifetime)
    no_ppk = []
    try:
        swap.swap(crt, key)
        c0 = qkd_counters(lab, chrs)
        end = time.time() + _window(lab)
        while time.time() < end:
            for n in chrs:
                tun = next(x for x in lab.plan.tunnels if n in (x.a, x.b))
                for st, ppk in peer_ppk_states(lab, n, str(tun.remote_addr(n))):
                    if st == "established" and str(ppk).lower() in ("false", "no"):
                        no_ppk.append(n)
            time.sleep(10)
        c1 = qkd_counters(lab, chrs)
    finally:
        swap.restore()
        shutil.rmtree(d, ignore_errors=True)
    t_restore = time.time()
    try:
        c2 = wait_until(lambda: (lambda c: c if any(c[n].get("received", 0) > c1[n].get("received", 0) for n in chrs)
                                 else None)(qkd_counters(lab, chrs)), timeout=3 * life + 30, interval=10,
                        what="CHRs voltarem a receber chaves com o certificado correto")
    except AssertionError:
        c2 = None
    evidence.record("case", kind)
    evidence.record("counters", {"swapped": c0, "end_of_window": c1, "after_restore": c2,
                                 "restore_s": None if c2 is None else round(time.time() - t_restore, 1)})
    evidence.record("established_without_ppk", sorted(set(no_ppk)))
    grew = [n for n in chrs if c1[n].get("received", 0) > c0[n].get("received", 0)]
    evidence.record("accepted_by", grew)
    if kind == "wrong-san":
        evidence.record("note", "SAN não é verificado pelo RouterOS (identidade do KME = CN == kme-id): só registro")
    else:
        assert not grew, f"{grew} receberam chave de um KME com certificado {kind}"
    assert not no_ppk, f"peer estabelecido SEM PPK com o KME recusado: {sorted(set(no_ppk))}"
    assert c2 is not None, "controle positivo falhou: com o certificado correto os CHRs não voltaram a receber chaves"


# ------------------------------------------------------------------------------------------------ SEG-06
@pytest.mark.plan("SEG-06")
def test_seg06_impostor_sae_is_refused_by_the_kme(lab, evidence):
    """Critério (registrado antes), chamando a API do KME do site B a partir do contêiner do KME do site A:
    * certificado VÁLIDO da CA do laboratório com CN ``sae-intruso`` -> 401 em status, enc_keys e dec_keys;
    * certificado do SAE do site A (válido, mas não ligado ao KME B) -> 401 em enc_keys;
    Controle positivo: o certificado do SAE legítimo do site B obtém 200 no status."""
    t = first_tunnel(lab)
    sa, sb = _sites(lab, t)
    d = tmpdir()
    ca = CertificateAuthority(d, lab.topo.pki)
    shutil.copy2(lab.ca.ca_cert, ca.ca_cert)
    shutil.copy2(lab.ca.ca_key, ca.ca_key)
    ca.issue(Entity(cn="sae-intruso", ips=("127.0.0.1",)))
    sae_a, sae_b = lab.plan.chr(t.a).sae, lab.plan.chr(t.b).sae
    res = {}
    try:
        with ContainerCerts(lab, kme_of(lab, sa).name) as cc:
            ix = cc.put(ca.cert_path("sae-intruso"), ca.key_path("sae-intruso"))
            ia = cc.put(lab.ca.cert_path(sae_a), lab.ca.key_path(sae_a))
            ib = cc.put(lab.ca.cert_path(sae_b), lab.ca.key_path(sae_b))
            u = lambda p: kme_url(lab, sa, sb, p)                      # noqa: E731
            res["impostor_status"] = cc.call(u(f"/api/v1/keys/{sae_a}/status"), *ix)
            res["impostor_enc"] = cc.call(u(f"/api/v1/keys/{sae_a}/enc_keys"), *ix, body={"number": 1})
            res["impostor_dec"] = cc.call(u(f"/api/v1/keys/{sae_a}/dec_keys"), *ix,
                                          body={"key_IDs": [{"key_ID": "00000000-0000-4000-8000-000000000000"}]})
            res["other_site_enc"] = cc.call(u(f"/api/v1/keys/{sae_b}/enc_keys"), *ia, body={"number": 1})
            res["legit_status"] = cc.call(u(f"/api/v1/keys/{sae_a}/status"), *ib)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    evidence.record("results", {k: v["status"] for k, v in res.items()})
    evidence.record("bodies", {k: v["body"][:200] for k, v in res.items()})
    assert res["legit_status"]["status"] == 200, f"controle positivo falhou (SAE legítimo): {res['legit_status']}"
    refused = {k: res[k]["status"] for k in ("impostor_status", "impostor_enc", "impostor_dec", "other_site_enc")}
    assert all(v == 401 for v in refused.values()), f"o KME não recusou com 401: {refused}"


# ------------------------------------------------------------------------------------------------ SEG-08
@pytest.mark.plan("SEG-08")
def test_seg08_dec_keys_does_not_hand_out_a_used_key_again(lab, evidence):
    """Critério (registrado antes), no KME do site B, com o certificado do SAE legítimo (a ponta B do túnel):
    * ``dec_keys`` de um ``key_ID`` já entregue (``used``) -> 400;
    * ``dec_keys`` de um ``key_ID`` nunca entregue pelo KME par (``synchronized``) -> 400.
    Controle positivo: ``status`` com o mesmo certificado -> 200."""
    t = first_tunnel(lab)
    sa, sb = _sites(lab, t)
    _require_c1(lab, sb, sa)
    sae_a, sae_b = lab.plan.chr(t.a).sae, lab.plan.chr(t.b).sae

    def pick():
        keys = kme_keys_since(lab, sb, sa, 0)
        # uma chave que o KME B entregou por dec_keys ao SEU SAE (slave == sae_b); logo após a subida pode ainda
        # não haver nenhuma (todas as renovações iniciadas por B): espera até 3 tempos de vida
        used = next((k for k in keys if k["status"] == "used" and k.get("slave") == sae_b), None)
        fresh = next((k for k in keys if k["status"] == "synchronized"), None)
        return (used, fresh) if used and fresh else None
    try:
        used, fresh = wait_until(pick, timeout=3 * lifetime_s(lab.topo.ipsec.proposal_lifetime) + 30, interval=10,
                                 what=f"uma chave entregue por dec_keys no KME do site {sb}")
    except AssertionError:
        pytest.skip(f"inconclusivo: nenhuma chave entregue por dec_keys ao {sae_b} no KME do site {sb}")
    res = {}
    with ContainerCerts(lab, kme_of(lab, sa).name) as cc:
        cb = cc.put(lab.ca.cert_path(sae_b), lab.ca.key_path(sae_b))
        u = lambda p: kme_url(lab, sa, sb, p)                          # noqa: E731
        res["status"] = cc.call(u(f"/api/v1/keys/{sae_a}/status"), *cb)
        res["reuse"] = cc.call(u(f"/api/v1/keys/{used['master']}/dec_keys"), *cb,
                               body={"key_IDs": [{"key_ID": used["key_ID"]}]})
        res["never_reserved"] = cc.call(u(f"/api/v1/keys/{sae_a}/dec_keys"), *cb,
                                        body={"key_IDs": [{"key_ID": fresh["key_ID"]}]})
    evidence.record("key_ids", {"used": used["key_ID"], "synchronized": fresh["key_ID"]})
    evidence.record("results", {k: v["status"] for k, v in res.items()})
    assert res["status"]["status"] == 200, f"controle positivo falhou: {res['status']}"
    assert res["reuse"]["status"] == 400, f"chave já usada entregue de novo: {res['reuse']}"
    assert res["never_reserved"]["status"] == 400, f"chave não reservada entregue por dec_keys: {res['never_reserved']}"


# ------------------------------------------------------------------------------------------------ SEG-11
#: troca o material das chaves disponíveis de um enlace (guarda o original em /opt/kme/data/seg11-backup.json)
CORRUPT_POOL = (
    "import base64,json,os,sqlite3,sys\n"
    "c=sqlite3.connect(sys.argv[1]); peer=sys.argv[2]; bk=sys.argv[3]\n"
    "rows=c.execute(\"SELECT key_id,key_data FROM kma_keys WHERE peer_kme_id=? AND status='synchronized'\",(peer,)).fetchall()\n"
    "json.dump(rows,open(bk,'w'))\n"
    "for kid,_ in rows: c.execute('UPDATE kma_keys SET key_data=? WHERE key_id=?',(base64.b64encode(os.urandom(32)).decode(),kid))\n"
    "c.commit(); print(len(rows))\n"
)
RESTORE_POOL = (
    "import json,os,sqlite3,sys\n"
    "c=sqlite3.connect(sys.argv[1]); bk=sys.argv[2]\n"
    "rows=json.load(open(bk)) if os.path.exists(bk) else []\n"
    "for kid,data in rows: c.execute('UPDATE kma_keys SET key_data=? WHERE key_id=?',(data,kid))\n"
    "c.commit(); os.path.exists(bk) and os.remove(bk); print(len(rows))\n"
)


def _drain_window(lab) -> float:
    """Janela que esgota o cache dos CHRs: (cache + 2) x lifetime. Com uma janela menor, o túnel renegocia com chaves
    pré-buscadas ANTES da falha e o teste passa sem exercitar nada (SEG-11 da bateria de 21/12/2026)."""
    return (lab.topo.ipsec.qkd_cache_size + 2) * lifetime_s(lab.topo.ipsec.proposal_lifetime) + 30


def _watch_no_downgrade(lab, t, window):
    seen, no_ppk = [], []
    end = time.time() + window
    while time.time() < end:
        for n in (t.a, t.b):
            for st, ppk in peer_ppk_states(lab, n, str(t.remote_addr(n))):
                seen.append((round(time.time(), 1), n, st, ppk))
                if st == "established" and str(ppk).lower() in ("false", "no"):
                    no_ppk.append(n)
        time.sleep(5)
    return seen, no_ppk


@pytest.mark.disruptive
@pytest.mark.plan("SEG-11")
@pytest.mark.parametrize("case", ["mismatched-key", "kme-down"])
def test_seg11_no_downgrade_to_a_tunnel_without_ppk(lab, faults, capture, evidence, case):
    """Critério (registrado antes): com o KME do site B devolvendo chaves DIFERENTES das do par (``mismatched-key``:
    material dos chaves disponíveis trocado no sqlite) ou PARADO (``kme-down``), e a IKE SA do primeiro túnel
    derrubada (kill-connections), durante (cache + 2) x lifetime -- o cache do RouterOS precisa esvaziar para que
    uma chave do KME alterado/parado seja de fato pedida:
    * nenhum peer das pontas fica ``established`` com ``ppk=false`` (a negociação não cai para a PSK sozinha);
    * nenhum pacote de aplicação em claro no enlace do túnel.
    Controle positivo da detecção: ``test_fid03_use_ppk_is_negotiated`` em ``ring4-ppk-none`` (lá o túnel sobe sem
    PPK). O estado final (túnel de pé ou não) é registrado como quantificação."""
    t = first_tunnel(lab)
    sa, sb = _sites(lab, t)
    kb = kme_of(lab, sb)
    bk = "/opt/kme/data/seg11-backup.json"
    ref = capture.links.one(t.a, t.b, kind="ring")
    src = lab.plan.sites[sa].node.name
    dst = str(lab.plan.chr(t.b).ifaces["node"].peer_ip)
    detail = {}
    try:
        if case == "mismatched-key":
            detail["keys_altered"] = int(kme_python(lab, sb, CORRUPT_POOL, kme_db(lab, sb),
                                                    kme_of(lab, sa).kme_id, bk).strip().splitlines()[-1])
        else:
            faults.node(kb.name, "stop")
        kill_ipsec(lab, t.a, t.b)
        c0 = qkd_counters(lab, (t.a, t.b))
        with capture.capturing(ref, f"seg11-{case}") as cap:
            seen, no_ppk = _watch_no_downgrade(lab, t, _drain_window(lab))
            try:
                node_ping(lab, src, dst, count=10)
            except QNetLabError:
                pass
        c1 = qkd_counters(lab, (t.a, t.b))
        pcap = evidence.attach(cap.path)
    finally:
        if case == "mismatched-key":
            try:
                kme_python(lab, sb, RESTORE_POOL, kme_db(lab, sb), bk)
            except QNetLabError as exc:
                print(f"AVISO: pool do {kb.name} não restaurado: {exc}")
        else:
            faults.node(kb.name, "start")
    s = summarize(pcap)
    evidence.record("case", case)
    evidence.record("detail", detail)
    evidence.record("peer_states", seen[-40:])
    evidence.record("negotiation", ppk_negotiation(ike_messages(pcap)))
    evidence.record("capture", s)
    evidence.record("established_at_end", [x for x in seen[-4:] if x[2] == "established"])
    evidence.record("qkd_counters", {"start": c0, "end": c1})
    cache_end = [str(c1[n].get("cache")) for n in (t.a, t.b)]
    if not any(c in ("0", "None") for c in cache_end):
        pytest.skip(f"inconclusivo: o cache dos CHRs não esvaziou na janela ({cache_end}); a falha não foi exercitada")
    assert not no_ppk, f"peer estabelecido SEM PPK durante o rebaixamento: {sorted(set(no_ppk))}"
    assert s["cleartext_data_packets"] == 0, f"tráfego em claro no enlace do túnel: {s['ip_protocols']}"
