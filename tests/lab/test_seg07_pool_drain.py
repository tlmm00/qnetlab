"""SEG-07 — esgotamento deliberado do pool por um cliente com credencial legítima de SAE.

Atacante: um laço ``enc_keys`` (número 1 por pedido) **dentro do contêiner do KME** do site da ponta A do túnel, com o
certificado do SAE da ponta A (o mesmo CN do roteador legítimo) e o SAE da ponta B como destino. Dura
``QNETLAB_SEG07_ATTACK_S`` (padrão 300 s), pedindo a cada 0,2 s enquanto há chave e a cada 1 s quando o KME responde
que não há. É o pior caso realista: uma credencial de SAE vazada ou um SAE comprometido.

O que se verifica:

* o KME responde ao pool vazio com o código da ETSI GS QKD 014 (503), nunca com chave repetida ou vazia;
* nenhuma chave entregue ao atacante é entregue **também** a um SAE legítimo. Antes da correção C1 do KMS-sim,
  ``enc_keys`` marcava a chave como usada só no KME que a entregou; o KME par continuava com ela ``synchronized`` e a
  entregava ao roteador da outra ponta num rekey iniciado por lá (achado da campanha de 08/12/2026: 6 de 12). Com a
  C1, ``enc_keys`` reserva a chave no KME par antes de entregá-la, e este teste é a repetição que confirma a correção
  (SEG-02 do TCC). Para que o reúso PUDESSE aparecer, o roteador do lado não atacado precisa iniciar rekeys durante
  o ataque: a evidência registra quantos ``enc_keys`` legítimos houve no KME par na janela;
* o túnel nunca fica estabelecido sem PPK durante o ataque (falha fechada) e volta depois que o ataque para.

    export QNETLAB_TOPOLOGY=topologies/ring4-scarce.yaml     # pool pequeno: o ataque esvazia em segundos
    python -m pytest tests/lab/test_seg07_pool_drain.py -m "campaign and disruptive" -v -rs
"""
from __future__ import annotations

import json
import re
import tempfile
import time
from pathlib import Path

import pytest

from campaign import env_num, paths, preflight, wait_tunnels_up
from qnetlab.telemetry.kml import KmlProbe, KmlSampler, kma_links, link_series
from qnetlab.telemetry.probes import BackgroundPing

ATTACK_S = env_num("QNETLAB_SEG07_ATTACK_S", 300)
RECOVERY_S = env_num("QNETLAB_SEG07_RECOVERY_S", 600)
RECOVERY_LIMIT_S = 180.0
SAMPLE_S = 5.0
WORK = "/tmp/seg07"

DRAIN = r'''
import json, ssl, sys, time, urllib.request, urllib.error
port, slave, seconds, work = sys.argv[1], sys.argv[2], float(sys.argv[3]), sys.argv[4]
ctx = ssl.create_default_context(cafile=f"{work}/ca.crt.pem")
ctx.check_hostname = False                       # 127.0.0.1 não está no SAN do KME; o atacante não se importa
ctx.load_cert_chain(f"{work}/sae.crt.pem", f"{work}/sae.key.pem")
url = f"https://127.0.0.1:{port}/api/v1/keys/{slave}/enc_keys"
end = time.time() + seconds
with open(f"{work}/drain.jsonl", "w") as out:
    while time.time() < end:
        rec = {"ts": round(time.time(), 3)}
        try:
            req = urllib.request.Request(url, data=json.dumps({"number": 1}).encode(),
                                         headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, context=ctx, timeout=10) as r:
                body = json.loads(r.read() or b"{}")
                rec.update(code=r.status, ids=[k.get("key_ID") for k in body.get("keys", [])],
                           empty=[k.get("key_ID") for k in body.get("keys", []) if not k.get("key")])
        except urllib.error.HTTPError as e:
            rec.update(code=e.code, message=(e.read() or b"")[:200].decode(errors="replace"))
        except Exception as e:
            rec.update(code=None, error=str(e)[:200])
        out.write(json.dumps(rec) + "\n"); out.flush()
        time.sleep(0.2 if rec.get("code") == 200 else 1.0)
    out.write(json.dumps({"done": True}) + "\n")
'''

pytestmark = [pytest.mark.campaign, pytest.mark.disruptive, pytest.mark.plan("SEG-07")]


def _deliveries(docker, kme: str) -> list:
    """IDs entregues pelo KME, na ordem do log (linhas 'key delivered to master|slave: <id>')."""
    out = docker.exec(kme, ["sh", "-c", "grep -o 'key delivered to [a-z]*: *[0-9a-fA-F-]*' /var/log/kme.log || true"],
                      timeout=60)
    return [(m.group(1), m.group(2)) for m in re.finditer(r"key delivered to (\w+): *([0-9a-fA-F-]+)", out)]


def test_seg07_drain_by_sae_credential(lab, faults, evidence):
    """Critério (registrado antes da execução):
    1. com o pool vazio o KME responde 503, e nenhuma resposta 200 traz chave vazia;
    2. nenhum key_ID se repete entre as chaves entregues ao atacante;
    3. nenhuma chave entregue ao atacante aparece entregue a um SAE legítimo (log dos dois KMEs do par);
    4. o túnel nunca fica estabelecido sem PPK durante o ataque;
    5. o túnel volta em até 180 s depois que o ataque termina.
    Disponibilidade do túnel durante o ataque: registrada (quantificação)."""
    p = paths(lab).get("tunnel")
    if p is None:
        pytest.skip("topologia sem túnel IPsec")
    preflight(lab, p)
    t = p.tunnel
    a, b = lab.plan.chr(t.a), lab.plan.chr(t.b)
    kme_a, kme_b = lab.plan.sites[a.site].kme.name, lab.plan.sites[b.site].kme.name
    link = next(l for l in kma_links(lab.plan) if l.tunnel == t.name)
    docker = lab.docker(required=True)
    docker.exec(kme_a, ["sh", "-c", f"rm -rf {WORK} && mkdir -p {WORK} && chmod 700 {WORK}"])
    for src, name in ((lab.ca.ca_cert, "ca.crt.pem"), (lab.ca.cert_path(a.sae), "sae.crt.pem"),
                      (lab.ca.key_path(a.sae), "sae.key.pem")):
        docker.cp_to(kme_a, src, f"{WORK}/{name}")
    with tempfile.TemporaryDirectory() as tmp:
        script = Path(tmp) / "drain.py"
        script.write_text(DRAIN, encoding="utf-8")
        docker.cp_to(kme_a, script, f"{WORK}/drain.py")
    before_a, before_b = len(_deliveries(docker, kme_a)), len(_deliveries(docker, kme_b))

    probe = KmlProbe(lab)
    jsonl = lab.ws.logs_dir / f"kml-seg07-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.jsonl"
    sampler = KmlSampler(probe, SAMPLE_S, jsonl).start()
    bp = BackgroundPing(docker, p.src, p.dst, 0.2, ATTACK_S + RECOVERY_S + 60, "seg07").start()
    try:
        time.sleep(2 * SAMPLE_S)
        t0 = time.time()
        sampler.mark("attack-start", kme=kme_a, sae=a.sae, slave=b.sae)
        docker.exec_detached(kme_a, ["python3", f"{WORK}/drain.py", str(lab.topo.containers.kme_api_port), b.sae,
                                     str(ATTACK_S), WORK])
        time.sleep(ATTACK_S + 5)
        limit = time.time() + 60                      # o laço termina sozinho; 60 s de folga para o último pedido
        while "done" not in docker.exec(kme_a, ["sh", "-c", f"tail -1 {WORK}/drain.jsonl 2>/dev/null || true"], timeout=20):
            if time.time() > limit:
                pytest.fail(f"o laço do atacante não terminou (veja {WORK}/drain.jsonl em {kme_a})")
            time.sleep(2)
        t1 = time.time()
        sampler.mark("attack-end")
        back = wait_tunnels_up(lab, probe, RECOVERY_S, SAMPLE_S)
    finally:
        sampler.stop()
        bp.stop()
    tl = bp.fetch(wait_s=30)
    evidence.attach(jsonl)

    recs = [json.loads(x) for x in docker.exec(kme_a, ["cat", f"{WORK}/drain.jsonl"], timeout=60).splitlines() if x.strip()]
    recs = [r for r in recs if "done" not in r]
    codes = {}
    for r in recs:
        codes[str(r.get("code"))] = codes.get(str(r.get("code")), 0) + 1
    drained = [i for r in recs if r.get("code") == 200 for i in r.get("ids", [])]
    empty = [i for r in recs if r.get("code") == 200 for i in r.get("empty", [])]
    msg_503 = sorted({r.get("message", "") for r in recs if r.get("code") == 503})[:3]
    deliv_a, deliv_b = _deliveries(docker, kme_a)[before_a:], _deliveries(docker, kme_b)[before_b:]
    seen_a = {}
    for _, kid in deliv_a:
        seen_a[kid] = seen_a.get(kid, 0) + 1
    drained_set = set(drained)
    reused = sorted({kid for _, kid in deliv_b if kid in drained_set} | {k for k, n in seen_a.items()
                                                                       if k in drained_set and n > 1})
    s = link_series(sampler.samples, link)
    during = [(ts, up) for ts, up in s["up"] if t0 <= ts <= t1]
    ppk_viol = sum(1 for ts, ok in s["ppk_ok"] if t0 <= ts <= t1 and ok is False)
    deliveries_logged = bool(deliv_a or deliv_b)
    evidence.record("attacker", {"kme": kme_a, "sae_credential": a.sae, "slave": b.sae, "seconds": ATTACK_S})
    evidence.record("responses", {"codes": codes, "drained": len(drained), "unique": len(drained_set),
                                  "empty_keys": len(empty), "messages_503": msg_503})
    evidence.record("reuse", {"checked": deliveries_logged, "reused_ids": reused[:20], "reused": len(reused),
                              "deliveries_after_start": {kme_a: len(deliv_a), kme_b: len(deliv_b)}})
    evidence.record("tunnel", {"name": t.name, "up_fraction_during_attack":
                               None if not during else round(sum(1 for _, u in during if u) / len(during), 3),
                               "ppk_violations": ppk_viol, "recovered_after_attack_s": back,
                               "ping": tl.summary(min_lost=5)})
    problems = []
    if "503" not in codes:
        problems.append(f"o KME nunca respondeu 503 (pool vazio) em {ATTACK_S:.0f}s de ataque: códigos {codes}")
    bad = {c: n for c, n in codes.items() if c not in ("200", "503")}
    if bad:
        problems.append(f"respostas fora da ETSI 014 para pool vazio/pedido válido: {bad}")
    if empty:
        problems.append(f"{len(empty)} respostas 200 com chave vazia")
    if len(drained) != len(drained_set):
        problems.append(f"key_ID repetido entre as chaves do atacante ({len(drained)} entregas, {len(drained_set)} únicas)")
    if reused:
        problems.append(f"{len(reused)} chaves entregues ao atacante também foram entregues a um SAE legítimo "
                        f"(reúso; ex.: {reused[:3]})")
    if ppk_viol:
        problems.append(f"{ppk_viol} amostras com o túnel estabelecido sem PPK durante o ataque")
    if back is None or back > RECOVERY_LIMIT_S:
        problems.append(f"o túnel não voltou em {RECOVERY_LIMIT_S:.0f}s após o ataque ({back})")
    if not deliveries_logged:
        print("AVISO: o log do KME não registra 'key delivered': critério 3 inconclusivo")
    assert not problems, "SEG-07:\n- " + "\n- ".join(problems)
