"""KML contra o KME REAL (main.py vendorizado do KMS-sim) em loopback, sem GNS3/Docker.

* o modelo de geração (``kml.generation_rates``/``params_for_rate``) bate com a taxa medida no KME real;
* o ajuste em execução (``RETUNE_SCRIPT`` + reinício) muda a geração e preserva o pool no sqlite;
* SEG-07 offline: com o pool esvaziado por um cliente com credencial de SAE, o KME responde 503 (ETSI 014), e as
  chaves entregues ao "atacante" no KME1 continuam disponíveis no KME2 para o SAE da outra ponta (reúso). Esse
  achado do simulador fica documentado como ``xfail(strict=True)``: se o KMS-sim for corrigido, o teste passa a
  falhar e avisa que o achado mudou.
"""
import json
import subprocess
import sys
import time
import urllib.error

import pytest

pytest.importorskip("flask")
yaml = pytest.importorskip("yaml")

from test_e2e_local import call, client_ctx, free_port, local_config, start_kme  # noqa: E402

from qnetlab.addressing import build_plan  # noqa: E402
from qnetlab.config import load_topology  # noqa: E402
from qnetlab.containers.kme_config import render_kme_config  # noqa: E402
from qnetlab.pki import CertificateAuthority, entities_from_plan  # noqa: E402
from qnetlab.telemetry.kml import POOL_QUERY, RETUNE_SCRIPT, params_for_rate  # noqa: E402
from qnetlab.workspace import Workspace  # noqa: E402


def _pool(db) -> dict:
    out = subprocess.run([sys.executable, "-c", POOL_QUERY, str(db)], capture_output=True, text=True, timeout=20)
    assert out.returncode == 0, out.stderr
    pools = {}
    for peer, status, n in json.loads(out.stdout):
        pools.setdefault(peer, {})[status] = n
    return pools.get("kme-sim-2", {})


def _retune(cfg, **params):
    subprocess.run([sys.executable, "-c", RETUNE_SCRIPT, str(cfg), json.dumps(params)], check=True,
                   capture_output=True, timeout=20)


@pytest.fixture()
def pair(tmp_path, ring4_path):
    topo = load_topology(ring4_path)
    plan = build_plan(topo)
    pki = tmp_path / "pki"
    CertificateAuthority(pki, topo.pki).issue_all(entities_from_plan(topo, plan))
    ws = Workspace(tmp_path, topo.name).ensure()
    ports = {1: free_port(), 2: free_port()}
    cfgs = {s: local_config(render_kme_config(topo, plan, ws, s), s, p, pki, tmp_path, ports) for s, p in ((1, 2), (2, 1))}
    procs = {}

    def start(site):
        procs[site] = start_kme(cfgs[site], ports[site])

    def stop(site):
        procs[site].terminate()
        procs[site].wait(timeout=10)

    yield {"pki": pki, "ports": ports, "cfgs": cfgs, "db1": tmp_path / "kme-sim-1.db", "start": start, "stop": stop}
    for p in procs.values():
        if p.poll() is None:
            p.terminate()
            p.wait(timeout=10)


def test_generation_rate_model_matches_the_real_kme(pair):
    """Um KME que gera para um só par, com T = d: ~1 chave a cada d segundos (o laboratório usa este regime)."""
    t, d = params_for_rate(2.0, 1)                         # 2 chaves/s -> T = d = 0,5 s
    for s in (1, 2):
        _retune(pair["cfgs"][s], sync_interval_s=t, generation_delay_s=d, sync_threshold=200)
    pair["start"](2)
    pair["start"](1)
    time.sleep(3)                                          # 1ª iteração começa após T
    n0, t0 = _pool(pair["db1"]).get("synchronized", 0), time.time()
    time.sleep(8)
    n1, t1 = _pool(pair["db1"]).get("synchronized", 0), time.time()
    measured = (n1 - n0) / (t1 - t0)
    assert measured == pytest.approx(2.0, rel=0.35), f"medido {measured:.2f} chaves/s, modelo 2,0"


@pytest.mark.xfail(strict=True, reason="achado SEG-07 do KMS-sim: enc_keys marca a chave como usada só no KME que a "
                                       "entregou; o KME par ainda a entrega ao SAE da outra ponta")
def test_seg07_drained_keys_are_not_reused_by_the_peer_kme(pair):
    _retune(pair["cfgs"][1], sync_interval_s=0.5, generation_delay_s=0, sync_threshold=10)
    _retune(pair["cfgs"][2], sync_interval_s=0.5, generation_delay_s=0, sync_threshold=10)
    pair["start"](2)
    pair["start"](1)
    end = time.time() + 30
    while _pool(pair["db1"]).get("synchronized", 0) < 10 and time.time() < end:
        time.sleep(0.3)
    assert _pool(pair["db1"]).get("synchronized", 0) == 10
    # o gerador (KME1) para de gerar: reinicia com intervalo de 1 h (ajuste em execução; o pool fica no sqlite)
    pair["stop"](1)
    _retune(pair["cfgs"][1], sync_interval_s=3600)
    pair["start"](1)
    assert _pool(pair["db1"]).get("synchronized") == 10                # o pool sobreviveu ao reinício
    pki, p1, p2 = pair["pki"], pair["ports"][1], pair["ports"][2]
    attacker = client_ctx(pki, "sae-chr12")                            # credencial do SAE MKT12
    drained, codes = [], []
    for _ in range(15):
        try:
            st, body = call(attacker, f"https://127.0.0.1:{p1}/api/v1/keys/sae-chr21/enc_keys", {"number": 1})
            codes.append(st)
            drained += [k["key_ID"] for k in body["keys"]]
        except urllib.error.HTTPError as e:
            codes.append(e.code)
    assert len(drained) == 10 and len(set(drained)) == 10 and codes[10:] == [503] * 5     # 503 com o pool vazio
    # o SAE legítimo da outra ponta inicia um rekey no SEU KME (KME2), que ainda tem as chaves como 'synchronized'
    st, body = call(client_ctx(pki, "sae-chr21"), f"https://127.0.0.1:{p2}/api/v1/keys/sae-chr12/enc_keys", {"number": 1})
    assert st == 200
    assert body["keys"][0]["key_ID"] not in set(drained), "chave conhecida pelo atacante entregue ao SAE legítimo"
