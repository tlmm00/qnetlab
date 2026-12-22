"""KML contra o KME REAL (main.py vendorizado do KMS-sim) em loopback, sem GNS3/Docker.

* o modelo de geração (``kml.generation_rates``/``params_for_rate``) bate com a taxa medida no KME real;
* o ajuste em execução (``RETUNE_SCRIPT`` + reinício) muda a geração e preserva o pool no sqlite;
* SEG-07 offline (SEG-02 na tese): com o pool esvaziado por um cliente com credencial de SAE, o KME responde 503 (ETSI 014), e
  nenhuma chave entregue ao "atacante" no KME1 pode ser entregue pelo KME2 ao SAE da outra ponta. Até a correção C1
  do KMS-sim (reserva no KME par antes de ``enc_keys`` entregar) este era um achado documentado como ``xfail``;
  agora é um teste que precisa passar.
* C2: o gerador decide a reposição pelo MENOR dos dois pools do par (``replenish_decision`` + ``/api/v1/kma/pool``).
"""
import importlib.util
import json
import subprocess
import sys
import time
import urllib.error

import pytest

pytest.importorskip("flask")
yaml = pytest.importorskip("yaml")

from test_e2e_local import KME_MAIN, call, client_ctx, free_port, local_config, start_kme  # noqa: E402

from qnetlab.addressing import build_plan  # noqa: E402
from qnetlab.config import load_topology  # noqa: E402
from qnetlab.containers.kme_config import render_kme_config  # noqa: E402
from qnetlab.pki import CertificateAuthority, entities_from_plan  # noqa: E402
from qnetlab.telemetry.kml import POOL_QUERY, RETUNE_SCRIPT, params_for_rate  # noqa: E402
from qnetlab.workspace import Workspace  # noqa: E402


def _pool(db, peer: str = "kme-sim-2") -> dict:
    out = subprocess.run([sys.executable, "-c", POOL_QUERY, str(db)], capture_output=True, text=True, timeout=20)
    assert out.returncode == 0, out.stderr
    pools = {}
    for peer, status, n in json.loads(out.stdout):
        pools.setdefault(peer, {})[status] = n
    return pools.get(peer, {})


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


def _fill_then_stop_generator(pair, n=10):
    """Enche o pool do par com ``n`` chaves e reinicia o gerador (KME1) com intervalo de 1 h: o pool fica fixo."""
    _retune(pair["cfgs"][1], sync_interval_s=0.5, generation_delay_s=0, sync_threshold=n)
    _retune(pair["cfgs"][2], sync_interval_s=0.5, generation_delay_s=0, sync_threshold=n)
    pair["start"](2)
    pair["start"](1)
    end = time.time() + 30
    while _pool(pair["db1"]).get("synchronized", 0) < n and time.time() < end:
        time.sleep(0.3)
    assert _pool(pair["db1"]).get("synchronized", 0) == n
    pair["stop"](1)
    _retune(pair["cfgs"][1], sync_interval_s=3600)
    pair["start"](1)
    assert _pool(pair["db1"]).get("synchronized") == n                 # o pool sobreviveu ao reinício


@pytest.mark.plan("SEG-07")
def test_seg07_drained_keys_are_not_reused_by_the_peer_kme(pair):
    """Critério (registrado antes): 503 com o pool vazio; 0 chaves do atacante entregues ao SAE legítimo pelo KME par;
    os dois pools do par esvaziam juntos (a chave sai do pool nas duas pontas)."""
    _fill_then_stop_generator(pair)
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
    pool2 = _pool(pair["db1"].with_name("kme-sim-2.db"), peer="kme-sim-1")
    assert pool2.get("synchronized", 0) == 0 and pool2.get("reserved", 0) == 10          # saíram do pool do KME2
    # o SAE legítimo da outra ponta inicia um rekey no SEU KME (KME2): não há chave a entregar (falha fechada)
    try:
        st, body = call(client_ctx(pki, "sae-chr21"), f"https://127.0.0.1:{p2}/api/v1/keys/sae-chr12/enc_keys",
                        {"number": 1})
        got = [k["key_ID"] for k in body["keys"]]
    except urllib.error.HTTPError as e:
        st, got = e.code, []
    assert st == 503
    assert not set(got) & set(drained), "chave conhecida pelo atacante entregue ao SAE legítimo"


def test_keys_leave_both_pools_whichever_side_starts_the_rekey(pair):
    """C1: ``enc_keys`` em qualquer ponta reserva a chave no KME par; os dois pools descem juntos e nenhum
    ``key_ID`` é entregue duas vezes (o mesmo critério da igualdade de chave ponta a ponta)."""
    _fill_then_stop_generator(pair)
    pki, p1, p2 = pair["pki"], pair["ports"][1], pair["ports"][2]
    ids = []
    for i in range(6):                                                # rekeys alternados entre as pontas
        if i % 2 == 0:
            _, b = call(client_ctx(pki, "sae-chr12"), f"https://127.0.0.1:{p1}/api/v1/keys/sae-chr21/enc_keys", {})
            k = b["keys"][0]
            _, d = call(client_ctx(pki, "sae-chr21"), f"https://127.0.0.1:{p2}/api/v1/keys/sae-chr12/dec_keys",
                        {"key_IDs": [{"key_ID": k["key_ID"]}]})
        else:
            _, b = call(client_ctx(pki, "sae-chr21"), f"https://127.0.0.1:{p2}/api/v1/keys/sae-chr12/enc_keys", {})
            k = b["keys"][0]
            _, d = call(client_ctx(pki, "sae-chr12"), f"https://127.0.0.1:{p1}/api/v1/keys/sae-chr21/dec_keys",
                        {"key_IDs": [{"key_ID": k["key_ID"]}]})
        assert d["keys"][0]["key"] == k["key"]
        ids.append(k["key_ID"])
    assert len(set(ids)) == 6
    pool1 = _pool(pair["db1"])
    pool2 = _pool(pair["db1"].with_name("kme-sim-2.db"), peer="kme-sim-1")
    assert pool1.get("synchronized") == pool2.get("synchronized") == 4
    assert pool1.get("used") == pool2.get("used") == 6


def test_pool_endpoint_reports_the_peer_level_and_refuses_saes(pair):
    """``/api/v1/kma/pool`` só responde a KMEs pares (CN do certificado) e informa o pool do enlace de quem pergunta."""
    _fill_then_stop_generator(pair, n=5)
    pki, p2 = pair["pki"], pair["ports"][2]
    st, body = call(client_ctx(pki, "kme-sim-1"), f"https://127.0.0.1:{p2}/api/v1/kma/pool")
    assert st == 200 and body == {"peer_kme_id": "kme-sim-1", "available": 5}
    with pytest.raises(urllib.error.HTTPError) as e:
        call(client_ctx(pki, "sae-chr21"), f"https://127.0.0.1:{p2}/api/v1/kma/pool")
    assert e.value.code == 401


def _kme_module():
    spec = importlib.util.spec_from_file_location("kms_sim_main", KME_MAIN)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("local, peer, threshold, expected", [
    (30, 30, 30, 0),          # os dois cheios
    (30, 19, 30, 10),         # achado REDE-01: gerador cheio, par baixo -> antes não repunha; agora repõe
    (30, 25, 30, 5),
    (10, None, 30, 10),       # par inalcançável: decide pelo pool local (comportamento anterior)
    (29, None, 30, 1),
    (0, 0, 5, 5),
])
def test_c2_replenishment_follows_the_lower_pool(local, peer, threshold, expected):
    assert _kme_module().replenish_decision(local, peer, threshold) == expected
