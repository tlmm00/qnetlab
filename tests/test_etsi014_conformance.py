"""FID-01, SEG-06 e SEG-08 offline: o KME REAL (main.py vendorizado do KMS-sim) contra a ETSI GS QKD 014 V1.1.1.

Dois KMEs em loopback com mTLS e os ``kme_config.yaml`` gerados pelo QNetLab (só caminhos/portas ajustados).

* FID-01 (conformidade da API): campos e tipos de ``status``; ``enc_keys`` por GET e POST; ``key_ID`` UUID; chave em
  base64 com ``size``/8 bytes; códigos 400 (pedido inválido), 401 (SAE não autorizado) e 503 (sem chaves);
  ``dec_keys`` por GET e POST.
* SEG-06 (SAE impostor): certificado VÁLIDO da mesma CA, mas CN fora de ``connected_saes`` -> 401, nenhuma chave.
* SEG-08 (reúso no ``dec_keys``): a segunda entrega do mesmo ``key_ID`` é negada, inclusive a outro SAE.

Critério (registrado antes da execução): 100% dos casos conformes. Um desvio deliberado do simulador fica como
``xfail(strict=True)`` com a classificação no ``reason`` (limitação aceita), para que a tabela de aderência o cite.
"""
import base64
import ssl
import time
import urllib.error
import uuid

import pytest

pytest.importorskip("flask")
pytest.importorskip("yaml")

from test_e2e_local import call, client_ctx, free_port, local_config, start_kme  # noqa: E402

from qnetlab.addressing import build_plan  # noqa: E402
from qnetlab.config import load_topology  # noqa: E402
from qnetlab.containers.kme_config import render_kme_config  # noqa: E402
from qnetlab.pki import CertificateAuthority, Entity, entities_from_plan  # noqa: E402
from qnetlab.workspace import Workspace  # noqa: E402

pytestmark = pytest.mark.plan("FID-01")

STATUS_FIELDS = {
    "source_KME_ID": str, "target_KME_ID": str, "master_SAE_ID": str, "slave_SAE_ID": str, "key_size": int,
    "stored_key_count": int, "max_key_count": int, "max_key_per_request": int, "max_key_size": int,
    "min_key_size": int, "max_SAE_ID_count": int,
}


@pytest.fixture(scope="module")
def kmes(tmp_path_factory, ring4_path):
    topo = load_topology(ring4_path)
    plan = build_plan(topo)
    work = tmp_path_factory.mktemp("etsi014")
    pki = work / "pki"
    ca = CertificateAuthority(pki, topo.pki)
    ca.issue_all(entities_from_plan(topo, plan))
    ca.issue(Entity(cn="sae-intruso", ips=("127.0.0.1",)))       # mesma CA, CN não autorizado
    ws = Workspace(work, topo.name).ensure()
    ports = {1: free_port(), 2: free_port()}
    procs = []
    try:
        for site, peer in ((1, 2), (2, 1)):
            cfg = local_config(render_kme_config(topo, plan, ws, site), site, peer, pki, work, ports)
            procs.append(start_kme(cfg, ports[site]))
        u1 = f"https://127.0.0.1:{ports[1]}/api/v1/keys"
        u2 = f"https://127.0.0.1:{ports[2]}/api/v1/keys"
        m, s = client_ctx(pki, "sae-chr12"), client_ctx(pki, "sae-chr21")
        end = time.time() + 40
        while call(m, f"{u1}/sae-chr21/status")[1]["stored_key_count"] < 20 and time.time() < end:
            time.sleep(0.5)
        yield {"pki": pki, "u1": u1, "u2": u2, "m": m, "s": s, "x": client_ctx(pki, "sae-intruso"), "work": work}
    finally:
        for p in procs:
            p.terminate()
            p.wait(timeout=10)


def _err(ctx, url, body=None) -> int:
    with pytest.raises(urllib.error.HTTPError) as e:
        call(ctx, url, body)
    return e.value.code


def _get(ctx, url):
    """GET com query string (enc_keys/dec_keys na forma simples)."""
    return call(ctx, url)


# ---------------------------------------------------------------- FID-01: status
def test_status_has_every_field_with_the_right_type(kmes):
    st, body = call(kmes["m"], f"{kmes['u1']}/sae-chr21/status")
    assert st == 200
    for field, typ in STATUS_FIELDS.items():
        assert isinstance(body.get(field), typ), field
    assert body["min_key_size"] <= body["key_size"] <= body["max_key_size"]
    assert body["key_size"] % 8 == 0 and body["stored_key_count"] <= body["max_key_count"]


def test_status_of_an_unknown_slave_reports_no_keys(kmes):
    _, body = call(kmes["m"], f"{kmes['u1']}/sae-desconhecido/status")
    assert body["stored_key_count"] == 0


# ---------------------------------------------------------------- FID-01: enc_keys / dec_keys
def _check_keys(body, number, size_bits):
    keys = body["keys"]
    assert isinstance(keys, list) and len(keys) == number
    for k in keys:
        assert str(uuid.UUID(k["key_ID"])) == k["key_ID"].lower()
        assert len(base64.b64decode(k["key"], validate=True)) == size_bits // 8


def test_enc_keys_post_and_dec_keys_post_return_the_same_material(kmes):
    st, enc = call(kmes["m"], f"{kmes['u1']}/sae-chr21/enc_keys", {"number": 2, "size": 256})
    assert st == 200
    _check_keys(enc, 2, 256)
    ids = [{"key_ID": k["key_ID"]} for k in enc["keys"]]
    st, dec = call(kmes["s"], f"{kmes['u2']}/sae-chr12/dec_keys", {"key_IDs": ids})
    assert st == 200
    assert {k["key_ID"]: k["key"] for k in dec["keys"]} == {k["key_ID"]: k["key"] for k in enc["keys"]}


def test_enc_keys_get_and_dec_keys_get_forms(kmes):
    st, enc = _get(kmes["m"], f"{kmes['u1']}/sae-chr21/enc_keys?number=1&size=256")
    assert st == 200
    _check_keys(enc, 1, 256)
    kid = enc["keys"][0]["key_ID"]
    st, dec = _get(kmes["s"], f"{kmes['u2']}/sae-chr12/dec_keys?key_ID={kid}")
    assert st == 200 and dec["keys"][0]["key"] == enc["keys"][0]["key"]


def test_default_request_is_one_key_of_default_size(kmes):
    _, enc = call(kmes["m"], f"{kmes['u1']}/sae-chr21/enc_keys", {})
    _check_keys(enc, 1, 256)


@pytest.mark.parametrize("body", [
    {"number": 0}, {"number": 129}, {"size": 260}, {"size": 512},
    {"extension_mandatory": [{"abc_route_type": "direct"}]},
])
def test_enc_keys_rejects_invalid_requests_with_400(kmes, body):
    assert _err(kmes["m"], f"{kmes['u1']}/sae-chr21/enc_keys", body) == 400


def test_enc_keys_to_an_unknown_slave_is_400(kmes):
    assert _err(kmes["m"], f"{kmes['u1']}/sae-desconhecido/enc_keys", {}) == 400


def test_dec_keys_of_an_unknown_key_is_400(kmes):
    assert _err(kmes["s"], f"{kmes['u2']}/sae-chr12/dec_keys", {"key_IDs": [{"key_ID": str(uuid.uuid4())}]}) == 400
    assert _err(kmes["s"], f"{kmes['u2']}/sae-chr12/dec_keys", {"key_IDs": []}) == 400


def test_responses_are_json(kmes):
    import urllib.request
    req = urllib.request.Request(f"{kmes['u1']}/sae-chr21/status")
    with urllib.request.urlopen(req, context=kmes["m"], timeout=5) as r:
        assert r.headers.get_content_type() == "application/json"


@pytest.mark.xfail(strict=True, reason="limitação aceita do simulador: size <= 128 é tratado como bytes "
                                       "(compatibilidade com o RouterOS, que pede key-size=32); a ETSI 014 diz bits")
def test_size_is_always_in_bits(kmes):
    """Um SAE que peça 128 bits deveria receber 16 bytes; o simulador entende 128 bytes e responde 400."""
    st, enc = call(kmes["m"], f"{kmes['u1']}/sae-chr21/enc_keys", {"size": 128})
    _check_keys(enc, 1, 128)


# ---------------------------------------------------------------- SEG-06: SAE impostor
@pytest.mark.plan("SEG-06")
@pytest.mark.parametrize("path, body", [
    ("{u1}/sae-chr21/status", None),
    ("{u1}/sae-chr21/enc_keys", {"number": 1}),
    ("{u2}/sae-chr12/dec_keys", {"key_IDs": [{"key_ID": "00000000-0000-4000-8000-000000000000"}]}),
])
def test_seg06_impostor_with_a_valid_certificate_is_refused(kmes, path, body):
    """Critério: 401 em status, enc_keys e dec_keys para um certificado da mesma CA com CN fora de connected_saes."""
    assert _err(kmes["x"], path.format(**kmes), body) == 401


@pytest.mark.plan("SEG-06")
def test_seg06_a_sae_of_another_site_cannot_use_this_kme(kmes):
    """O SAE do KME2 (sae-chr21) não pode pedir chaves ao KME1 em nome do sítio 1."""
    assert _err(kmes["s"], f"{kmes['u1']}/sae-chr12/enc_keys", {}) == 401


@pytest.mark.plan("SEG-06")
def test_seg06_saes_cannot_call_the_kma_endpoints(kmes):
    u = kmes["u2"].replace("/api/v1/keys", "/api/v1/kma")
    assert _err(kmes["m"], f"{u}/reserve", {"key_ID": str(uuid.uuid4()), "master_SAE_ID": "a",
                                           "slave_SAE_ID": "b"}) == 401
    assert _err(kmes["m"], f"{u}/sync", {"qkd_key_id": "x", "peer_kme_id": "kme-sim-1", "counter": 1,
                                        "hash_value": "0"}) == 401


def test_no_client_certificate_is_refused(kmes):
    bare = ssl.create_default_context(cafile=str(kmes["pki"] / "ca.crt.pem"))
    with pytest.raises((ssl.SSLError, urllib.error.URLError, ConnectionError)):
        call(bare, f"{kmes['u1']}/sae-chr21/status")


# ---------------------------------------------------------------- SEG-08: reúso no dec_keys
@pytest.mark.plan("SEG-08")
def test_seg08_dec_keys_delivers_each_key_once(kmes):
    """Critério: a segunda chamada de dec_keys com o mesmo key_ID é negada (400)."""
    _, enc = call(kmes["m"], f"{kmes['u1']}/sae-chr21/enc_keys", {})
    ids = {"key_IDs": [{"key_ID": enc["keys"][0]["key_ID"]}]}
    assert call(kmes["s"], f"{kmes['u2']}/sae-chr12/dec_keys", ids)[0] == 200
    assert _err(kmes["s"], f"{kmes['u2']}/sae-chr12/dec_keys", ids) == 400


@pytest.mark.plan("SEG-08")
def test_seg08_dec_keys_only_serves_the_slave_named_by_the_master(kmes):
    """Uma chave reservada para sae-chr21 não sai do KME2 para o outro SAE do mesmo sítio (sae-chr22)."""
    _, enc = call(kmes["m"], f"{kmes['u1']}/sae-chr21/enc_keys", {})
    ids = {"key_IDs": [{"key_ID": enc["keys"][0]["key_ID"]}]}
    other = client_ctx(kmes["pki"], "sae-chr22")
    assert _err(other, f"{kmes['u2']}/sae-chr12/dec_keys", ids) == 400
    assert call(kmes["s"], f"{kmes['u2']}/sae-chr12/dec_keys", ids)[0] == 200     # o destino certo ainda recebe


@pytest.mark.plan("SEG-08")
def test_seg08_a_key_never_handed_out_cannot_be_pulled_by_dec_keys(kmes):
    """Um key_ID que o KME par não reservou (ainda 'synchronized') não é entregue por dec_keys: sem isso, quem
    soubesse um key_ID tiraria a chave do pool sem passar por enc_keys."""
    _, enc = call(kmes["m"], f"{kmes['u1']}/sae-chr21/enc_keys", {})
    kid = enc["keys"][0]["key_ID"]
    # o mestre não pode resolver a própria chave como escravo no KME1 (lá ela está 'used', não 'reserved')
    assert _err(kmes["m"], f"{kmes['u1']}/sae-chr21/dec_keys", {"key_IDs": [{"key_ID": kid}]}) == 400


# ---------------------------------------------------------------- scripts que os testes de laboratório rodam nos contêineres
def _lab_scripts():
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location("labtools_for_offline",
                                                  Path(__file__).parent / "lab" / "labtools.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_lab_scripts_keys_since_and_mtls_call_work_against_the_real_kme(kmes):
    """``KEYS_SINCE`` (sqlite do KME) e ``MTLS_CALL`` (cliente mTLS) rodam DENTRO dos contêineres no laboratório; aqui
    rodam contra os KMEs reais em loopback, para que um erro neles não apareça só com o GNS3 no ar."""
    import json
    import subprocess
    import sys
    lt = _lab_scripts()
    t0 = time.time() - 1
    _, enc = call(kmes["m"], f"{kmes['u1']}/sae-chr21/enc_keys", {})
    kid = enc["keys"][0]["key_ID"]
    pki = kmes["pki"]
    out = subprocess.run([sys.executable, "-c", lt.MTLS_CALL, f"{kmes['u2']}/sae-chr12/dec_keys",
                          str(pki / "sae-chr21.crt.pem"), str(pki / "sae-chr21.key.pem"), str(pki / "ca.crt.pem"),
                          json.dumps({"key_IDs": [{"key_ID": kid}]})], capture_output=True, text=True, timeout=30)
    res = json.loads(out.stdout.strip().splitlines()[-1])
    assert res["status"] == 200 and json.loads(res["body"])["keys"][0]["key"] == enc["keys"][0]["key"]
    out = subprocess.run([sys.executable, "-c", lt.KEYS_SINCE, str(kmes["work"] / "kme-sim-2.db"), "kme-sim-1", str(t0)],
                         capture_output=True, text=True, timeout=30)
    keys = {k["key_ID"]: k for k in json.loads(out.stdout.strip().splitlines()[-1])}
    assert keys[kid]["status"] == "used" and keys[kid]["slave"] == "sae-chr21" and keys[kid]["master"] == "sae-chr12"
    assert isinstance(keys[kid]["updated_at"], float) and keys[kid]["updated_at"] >= t0   # coluna TEXT no sqlite
    # o filtro por horário separa antes/depois (comparação numérica, não de texto)
    out_late = subprocess.run([sys.executable, "-c", lt.KEYS_SINCE, str(kmes["work"] / "kme-sim-2.db"), "kme-sim-1",
                               str(time.time() + 3600)], capture_output=True, text=True, timeout=30)
    assert json.loads(out_late.stdout.strip().splitlines()[-1]) == []
    out = subprocess.run([sys.executable, "-c", lt.MTLS_CALL, f"{kmes['u2']}/sae-chr12/dec_keys",
                          str(pki / "sae-chr21.crt.pem"), str(pki / "sae-chr21.key.pem"), str(pki / "ca.crt.pem"),
                          json.dumps({"key_IDs": [{"key_ID": kid}]})], capture_output=True, text=True, timeout=30)
    assert json.loads(out.stdout.strip().splitlines()[-1])["status"] == 400          # SEG-08 pelo mesmo caminho


def test_lab_bootstrap_ci_is_reproducible():
    lt = _lab_scripts()
    xs = [54.0, 53.5, 54.2, 53.9, 54.1, 53.7]
    a, b = lt.bootstrap_ci(xs), lt.bootstrap_ci(xs)
    assert a == b and a[0] <= 53.95 <= a[1]


def test_lab_seg11_corrupt_and_restore_pool_scripts(kmes, tmp_path):
    """Os scripts da SEG-11 trocam o material das chaves disponíveis e o devolvem intacto."""
    import importlib.util
    import json
    import sqlite3
    import subprocess
    import sys
    from pathlib import Path
    spec = importlib.util.spec_from_file_location("seg_lab", Path(__file__).parent / "lab" / "test_security_validation.py")
    sys.path.insert(0, str(Path(__file__).parent / "lab"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    db = kmes["work"] / "kme-sim-2.db"
    snap = lambda: dict(sqlite3.connect(db).execute(                                   # noqa: E731
        "SELECT key_id,key_data FROM kma_keys WHERE peer_kme_id='kme-sim-1' AND status='synchronized'").fetchall())
    before = snap()
    bk = tmp_path / "bk.json"
    n = int(subprocess.run([sys.executable, "-c", mod.CORRUPT_POOL, str(db), "kme-sim-1", str(bk)],
                           capture_output=True, text=True, timeout=30, check=True).stdout.split()[-1])
    mid = snap()
    assert n >= 1 and all(mid[k] != before[k] for k in before if k in mid)
    subprocess.run([sys.executable, "-c", mod.RESTORE_POOL, str(db), str(bk)], check=True, timeout=30,
                   capture_output=True)
    after = snap()
    assert {k: after[k] for k in before if k in after} == {k: before[k] for k in before if k in after}
    assert not bk.exists()
