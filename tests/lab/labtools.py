"""Utilitários dos testes de laboratório."""
from __future__ import annotations

import sys
import time
from typing import Any, Callable, Optional

from qnetlab.dataplane.routeros import RouterOsClient
from qnetlab.errors import QNetLabError


def wait_until(predicate: Callable[[], Any], timeout: float, interval: float = 3.0, what: str = "condição") -> Any:
    """Repete ``predicate`` até devolver algo verdadeiro; devolve esse valor. Estoura com mensagem clara."""
    deadline = time.time() + timeout
    last: Optional[BaseException] = None
    while True:
        try:
            val = predicate()
            if val:
                return val
        except (QNetLabError, OSError) as exc:          # roteador reiniciando, contêiner subindo, REST ainda indisponível ...
            last = exc
        if time.time() >= deadline:
            raise AssertionError(f"Tempo esgotado ({timeout:.0f}s) esperando: {what}" + (f" [último erro: {last}]" if last else ""))
        time.sleep(interval)


def router(lab, name: str) -> RouterOsClient:
    c = lab.plan.chr(name)
    if c.mgmt_ip is None:
        raise AssertionError(f"{name} não tem IP de gerenciamento (addressing.mgmt_attach)")
    return RouterOsClient(str(c.mgmt_ip), lab.topo.router.admin_user, lab.topo.router.admin_password)


def ospf_full(lab, name: str) -> int:
    return sum(1 for n in router(lab, name).ospf_neighbors() if str(n.get("state", "")).lower() == "full")


def node_ping(lab, node: str, dst: str, count: int = 10) -> str:
    """ping a partir do NODE (docker exec); o tráfego NODE<->NODE é o que casa com as políticas IPsec."""
    return lab.docker(required=True).exec(node, ["ping", "-c", str(count), "-W", "2", "-i", "0.5", dst], timeout=60 + count)


# ------------------------------------------------------------------------- validação (plano de ação, Fases 2 a 5)
import base64 as _b64
import json as _json
import secrets as _secrets
import tempfile as _tempfile
from pathlib import Path as _Path
from typing import Dict, Iterable, List, Sequence, Tuple


def router_verdict(lab, name: str) -> Dict[str, Any]:
    """Os quatro critérios do ``verify`` (OSPF, peer com PPK, SA nos dois sentidos, QKD) para UM CHR, sem esperar:
    é a leitura instantânea que a REDE-02 revisada repete até o CHR reprovar."""
    from qnetlab.dataplane.verify import evaluate, expectation_for
    dp = lab._dp()
    exp = expectation_for(lab.topo, lab.plan, name)
    try:
        snap = dp._snapshot(dp._client(name), exp)
    except QNetLabError as exc:
        return {"ok": False, "error": str(exc)[:200]}
    v = evaluate(exp, snap)
    return {"ok": v.ok, "checks": v.checks, "reasons": v.reasons}


def affected_by_kme(lab, site: int) -> List[str]:
    """CHRs que dependem do KME do site: os dois do site e as pontas opostas dos túneis deles."""
    site_chrs = {c.name for c in lab.plan.sites[site].chrs}
    out = set(site_chrs)
    for t in lab.plan.tunnels:
        if t.protected and ({t.a, t.b} & site_chrs):
            out |= {t.a, t.b}
    return sorted(out)


def first_tunnel(lab):
    t = next((t for t in lab.plan.tunnels if t.protected), None)
    if t is None:
        import pytest
        pytest.skip("topologia sem túnel IPsec protegido")
    return t


def kme_of(lab, site: int):
    return lab.plan.sites[site].kme


def kme_db(lab, site: int) -> str:
    return f"/opt/kme/data/{kme_of(lab, site).kme_id.lower()}.db"


def kme_python(lab, site: int, code: str, *args: str, timeout: int = 60) -> str:
    """Roda um trecho Python dentro do contêiner do KME do site (o KME tem python3, sqlite3, yaml e urllib)."""
    return lab.docker(required=True).exec(kme_of(lab, site).name, ["python3", "-c", code, *args], timeout=timeout)


#: consulta ao sqlite do KME: chaves de um enlace (peer) alteradas a partir de ``since`` (epoch), com o hash do material.
#: ``updated_at`` foi criada pela migração da C1 como TEXT: o sqlite devolve texto, então a consulta converte (CAST no
#: filtro, float na saída). Sem isso a FID-02 de 22/12/2026 quebrou ao comparar str com float.
KEYS_SINCE = (
    "import hashlib,json,sqlite3,sys\n"
    "c=sqlite3.connect(sys.argv[1]); peer=sys.argv[2]; since=float(sys.argv[3])\n"
    "cols={r[1] for r in c.execute('PRAGMA table_info(kma_keys)')}\n"
    "q='SELECT key_id,status,key_data' + (',master_sae_id,slave_sae_id,updated_at' if 'updated_at' in cols else '')"
    " + ' FROM kma_keys WHERE peer_kme_id=?' + (' AND CAST(updated_at AS REAL)>=?' if 'updated_at' in cols else '')\n"
    "rows=c.execute(q,(peer,since) if 'updated_at' in cols else (peer,)).fetchall()\n"
    "out=[]\n"
    "for r in rows:\n"
    "    d={'key_ID':r[0],'status':r[1],'sha256':hashlib.sha256(r[2].encode()).hexdigest(),'key':r[2]}\n"
    "    if len(r)>3: d.update(master=r[3],slave=r[4],updated_at=float(r[5]) if r[5] is not None else None)\n"
    "    out.append(d)\n"
    "print(json.dumps(out))\n"
)


def kme_keys_since(lab, site: int, peer_site: int, since: float) -> List[Dict[str, Any]]:
    """Chaves do enlace site<->peer_site no KME do site, alteradas desde ``since`` (requer o KME com C1/C2)."""
    out = kme_python(lab, site, KEYS_SINCE, kme_db(lab, site), kme_of(lab, peer_site).kme_id, str(since))
    return _json.loads(out.strip().splitlines()[-1] or "[]")


#: cliente mTLS mínimo para rodar DENTRO de um contêiner (url, cert, key, ca, json do corpo ou "")
MTLS_CALL = (
    "import json,ssl,sys,urllib.request,urllib.error\n"
    "url,cert,key,ca,body=sys.argv[1:6]\n"
    "ctx=ssl.create_default_context(cafile=ca); ctx.check_hostname=False; ctx.load_cert_chain(cert,key)\n"
    "data=body.encode() if body else None\n"
    "req=urllib.request.Request(url,data=data,headers={'Content-Type':'application/json'},"
    "method='POST' if data else 'GET')\n"
    "try:\n"
    "    r=urllib.request.urlopen(req,context=ctx,timeout=10); st,txt=r.status,r.read().decode()\n"
    "except urllib.error.HTTPError as e:\n"
    "    st,txt=e.code,e.read().decode()\n"
    "except Exception as e:\n"
    "    st,txt=0,repr(e)\n"
    "print(json.dumps({'status':st,'body':txt[:2000]}))\n"
)


class ContainerCerts:
    """Copia certificados de cliente para ``/tmp/qnetlab-test`` de um contêiner e os apaga no fim."""

    def __init__(self, lab, node: str):
        self.lab, self.node = lab, node
        self.docker = lab.docker(required=True)
        self.dir = "/tmp/qnetlab-test"

    def __enter__(self) -> "ContainerCerts":
        self.docker.exec(self.node, ["mkdir", "-p", self.dir], timeout=20)
        return self

    def put(self, cert: _Path, key: _Path) -> Tuple[str, str]:
        dc, dk = f"{self.dir}/{cert.name}", f"{self.dir}/{key.name}"
        self.docker.cp_to(self.node, cert, dc)
        self.docker.cp_to(self.node, key, dk)
        return dc, dk

    def call(self, url: str, cert: str, key: str, body: Any = None, ca: str = "/certs/ca.crt.pem") -> Dict[str, Any]:
        out = self.docker.exec(self.node, ["python3", "-c", MTLS_CALL, url, cert, key, ca,
                                           "" if body is None else _json.dumps(body)], timeout=40)
        return _json.loads(out.strip().splitlines()[-1])

    def __exit__(self, *exc: object) -> None:
        try:
            self.docker.exec(self.node, ["rm", "-rf", self.dir], timeout=20)
        except QNetLabError:
            pass


def kme_url(lab, from_site: int, to_site: int, path: str) -> str:
    """URL da API do KME ``to_site`` alcançado de dentro do KME ``from_site`` (pelo enlace KMA direto)."""
    ip = lab.plan.kme_link_ip(from_site, to_site)[1]
    return f"https://{ip}:{lab.topo.containers.kme_api_port}{path}"


def restart_container(lab, faults, node: str, ready_timeout: float = 90.0) -> None:
    """stop + start (o caminho validado; o ``reload`` do GNS3 deixou KMEs mudos) e espera o ``docker exec``."""
    faults.node(node, "stop")
    faults.node(node, "start")
    docker = lab.docker(required=True)
    deadline = time.time() + ready_timeout
    while True:
        try:
            docker.exec(node, ["true"], timeout=15)
            return
        except QNetLabError:
            if time.time() > deadline:
                raise
            time.sleep(2)


class KmeCertSwap:
    """Troca o certificado de servidor de um KME por outro (outra CA, SAN errado, expirado) e restaura no fim.

    O certificado original é guardado dentro do próprio contêiner (``/certs/.orig``) antes da troca, e o KME é
    reiniciado com stop + start nas duas direções."""

    def __init__(self, lab, faults, site: int):
        self.lab, self.faults, self.site = lab, faults, site
        self.kme = kme_of(lab, site)
        self.docker = lab.docker(required=True)
        self.crt, self.key = f"/certs/{self.kme.kme_id}.crt.pem", f"/certs/{self.kme.kme_id}.key.pem"
        self.swapped = False

    def swap(self, cert: _Path, key: _Path) -> None:
        self.docker.exec(self.kme.name, ["sh", "-c", f"mkdir -p /certs/.orig && cp -n {self.crt} {self.key} /certs/.orig/"],
                         timeout=20)
        self.docker.cp_to(self.kme.name, cert, self.crt)
        self.docker.cp_to(self.kme.name, key, self.key)
        self.docker.exec(self.kme.name, ["chmod", "600", self.key], timeout=20)
        self.swapped = True
        restart_container(self.lab, self.faults, self.kme.name)

    def restore(self) -> None:
        if not self.swapped:
            return
        name = self.kme.kme_id
        self.docker.exec(self.kme.name, ["sh", "-c", f"cp /certs/.orig/{name}.crt.pem {self.crt} && "
                                                     f"cp /certs/.orig/{name}.key.pem {self.key} && chmod 600 {self.key}"],
                         timeout=20)
        self.swapped = False
        restart_container(self.lab, self.faults, self.kme.name)


def kill_ipsec(lab, *chrs: str) -> None:
    """Derruba as SAs IKE dos CHRs (``/ip ipsec active-peers kill-connections``): força um novo IKE_SA_INIT."""
    for name in chrs:
        router(lab, name)._call("POST", "ip/ipsec/active-peers/kill-connections", json={})


def set_peer_disabled(lab, chr_name: str, peer_chr: str, disabled: bool) -> int:
    """Liga/desliga o peer IPsec ``to-<peer>`` de um CHR (derruba o túnel sem tirar o enlace nem o OSPF)."""
    return router(lab, chr_name).set_where("ip/ipsec/peer", {"disabled": "yes" if disabled else "no"},
                                           name=f"to-{peer_chr}")


def qkd_counters(lab, names: Iterable[str]) -> Dict[str, Dict[str, Any]]:
    out = {}
    for n in names:
        try:
            q = router(lab, n).qkd_status() or {}
            q = q[0] if isinstance(q, list) and q else q
            out[n] = {"received": int(q.get("total-keys-received", 0) or 0), "cache": q.get("cache-state")}
        except (QNetLabError, ValueError, TypeError) as exc:
            out[n] = {"error": str(exc)[:160]}
    return out


def peer_ppk_states(lab, name: str, remote_addr: str) -> List[Tuple[str, Any]]:
    """[(estado, ppk)] dos peers ativos do CHR com o endereço remoto dado."""
    out = []
    for p in router(lab, name).ipsec_active_peers() or []:
        if str(p.get("remote-address", "")).split("/")[0] == remote_addr:
            out.append((str(p.get("state", "")), p.get("ppk")))
    return out


def random_needle() -> Tuple[bytes, bytes]:
    """32 bytes aleatórios e a forma base64 (como uma chave do KME): controle positivo das buscas em captura."""
    raw = _secrets.token_bytes(32)
    return raw, _b64.b64encode(raw)


def bootstrap_ci(xs: Sequence[float], stat=None, n_boot: int = 2000, conf: float = 0.95, seed: int = 14) -> List[float]:
    """IC por bootstrap (semente fixa) de uma estatística (padrão: mediana)."""
    import random
    import statistics
    stat = stat or statistics.median
    xs = [x for x in xs if x is not None]
    if not xs:
        return []
    rng = random.Random(seed)
    boots = sorted(stat([xs[rng.randrange(len(xs))] for _ in xs]) for _ in range(n_boot))
    lo = boots[int((1 - conf) / 2 * (n_boot - 1))]
    hi = boots[int((1 + conf) / 2 * (n_boot - 1))]
    return [round(lo, 4), round(hi, 4)]


def tmpdir() -> _Path:
    return _Path(_tempfile.mkdtemp(prefix="qnetlab-lab-"))


def require_complete_ping(summary: Dict[str, Any], interval_s: float, duration_s: float, what: str,
                          min_fraction: float = 0.5) -> None:
    """Pula como inconclusivo se o ping em segundo plano mandou bem menos pacotes que o esperado (a REDE-04 de
    21/12/2026 mandou 35 de ~2.700 e o critério de desvio passou sem ter sido medido)."""
    import pytest
    expected = duration_s / interval_s
    sent = summary.get("transmitted", 0) or 0
    if sent < min_fraction * expected:
        pytest.skip(f"inconclusivo: o ping de {what} mandou {sent} de ~{expected:.0f} pacotes esperados")


class ContainerCapture:
    """Captura com ``tcpdump`` DENTRO de um contêiner (KME/NODE) numa interface; alternativa quando o fluxo de captura
    do GNS3 não conecta (enlace KME1–MKT12 na SEG-02 de 21/12/2026). Uso: ``with ContainerCapture(lab, "KME1",
    "eth3", dest) as cc: ...``; ``cc.path`` fica disponível depois do bloco."""

    def __init__(self, lab, node: str, iface: str, dest: _Path):
        self.docker = lab.docker(required=True)
        self.node, self.iface, self.dest = node, iface, dest
        self.remote = f"/tmp/qnetlab-cap-{iface}.pcap"
        self.path = None

    def __enter__(self) -> "ContainerCapture":
        self.docker.exec(self.node, ["sh", "-c", f"rm -f {self.remote}"], timeout=20)
        self.docker.exec_detached(self.node, ["tcpdump", "-i", self.iface, "-U", "-s", "0", "-w", self.remote])
        time.sleep(2)
        return self

    def __exit__(self, *exc: object) -> None:
        self.docker.exec(self.node, ["sh", "-c", f"pkill -INT -f '[t]cpdump -i {self.iface} ' || true"], timeout=20)
        time.sleep(2)
        self.dest.parent.mkdir(parents=True, exist_ok=True)
        self.path = self.docker.cp_from(self.node, self.remote, self.dest)


def capture_link(lab, capture, ref, label: str, container_side: str):
    """Context manager de captura de um enlace: GNS3 primeiro; se o fluxo não conectar, ``tcpdump`` no contêiner da
    ponta ``container_side`` (nome do nó). Os dois produzem um objeto com ``.path`` depois do bloco."""
    import contextlib

    @contextlib.contextmanager
    def _cm():
        try:
            cm = capture.capturing(ref, label)
            holder = cm.__enter__()
        except QNetLabError as exc:
            iface = ref.a_if if ref.a == container_side else ref.b_if
            dest = lab.ws.root / "captures" / f"{ref.a}-{ref.b}-{label}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.pcap"
            print(f"AVISO: captura do GNS3 em {ref.label} falhou ({exc}); usando tcpdump em {container_side}:{iface}")
            with ContainerCapture(lab, container_side, iface, dest) as cc:
                yield cc
            return
        try:
            yield holder
        except BaseException:
            cm.__exit__(*sys.exc_info())
            raise
        else:
            cm.__exit__(None, None, None)
    return _cm()
