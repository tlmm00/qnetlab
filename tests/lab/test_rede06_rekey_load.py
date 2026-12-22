"""REDE-06 — sobrecarga de rekeys frequentes: consumo de chaves, CPU, colisões e interrupções.

Método revisado (Fase 5 do plano de ação): o padrão de ``QNETLAB_REDE06_LIFETIMES`` é ``deployed``, que mede o
tempo de vida da topologia IMPLANTADA, sem mexer na proposta. Uma variante por tempo de vida é implantada do zero
(``ring4-scarce.yaml`` = 60 s, ``ring4-scarce-life30s.yaml``, ``ring4-scarce-life15s.yaml``; a bateria faz isso com
``--campaign rede``). Motivo: mudar o ``lifetime`` da proposta pelo REST com o laboratório no ar interrompeu o
tráfego de todos os túneis durante toda a janela (534 s) na campanha de 09/12/2026 (achado do RouterOS).

O modo antigo continua disponível com uma lista explícita (``QNETLAB_REDE06_LIFETIMES=60s,30s,15s``): o teste muda a
proposta ``qkd-prop`` de todos os CHRs pelo REST, espera duas renovações e mede por uma janela de
``max(10 x tempo de vida, 180 s)``:

* chaves QKD recebidas por túnel (``total-keys-received``) e chaves por rekey (rekeys contados na captura de um enlace);
* colisões de rekey (pedidos dos dois lados com menos de 2 s);
* CPU do host e dos CHRs (DES-05);
* interrupções do ping NODE<->NODE (10 ms) em TODOS os túneis.

No fim (mesmo se falhar) o tempo de vida original da topologia é restaurado. Disruptivo: rode com o anel sem outros
experimentos. A pergunta deixada pela longa duração de 03/12/2026 (consumo 5 % a 24 % acima de 1 chave/rekey) é
respondida aqui: o excesso cresce com a frequência de rekeys?

    export QNETLAB_TOPOLOGY=topologies/ring4.yaml
    python -m pytest tests/lab/test_rede06_rekey_load.py -m "campaign and disruptive" -v -rs
"""
from __future__ import annotations

import time
from typing import Dict

import pytest

from campaign import Resources, all_tunnel_paths, env_list, lifetime_s, paths, preflight, set_proposal_lifetime
from qnetlab.errors import QNetLabError
from qnetlab.telemetry.ike import ike_messages, pair_exchanges, rekey_summary
from qnetlab.telemetry.kml import KmlProbe
from qnetlab.telemetry.probes import BackgroundPing

LIFETIMES = env_list("QNETLAB_REDE06_LIFETIMES", "deployed", str)
PING_INTERVAL_S = 0.01
MAX_OUTAGE_S = 1.0                # critério: nenhuma interrupção >= 1 s em nenhum túnel
MAX_WINDOW_S = 900

pytestmark = [pytest.mark.campaign, pytest.mark.disruptive, pytest.mark.plan("REDE-06")]


@pytest.fixture()
def restore_lifetime(lab):
    yield
    if LIFETIMES == ["deployed"]:
        return                                                    # nada foi alterado
    try:
        set_proposal_lifetime(lab, lab.topo.ipsec.proposal_lifetime)
    except QNetLabError as exc:                                   # o teardown nunca mascara o resultado
        print(f"AVISO: não foi possível restaurar proposal_lifetime: {exc}")


@pytest.mark.parametrize("lifetime", LIFETIMES)
def test_rede06_rekey_rate(lab, capture, evidence, restore_lifetime, lifetime):
    """Hipóteses (registradas antes da execução):
    H1: com rekeys até 4x mais frequentes que o padrão, todos os túneis continuam estabelecidos com PPK;
    H2: nenhuma interrupção do tráfego >= 1 s em nenhum túnel;
    H3 (quantificação): chaves por rekey e CPU por túnel em função do tempo de vida.
    Inconclusivo se a CPU do host passar de 80 % em p95 (DES-05)."""
    deployed = lifetime == "deployed"
    if deployed:
        lifetime = lab.topo.ipsec.proposal_lifetime
    life = lifetime_s(lifetime)
    tunnels = all_tunnel_paths(lab)
    if not tunnels:
        pytest.skip("topologia sem túneis IPsec")
    for p in tunnels:
        preflight(lab, p)
    if not deployed:
        changed = set_proposal_lifetime(lab, lifetime)
        if not all(changed.values()):
            pytest.fail(f"proposta 'qkd-prop' não encontrada em {[k for k, v in changed.items() if not v]}")
        time.sleep(2 * life + 10)                                  # as SAs antigas expiram; vale o novo tempo de vida
    window = min(max(10 * life, 180), MAX_WINDOW_S)
    probe = KmlProbe(lab)
    docker = lab.docker(required=True)
    before = probe.sample()
    pings = [BackgroundPing(docker, p.src, p.dst, PING_INTERVAL_S, window + 5, f"rede06-{p.tunnel.name}").start()
             for p in tunnels]
    first = paths(lab)["tunnel"]
    ref = capture.links.one(first.tunnel.a, first.tunnel.b, kind="ring")
    with Resources(lab, interval=2.0) as res:
        pcap = capture.run(ref, window, label=f"rede06-{lifetime}")
    after = probe.sample()
    evidence.attach(pcap)
    rk = rekey_summary(pair_exchanges(ike_messages(pcap)))
    per_tunnel: Dict[str, dict] = {}
    for p, bp in zip(tunnels, pings):
        tl = bp.fetch(wait_s=30)
        a, b = p.tunnel.a, p.tunnel.b
        rx0 = [before["routers"].get(c, {}).get("received") for c in (a, b)]
        rx1 = [after["routers"].get(c, {}).get("received") for c in (a, b)]
        keys = None if None in rx0 + rx1 else (rx1[0] - rx0[0] + rx1[1] - rx0[1]) / 2
        per_tunnel[p.tunnel.name] = {
            "keys": keys, "keys_per_min": None if keys is None else round(60 * keys / window, 3),
            "nominal_rekeys": round(window / life, 1),
            "keys_per_nominal_rekey": None if keys is None else round(keys / (window / life), 3),
            "established_after": all(after["routers"].get(c, {}).get("established") for c in (a, b)),
            "ppk_after": [after["routers"].get(c, {}).get("ppk") for c in (a, b)],
            "ping": tl.summary(min_lost=2)}
    first_keys = per_tunnel[first.tunnel.name]["keys"]
    evidence.record("lifetime", lifetime)
    evidence.record("lifetime_source", "topologia implantada" if deployed else "alterado pelo REST em operação")
    evidence.record("window_s", window)
    evidence.record("rekeys_on_captured_link", {**rk, "link": ref.label,
                                                "keys_per_observed_rekey": None if not rk["count"] or first_keys is None
                                                else round(first_keys / rk["count"], 3)})
    evidence.record("per_tunnel", per_tunnel)
    evidence.record("resources", res.result)
    down = [n for n, v in per_tunnel.items() if not v["established_after"] or False in v["ppk_after"]]
    assert not down, f"túneis sem SA com PPK depois da janela com proposal_lifetime={lifetime}: {down}"
    worst = {n: v["ping"]["longest_outage_s"] for n, v in per_tunnel.items()}
    assert max(worst.values()) < MAX_OUTAGE_S, f"interrupção >= {MAX_OUTAGE_S}s com lifetime={lifetime}: {worst}"
    if not res.valid:
        pytest.skip(f"inconclusivo (DES-05): CPU do host p95 = {res.result['saturation'].get('host_cpu_p95')} %")
