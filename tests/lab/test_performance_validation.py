"""Desempenho em laboratório (Fase 5 do plano de ação).

* DES-01 — pegada de recursos POR TIPO de nó (CHR, KME, NODE): CPU (p50/p95) e memória, em repouso e sob carga;
* DES-06 (pré-condição da vazão, DES-04 no TCC) — a licença dos CHRs não pode ser a gratuita (1 Mbit/s por interface):
  sem a licença de avaliação a sobrecarga do IPsec na vazão não é mensurável.

    export QNETLAB_TOPOLOGY=topologies/ring4.yaml
    python -m pytest tests/lab/test_performance_validation.py -v -rs

Variáveis: ``QNETLAB_DES01_WINDOW_S`` (60 s por fase).
"""
from __future__ import annotations

import time

import pytest

from campaign import all_tunnel_paths, env_num
from labtools import router
from qnetlab.bench import by_node_type, saturation
from qnetlab.errors import QNetLabError
from qnetlab.telemetry.probes import BackgroundPing


@pytest.mark.plan("DES-01")
def test_des01_footprint_per_node_type(lab, evidence):
    """Critério (registrado antes; quantificação): por tipo de nó (CHR, KME, NODE), média entre os nós das
    medianas e dos p95 de CPU e da mediana de memória, em repouso e com ping de 10 ms em todos os túneis.
    Inconclusivo se o amostrador não enxergar os processos qemu dos CHRs (servidor GNS3 em outro host) ou se a CPU
    do host passar de 80 % em p95 na fase com carga (regra de saturação)."""
    window = env_num("QNETLAB_DES01_WINDOW_S", 60)
    phases = {}
    for phase in ("idle", "load"):
        pings = []
        if phase == "load":
            docker = lab.docker(required=True)
            pings = [BackgroundPing(docker, p.src, p.dst, 0.01, window + 5, f"des01-{p.tunnel.name}").start()
                     for p in all_tunnel_paths(lab)]
            time.sleep(2)
        s = lab.sampler(interval=2.0)
        s.start()
        time.sleep(window)
        s.stop()
        summ = s.summary()
        phases[phase] = {"by_type": by_node_type(summ), "saturation": saturation(summ),
                         "host_cpu": summ.get("host.cpu_pct"), "host_mem_used_mb": summ.get("host.mem_used_mb")}
        for bp in pings:
            bp.stop()
    evidence.record("window_s", window)
    evidence.record("phases", phases)
    if "chr" not in phases["idle"]["by_type"]:
        pytest.skip("inconclusivo: nenhum processo qemu do projeto visível (o servidor GNS3 roda em outro host?)")
    if phases["load"]["saturation"].get("valid") is False:
        pytest.skip(f"inconclusivo (regra de saturação): {phases['load']['saturation']}")
    for kind in ("chr", "kme", "node"):
        assert kind in phases["idle"]["by_type"], f"nenhum nó do tipo {kind} amostrado (docker stats?)"


@pytest.mark.plan("DES-06")
def test_des06_chr_license_allows_throughput_measurement(lab, evidence):
    """Pré-condição da vazão da DES-06: nenhum CHR com a licença gratuita (``level=free``: 1 Mbit/s por interface).
    Critério: todos os CHRs com nível diferente de ``free`` (p. ex. a licença de avaliação de 60 dias, que exige conta
    na MikroTik e é ativada em cada CHR por quem tem a conta). Falha = a medição de vazão é inválida, não um defeito."""
    levels = {}
    for c in lab.plan.chrs():
        try:
            lic = router(lab, c.name).get("system/license") or {}
            lic = lic[0] if isinstance(lic, list) and lic else lic
            levels[c.name] = str(lic.get("level", lic.get("nlevel", "?")))
        except QNetLabError as exc:
            levels[c.name] = f"erro: {str(exc)[:80]}"
    evidence.record("license_levels", levels)
    free = sorted(n for n, lv in levels.items() if lv.lower() == "free")
    assert not free, (f"CHRs com licença gratuita (1 Mbit/s): {free}. Ative a licença de avaliação "
                      "(/system license renew) antes da DES-06 de vazão.")
