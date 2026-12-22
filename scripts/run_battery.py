#!/usr/bin/env python3
"""Bateria completa de validação do QNetLab: prepara cada ambiente e aplica os testes N0 -> N3.

Uso típico (cerca de 1h30 com os padrões; ``--dry-run`` mostra o plano sem executar nada):

    python scripts/run_battery.py                      # pergunta antes de derrubar/subir laboratórios
    python scripts/run_battery.py --yes --reps 3       # sem perguntas, só 3 repetições da linha de base
    python scripts/run_battery.py --only n0,n1         # níveis escolhidos
    python scripts/run_battery.py --scale --soak-hours 12
    python scripts/run_battery.py --only none --campaign ipsec,exaustao --campaign-reps 3

O que cada etapa faz (docs/14-validation-test-plan.md):

* **N0** (offline): ``pytest`` sem laboratório e ``validate`` de cada topologia.
* **Por ambiente** (padrão: ring4, depois ring4-control), um de cada vez:
  derruba qualquer outro laboratório do QNetLab -> ``bench up --recreate`` -> ``verify`` (portão: sem ``_ok`` o ambiente
  é abandonado) -> ``fault clear --all`` -> testes de laboratório não disruptivos (N1) -> disruptivos (N2) ->
  ``fault clear --all`` + ``verify`` (o laboratório voltou?).
* **Só no ambiente principal** (o primeiro de ``--envs``):
  REDE-02 (KME do site 2 parado por ``cache × proposal_lifetime + 2 min``: o ``verify`` tem de reprovar exatamente os
  CHRs daquele site e as pontas opostas dos túneis deles), FID-00 (``--reps`` repetições com ``--recreate``, carga e amostragem de CPU/RAM durante a medição) e
  FID-08 atraso (``--delay-ms`` no primeiro túnel: o RTT dos fluxos que o cruzam tem de subir 2 x atraso, ±5 %).
* **N3** (``--scale``): ``bench up`` + ``verify`` em ring6 e ring8. ``--soak-hours``: carga longa com ``verify`` a cada
  10 min.
* **Campanhas** (``--campaign ipsec,exaustao``; testes com o marcador ``campaign``, fora do N1/N2):
  ``ipsec`` = DES-06 (sobrecarga do IPsec) e DES-07 (custo da PPK no rekey) em ring4-control, ring4-plain, ring4,
  ring4-ppk-static e ring4-ppk-none, ``--campaign-reps`` vezes, em ordem sorteada (``--seed``), cada execução num
  laboratório recriado; ``exaustao`` = REDE-06 (rekeys frequentes), SEG-07 (pool esvaziado por credencial de SAE) e
  REDE-01 (geração < consumo, razões de ``--rede01-ratios``) na ring4-scarce, cada um num laboratório recriado.
  Os resultados das evidências são consolidados no ``summary.md`` (seção "Campanhas").
* **Validação** (plano de ação do TCC, Cap. 6): ``--campaign fidelidade,seguranca,rede``:
  ``fidelidade`` = FID-03 (USE_PPK; também nas variantes ppk-static/ppk-none), FID-07 (OSPF), FID-02 (chave igual por
  1 h) e FID-04 (cadência: uma topologia por tempo de vida, com e sem PPK); ``seguranca`` = SEG-02/03/04/05/06/08/11
  (em ring4-control, que tem o controle positivo da SEG-03); ``rede`` = REDE-02 revisada x ``--rede10-reps`` (REDE-10:
  cada repetição num laboratório recriado, CV consolidado), REDE-03, REDE-04, REDE-05 e REDE-06 numa topologia por
  tempo de vida. ``--scale-ring12`` acrescenta o anel de 12 sites ao N3. ``--governor-ab`` alterna o governador da
  CPU entre as repetições da FID-00 (FID-01 do TCC), com ``--governor-cmd``.

Saída em ``results/battery-<UTC>/``: ``summary.md`` (leia este), ``summary.json``, um log por etapa em ``logs/``,
JUnit XML dos pytest, os ``verify`` e cópias das evidências/bench/capturas geradas durante a bateria. O resumo é
regravado a cada etapa: uma bateria interrompida deixa o que já tinha.

Achados conhecidos (``--strict`` os trata como falha): os testes de perda da FID-08 reprovam porque o ubridge do GNS3
descarta (p + 1) % para um filtro de p % (``random() % 100 <= percentage`` em src/packet_filter.c, análise de
01/12/2026).

Código de saída: 0 = tudo obrigatório aprovado; 1 = alguma etapa obrigatória falhou; 2 = abortado antes de começar;
130 = interrompido (Ctrl+C; a bateria ainda limpa filtros e religa o KME parado).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

DEFAULT_ENVS = ["topologies/ring4.yaml", "topologies/ring4-control.yaml"]
SCALE_ENVS = ["topologies/ring6.yaml", "topologies/ring8.yaml"]

# Campanhas: (topologia, arquivos de teste). A ordem das topologias é sorteada a cada repetição.
CAMPAIGNS: Dict[str, List[Tuple[str, List[str]]]] = {
    "ipsec": [
        ("topologies/ring4-control.yaml", ["tests/lab/test_des06_ipsec_overhead.py", "tests/lab/test_des07_rekey_cost.py"]),
        ("topologies/ring4-plain.yaml", ["tests/lab/test_des06_ipsec_overhead.py"]),
        ("topologies/ring4.yaml", ["tests/lab/test_des06_ipsec_overhead.py", "tests/lab/test_des07_rekey_cost.py"]),
        ("topologies/ring4-ppk-static.yaml", ["tests/lab/test_des07_rekey_cost.py"]),
        ("topologies/ring4-ppk-none.yaml", ["tests/lab/test_des07_rekey_cost.py"]),
    ],
    "exaustao": [
        ("topologies/ring4-scarce.yaml", ["tests/lab/test_rede06_rekey_load.py"]),
        ("topologies/ring4-scarce.yaml", ["tests/lab/test_seg07_pool_drain.py"]),
        ("topologies/ring4-scarce.yaml", ["tests/lab/test_rede01_exhaustion.py"]),     # uma execução por razão G/C
    ],
}
CAMPAIGN_ALIASES = {"exhaustion": "exaustao", "exaustão": "exaustao", "segurança": "seguranca",
                    "fidelity": "fidelidade", "security": "seguranca", "network": "rede"}

# Campanhas de validação (plano de ação do TCC): (etiqueta, topologia, caminhos do pytest, marcador, disruptivo, env)
FID = "tests/lab/test_fidelity_validation.py"
SEG = "tests/lab/test_security_validation.py"
NET = "tests/lab/test_network_validation.py"
VALIDATION: Dict[str, List[Tuple[str, str, List[str], str, bool, Dict[str, str]]]] = {
    "fidelidade": [
        ("FID-03 ring4", "topologies/ring4.yaml", [f"{FID}::test_fid03_use_ppk_is_negotiated"], "lab", False, {}),
        ("FID-03 ppk-static", "topologies/ring4-ppk-static.yaml", [f"{FID}::test_fid03_use_ppk_is_negotiated"], "lab",
         False, {}),
        ("FID-03 ppk-none (controle)", "topologies/ring4-ppk-none.yaml", [f"{FID}::test_fid03_use_ppk_is_negotiated"],
         "lab", False, {}),
        ("FID-07", "topologies/ring4.yaml", [f"{FID}::test_fid07_ospf_convergence"], "disruptive", True, {}),
        ("FID-02", "topologies/ring4.yaml", [f"{FID}::test_fid02_same_key_material_on_both_kmes"], "campaign", False, {}),
        *[(f"FID-04 {Path(t).stem}", t, [f"{FID}::test_fid04_rekey_cadence"], "campaign", False, {})
          for t in ("topologies/ring4-life30s.yaml", "topologies/ring4.yaml", "topologies/ring4-life5m.yaml",
                    "topologies/ring4-ppk-none-life30s.yaml", "topologies/ring4-ppk-none.yaml",
                    "topologies/ring4-ppk-none-life5m.yaml")],
    ],
    "seguranca": [
        ("SEG não disruptivos", "topologies/ring4-control.yaml", [SEG], "lab and not disruptive", False, {}),
        ("SEG disruptivos", "topologies/ring4-control.yaml", [SEG], "disruptive", True, {}),
    ],
    "rede": [
        ("REDE-03", "topologies/ring4.yaml", [f"{NET}::test_rede03_kma_link_down_with_data_plane_up"],
         "campaign and disruptive", True, {}),
        ("REDE-04", "topologies/ring4.yaml", [f"{NET}::test_rede04_data_link_down_with_kma_up"],
         "campaign and disruptive", True, {}),
        ("REDE-05", "topologies/ring4.yaml", [f"{NET}::test_rede05_degraded_classical_channel"],
         "campaign and disruptive", True, {}),
        *[(f"REDE-06 {Path(t).stem}", t, ["tests/lab/test_rede06_rekey_load.py"], "campaign and disruptive", True,
           {"QNETLAB_REDE06_LIFETIMES": "deployed"})
          for t in ("topologies/ring4-scarce.yaml", "topologies/ring4-scarce-life30s.yaml",
                    "topologies/ring4-scarce-life15s.yaml")],
    ],
}
REDE02 = ("topologies/ring4.yaml", [f"{NET}::test_rede02_kme_outage_time_to_failure"])

# Testes que reprovam por causa conhecida e externa ao QNetLab: não derrubam a bateria (exceto com --strict).
KNOWN_FINDINGS: Dict[str, str] = {
    "test_fid08_loss_is_applied_once_per_direction":
        "ubridge (GNS3) descarta (p+1)% para packet_loss=p: `random() % 100 <= percentage` em src/packet_filter.c",
}

OK, FAILED, SKIPPED, INCONCLUSIVE, KNOWN, PLANNED = "ok", "falhou", "pulado", "inconclusivo", "achado conhecido", "planejado"


# ----------------------------------------------------------------------------------------------- utilitários puros
def lifetime_s(text: str) -> int:
    """'1m' -> 60, '30s' -> 30, '1h' -> 3600, '00:01:00' -> 60 (formatos aceitos por ipsec.proposal_lifetime)."""
    text = str(text).strip()
    m = re.fullmatch(r"(\d+)([smhdw])", text)
    if m:
        return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[m.group(2)]
    m = re.fullmatch(r"(\d{2}):(\d{2}):(\d{2})", text)
    if m:
        h, mi, s = map(int, m.groups())
        return h * 3600 + mi * 60 + s
    raise ValueError(f"lifetime inválido: {text!r}")


def parse_junit(path: Path) -> Dict[str, Any]:
    """Contagens e falhas de um JUnit XML do pytest."""
    if not path.exists():
        return {"tests": 0, "failures": [], "passed": 0, "failed": 0, "skipped": 0, "errors": 0}
    root = ET.parse(path).getroot()
    out: Dict[str, Any] = {"passed": 0, "failed": 0, "skipped": 0, "errors": 0, "failures": [], "skips": []}
    for case in root.iter("testcase"):
        name = case.get("name", "")
        node = f"{case.get('classname', '')}::{name}"
        fail = case.find("failure")
        err = case.find("error")
        skip = case.find("skipped")
        if fail is not None or err is not None:
            el = fail if fail is not None else err
            msg = (el.get("message") or el.text or "").strip().splitlines()
            base = name.split("[")[0]
            out["failures"].append({"test": node, "kind": "failure" if fail is not None else "error",
                                    "message": (msg[0] if msg else "")[:300], "known": KNOWN_FINDINGS.get(base)})
            out["failed" if fail is not None else "errors"] += 1
        elif skip is not None:
            out["skipped"] += 1
            out["skips"].append({"test": node, "reason": (skip.get("message") or "")[:200]})
        else:
            out["passed"] += 1
    out["tests"] = out["passed"] + out["failed"] + out["skipped"] + out["errors"]
    return out


def evaluate_kme_outage(verify: Dict[str, Any], rc: int, expected: Sequence[str]) -> Tuple[str, str]:
    """REDE-02: com o KME de um site parado, o verify deve reprovar exatamente os CHRs afetados: os do site e as pontas
    opostas dos túneis deles (um túnel que não rechaveia cai dos dois lados). 1ª versão (02/12/2026) esperava só os
    CHRs do site e classificou como falha a detecção correta de MKT12/MKT21/MKT22/MKT31."""
    failed = set((verify.get("_summary") or {}).get("failed", {}) or verify.get("_not_ready", []))
    exp = set(expected)
    if rc == 0 or not failed:
        return INCONCLUSIVE, ("verify aprovou com o KME parado: o cache de chaves ainda cobria os rekeys "
                              "(aumente --kme-outage-min ou reduza ipsec.qkd_cache_size)")
    if failed == exp:
        return OK, f"reprovou exatamente {sorted(exp)}"
    if failed < exp:
        return INCONCLUSIVE, f"reprovou só {sorted(failed)} de {sorted(exp)} (cache ainda não esgotado em todos)"
    return FAILED, f"reprovou CHRs fora dos túneis do KME parado: {sorted(failed - exp)} (esperado {sorted(exp)})"


def evaluate_delay(summary: Dict[str, Any], site_nodes: Tuple[str, str], delay_ms: float,
                   tolerance: float = 0.05) -> Tuple[str, Dict[str, Any]]:
    """FID-08 atraso: RTT p50 dos fluxos entre os NODEs das pontas do enlace sobe 2 x atraso (± tolerância);
    a referência é a mediana dos fluxos que não cruzam o enlace, no mesmo run."""
    probes = summary.get("probes") or []
    pair = set(site_nodes)
    cross = [p["rtt_p50_ms"] for p in probes if {p.get("src"), p.get("dst")} == pair and p.get("rtt_p50_ms") is not None]
    other = [p["rtt_p50_ms"] for p in probes if {p.get("src"), p.get("dst")} != pair and p.get("rtt_p50_ms") is not None]
    if not cross or not other:
        return INCONCLUSIVE, {"reason": "sem fluxos suficientes no summary.json", "cross": cross, "other": other}
    delta = statistics.median(cross) - statistics.median(other)
    expected = 2 * delay_ms
    err = abs(delta - expected) / expected
    detail = {"delta_ms": round(delta, 2), "expected_ms": expected, "error_pct": round(100 * err, 1),
              "cross_p50_ms": cross, "baseline_p50_ms": round(statistics.median(other), 3)}
    return (OK if err <= tolerance else FAILED), detail


def rep_stats(per_rep_p50: List[float]) -> Dict[str, Any]:
    if not per_rep_p50:
        return {}
    med = statistics.median(per_rep_p50)
    cv = statistics.pstdev(per_rep_p50) / statistics.mean(per_rep_p50) * 100 if len(per_rep_p50) > 1 else 0.0
    return {"n": len(per_rep_p50), "p50_median_ms": round(med, 3), "p50_min_ms": round(min(per_rep_p50), 3),
            "p50_max_ms": round(max(per_rep_p50), 3), "cv_pct": round(cv, 1)}


# -------------------------------------------------------------------------------------- campanhas (consolidação)
CAMPAIGN_IDS = ("DES-06", "DES-07", "REDE-01", "REDE-06", "SEG-07")


def load_evidence(results: Path, since: float = 0.0) -> List[Dict[str, Any]]:
    """Evidências de campanha copiadas para ``results/<lab>/evidence`` (o nome do diretório é o laboratório)."""
    out = []
    for f in sorted(results.glob("*/evidence/*.json")):
        try:
            if f.stat().st_mtime < since:
                continue
            rec = json.loads(f.read_text())
        except (OSError, ValueError):
            continue
        if rec.get("id") in CAMPAIGN_IDS:
            rec.setdefault("_lab", (rec.get("environment") or {}).get("lab") or f.parent.parent.name)
            rec["_file"] = f.name
            out.append(rec)
    return out


def _median(xs: Sequence[Optional[float]]) -> Optional[float]:
    v = [x for x in xs if x is not None]
    return round(statistics.median(v), 3) if v else None


def _test_param(rec: Dict[str, Any]) -> str:
    m = re.search(r"\[(.*)\]$", rec.get("test", ""))
    return m.group(1) if m else ""


def consolidate_campaign(records: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Resume as evidências de campanha (várias repetições e laboratórios) nas tabelas do relatório."""
    out: Dict[str, Any] = {"outcomes": {}}
    for r in records:
        o = out["outcomes"].setdefault(r["id"], {})
        o[r.get("outcome", "?")] = o.get(r.get("outcome", "?"), 0) + 1
    res = lambda r: r.get("results") or {}  # noqa: E731

    # DES-06 latência: RTT p50 por (laboratório, tamanho, caminho) e sobrecarga pareada
    lat: Dict[Tuple[str, int, str], List[float]] = {}
    paired: Dict[int, List[float]] = {}
    for r in records:
        if r["id"] != "DES-06" or "ip_size_bytes" not in res(r):
            continue
        size = res(r)["ip_size_bytes"]
        for kind, v in (res(r).get("per_kind") or {}).items():
            lat.setdefault((r["_lab"], size, kind), []).extend(x for x in v.get("rounds_p50_ms", []) if x is not None)
        ov = ((res(r).get("overhead_ms") or {}).get("p50") or {})
        if ov.get("n"):
            paired.setdefault(size, []).append(ov["median_diff"])
    out["des06_latency"] = [{"lab": k[0], "ip_size": k[1], "kind": k[2], "rounds": len(v), "rtt_p50_ms": _median(v)}
                            for k, v in sorted(lat.items())]
    out["des06_paired_overhead_ms"] = [{"ip_size": k, "reps": len(v), "median": _median(v), "min": min(v), "max": max(v)}
                                       for k, v in sorted(paired.items())]
    udp: Dict[Tuple[str, Any, str], List[dict]] = {}
    tcp: Dict[Tuple[str, Any, str], List[dict]] = {}
    for r in records:
        if r["id"] != "DES-06":
            continue
        if "offered_mbps" in res(r):
            for kind, v in (res(r).get("per_kind") or {}).items():
                udp.setdefault((r["_lab"], res(r)["offered_mbps"], kind), []).extend(v.get("runs", []))
        if "streams" in res(r):
            for kind, v in (res(r).get("per_kind") or {}).items():
                if isinstance(v, dict):
                    tcp.setdefault((r["_lab"], res(r)["streams"], kind), []).append(v)
    out["des06_udp"] = [{"lab": k[0], "offered_mbps": k[1], "kind": k[2], "runs": len(v),
                         "mbps": _median([x.get("mbps") for x in v]), "lost_pct": _median([x.get("lost_pct") for x in v]),
                         "jitter_ms": _median([x.get("jitter_ms") for x in v])} for k, v in sorted(udp.items())]
    out["des06_tcp"] = [{"lab": k[0], "streams": k[1], "kind": k[2], "runs": len(v),
                         "mbps": _median([x.get("mbps") for x in v]),
                         "retransmits": _median([x.get("retransmits") for x in v])} for k, v in sorted(tcp.items())]

    # DES-07: duração do rekey por modo de PPK
    d07: Dict[str, List[dict]] = {}
    for r in records:
        if r["id"] == "DES-07":
            d07.setdefault(r["_lab"], []).append(r)
    out["des07"] = [{"lab": lab, "ppk_mode": (res(rs[0]).get("ppk_mode")), "runs": len(rs),
                     "rekeys": sum((res(x).get("rekeys") or {}).get("count", 0) for x in rs),
                     "rekey_rtt_p50_ms": _median([(res(x).get("rekeys") or {}).get("rtt_p50_ms") for x in rs]),
                     "rekey_rtt_max_ms": max([(res(x).get("rekeys") or {}).get("rtt_max_ms") or 0 for x in rs]),
                     "collisions": sum((res(x).get("rekeys") or {}).get("collisions", 0) for x in rs),
                     "cadence_error_pct": _median([res(x).get("cadence_error_pct") for x in rs]),
                     "longest_outage_s": max([(res(x).get("ping") or {}).get("longest_outage_s") or 0 for x in rs]),
                     "passed": sum(1 for x in rs if x.get("outcome") == "passed")} for lab, rs in sorted(d07.items())]

    # REDE-06: chaves por rekey nominal e interrupções por tempo de vida
    r06: Dict[str, List[dict]] = {}
    for r in records:
        if r["id"] == "REDE-06":
            r06.setdefault(res(r).get("lifetime") or _test_param(r), []).append(r)
    out["rede06"] = [{"lifetime": lt, "runs": len(rs),
                      "keys_per_rekey": _median([t.get("keys_per_nominal_rekey") for x in rs
                                                 for t in (res(x).get("per_tunnel") or {}).values()]),
                      "collisions": sum((res(x).get("rekeys_on_captured_link") or {}).get("collisions", 0) for x in rs),
                      "longest_outage_s": max([t["ping"].get("longest_outage_s") or 0 for x in rs
                                               for t in (res(x).get("per_tunnel") or {}).values() if t.get("ping")] or [0]),
                      "host_cpu_p95": _median([((res(x).get("resources") or {}).get("saturation") or {}).get("host_cpu_p95")
                                               for x in rs]),
                      "passed": sum(1 for x in rs if x.get("outcome") == "passed")} for lt, rs in sorted(r06.items())]

    # REDE-01: uma linha por enlace e execução
    out["rede01"] = [{"ratio_target": res(r).get("ratio_target"), "outcome": r.get("outcome"), **{k: l.get(k) for k in (
        "link", "ratio", "gen_per_min", "cons_per_min", "pool_at_scarcity", "predicted_empty_s", "observed_empty_s",
        "first_down_s", "recovered_after_restore_s", "up_fraction", "ppk_violations", "replies_while_down", "refill_blind")}}
        for r in records if r["id"] == "REDE-01" for l in (res(r).get("links") or [])]

    # SEG-07
    out["seg07"] = [{"lab": r["_lab"], "outcome": r.get("outcome"), "codes": (res(r).get("responses") or {}).get("codes"),
                     "drained": (res(r).get("responses") or {}).get("drained"),
                     "reused": (res(r).get("reuse") or {}).get("reused"),
                     "up_fraction": (res(r).get("tunnel") or {}).get("up_fraction_during_attack"),
                     "recovered_s": (res(r).get("tunnel") or {}).get("recovered_after_attack_s")}
                    for r in records if r["id"] == "SEG-07"]
    return out


def consolidate_rede10(records: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """REDE-10: variabilidade da REDE-02 revisada entre repetições (cada uma num laboratório recriado).

    Critério do plano: CV do tempo até a falha (por CHR) e do tempo de recuperação dentro das tolerâncias da FID-00
    (FID-01 do TCC) e o MESMO conjunto de CHRs reprovados em todas as repetições."""
    runs = [r for r in records if r.get("id") == "REDE-02"]
    fail_sets, per_chr, recov = [], {}, []
    for r in runs:
        res = r.get("results", {})
        ttf = res.get("time_to_failure_s") or {}
        fail_sets.append(tuple(sorted(ttf)))
        for n, v in ttf.items():
            per_chr.setdefault(n, []).append(v)
        if res.get("recovery_s") is not None:
            recov.append(res["recovery_s"])

    def cv(xs: List[float]) -> Optional[float]:
        if len(xs) < 2 or not statistics.mean(xs):
            return None
        return round(100 * statistics.pstdev(xs) / statistics.mean(xs), 2)

    return {"n": len(runs), "same_failed_set": len(set(fail_sets)) <= 1, "failed_sets": sorted(set(fail_sets)),
            "time_to_failure": {n: {"median": statistics.median(v), "cv_pct": cv(v), "n": len(v)}
                                for n, v in sorted(per_chr.items())},
            "recovery": {"median": statistics.median(recov) if recov else None, "cv_pct": cv(recov), "n": len(recov)}}


def render_campaign(c: Dict[str, Any]) -> List[str]:
    def table(rows: List[Dict[str, Any]], cols: Sequence[Tuple[str, str]]) -> List[str]:
        if not rows:
            return []
        lines = ["| " + " | ".join(h for _, h in cols) + " |", "|" + "---|" * len(cols)]
        for r in rows:
            lines.append("| " + " | ".join("" if r.get(k) is None else str(r.get(k)) for k, _ in cols) + " |")
        return lines + [""]
    lines = ["", "## Campanhas", "", "Resultados por teste: " + "; ".join(
        f"{k}: " + ", ".join(f"{n} {o}" for o, n in sorted(v.items())) for k, v in sorted(c.get("outcomes", {}).items())), ""]
    if c.get("des06_latency"):
        lines += ["### DES-06 — RTT p50 (mediana das rodadas)", ""] + table(c["des06_latency"], [
            ("lab", "Laboratório"), ("ip_size", "Pacote IP (B)"), ("kind", "Caminho"), ("rounds", "Rodadas"),
            ("rtt_p50_ms", "RTT p50 (ms)")])
    if c.get("des06_paired_overhead_ms"):
        lines += ["Sobrecarga pareada túnel − claro (mesmo laboratório, rodadas intercaladas), por repetição:", ""] + table(
            c["des06_paired_overhead_ms"], [("ip_size", "Pacote IP (B)"), ("reps", "Repetições"), ("median", "Mediana (ms)"),
                                            ("min", "Mín."), ("max", "Máx.")])
    if c.get("des06_udp"):
        lines += ["### DES-06 — UDP a taxa fixa", ""] + table(c["des06_udp"], [
            ("lab", "Laboratório"), ("offered_mbps", "Oferecido (Mbit/s)"), ("kind", "Caminho"), ("runs", "Execuções"),
            ("mbps", "Entregue (Mbit/s)"), ("lost_pct", "Perda (%)"), ("jitter_ms", "Jitter (ms)")])
    if c.get("des06_tcp"):
        lines += ["### DES-06 — TCP máximo (teto do emulador)", ""] + table(c["des06_tcp"], [
            ("lab", "Laboratório"), ("streams", "Fluxos"), ("kind", "Caminho"), ("runs", "Execuções"), ("mbps", "Mbit/s"),
            ("retransmits", "Retransmissões")])
    if c.get("des07"):
        lines += ["### DES-07 — rekey (CREATE_CHILD_SA) por modo de PPK", ""] + table(c["des07"], [
            ("lab", "Laboratório"), ("ppk_mode", "PPK"), ("runs", "Execuções"), ("rekeys", "Rekeys"),
            ("rekey_rtt_p50_ms", "Duração p50 (ms)"), ("rekey_rtt_max_ms", "Máx. (ms)"), ("collisions", "Colisões"),
            ("cadence_error_pct", "Erro de cadência (%)"), ("longest_outage_s", "Maior interrupção (s)"),
            ("passed", "Aprovadas")])
    if c.get("rede06"):
        lines += ["### REDE-06 — rekeys frequentes", ""] + table(c["rede06"], [
            ("lifetime", "Tempo de vida"), ("runs", "Execuções"), ("keys_per_rekey", "Chaves/rekey"),
            ("collisions", "Colisões"), ("longest_outage_s", "Maior interrupção (s)"), ("host_cpu_p95", "CPU host p95 (%)"),
            ("passed", "Aprovadas")])
    if c.get("rede01"):
        lines += ["### REDE-01 — esgotamento (por enlace KMA)", ""] + table(c["rede01"], [
            ("ratio_target", "G/C alvo"), ("link", "Enlace"), ("ratio", "G/C real"), ("pool_at_scarcity", "Pool"),
            ("predicted_empty_s", "Zera previsto (s)"), ("observed_empty_s", "Zera observado (s)"),
            ("first_down_s", "Cai (s)"), ("recovered_after_restore_s", "Volta (s)"), ("up_fraction", "Fração no ar"),
            ("ppk_violations", "Sem PPK"), ("refill_blind", "Gerador não repõe"), ("outcome", "Resultado")])
    if c.get("seg07"):
        lines += ["### SEG-07 — pool esvaziado por credencial de SAE", ""] + table(c["seg07"], [
            ("lab", "Laboratório"), ("drained", "Chaves tomadas"), ("codes", "Respostas"), ("reused", "Reusadas"),
            ("up_fraction", "Túnel no ar (fração)"), ("recovered_s", "Volta (s)"), ("outcome", "Resultado")])
    return lines


# ------------------------------------------------------------------------------------------------- execução
@dataclass
class Step:
    name: str
    level: str
    env: str
    status: str = PLANNED
    rc: Optional[int] = None
    seconds: float = 0.0
    log: str = ""
    mandatory: bool = True
    detail: Dict[str, Any] = field(default_factory=dict)


class Aborted(Exception):
    """Uma etapa obrigatória do ambiente falhou: as seguintes do mesmo ambiente são puladas."""


class Battery:
    def __init__(self, args: argparse.Namespace, runner: Callable[..., "subprocess.CompletedProcess[str]"] = subprocess.run):
        self.args = args
        self.runner = runner
        self.t0 = time.time()
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(self.t0))
        self.out = Path(args.results or ROOT / "results" / f"battery-{stamp}").resolve()
        self.steps: List[Step] = []
        self.extra: Dict[str, Any] = {}
        self._cleanup: List[Tuple[str, List[str]]] = []      # (descrição, argv) a rodar se interrompido
        if not args.dry_run:
            (self.out / "logs").mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ infraestrutura
    def say(self, msg: str) -> None:
        print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)

    def q(self, cmd: Sequence[str], topo: str, *extra: str) -> List[str]:
        """argv do qnetlab: -t/-w vêm DEPOIS do (sub)comando."""
        return [sys.executable, "-m", "qnetlab.cli", *cmd, "-t", topo, "-w", self.args.workdir, *extra]

    def run(self, name: str, level: str, env: str, argv: Sequence[str], *, mandatory: bool = True,
            ok_rcs: Sequence[int] = (0,), timeout: Optional[float] = None, env_vars: Optional[Dict[str, Optional[str]]] = None,
            stdout_to: Optional[Path] = None) -> Step:
        step = Step(name, level, env, mandatory=mandatory)
        self.steps.append(step)
        if self.args.dry_run:
            step.detail["argv"] = " ".join(argv)
            self.say(f"(plano) {level} {env or '-':14} {name}: {' '.join(argv[2:]) if argv[:2] == [sys.executable, '-m'] else ' '.join(argv)}")
            return step
        idx = len(self.steps)
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{idx:02d}-{env}-{name}")[:90]
        log = self.out / "logs" / f"{safe}.log"
        step.log = str(log.relative_to(self.out))
        env_full = dict(os.environ)
        for k, v in (env_vars or {}).items():
            if v is None:
                env_full.pop(k, None)
            else:
                env_full[k] = v
        self.say(f"{level} {env or '-':14} {name} ...")
        t = time.time()
        try:
            res = self.runner(list(argv), cwd=ROOT, env=env_full, capture_output=True, text=True, timeout=timeout)
            step.rc = res.returncode
            log.write_text(f"$ {' '.join(argv)}\n\n--- stdout ---\n{res.stdout}\n--- stderr ---\n{res.stderr}\n")
            if stdout_to is not None:
                stdout_to.parent.mkdir(parents=True, exist_ok=True)
                stdout_to.write_text(res.stdout)
        except subprocess.TimeoutExpired as exc:
            step.rc = -1
            log.write_text(f"$ {' '.join(argv)}\n\nTEMPO ESGOTADO após {timeout}s\n{exc.stdout or ''}\n{exc.stderr or ''}\n")
        step.seconds = round(time.time() - t, 1)
        step.status = OK if step.rc in ok_rcs else FAILED
        self.say(f"   -> {step.status} (rc={step.rc}, {step.seconds:.0f}s) {step.log}")
        self.write_summary()
        return step

    def note(self, name: str, level: str, env: str, status: str, detail: Dict[str, Any], mandatory: bool = False) -> Step:
        step = Step(name, level, env, status=status, mandatory=mandatory, detail=detail)
        self.steps.append(step)
        self.say(f"{level} {env or '-':14} {name}: {status} {detail.get('summary', '')}")
        self.write_summary()
        return step

    def skip_rest(self, env: str, level: str, names: Sequence[str], reason: str) -> None:
        for n in names:
            self.steps.append(Step(n, level, env, status=SKIPPED, mandatory=False, detail={"reason": reason}))
        self.write_summary()

    # ------------------------------------------------------------------ laboratório
    def lab(self, topo: str):
        from qnetlab.lab import Lab
        return Lab(str(ROOT / topo), str(ROOT / self.args.workdir))

    def wait_gns3(self, topo: str, tag: str) -> bool:
        """Espera a API do GNS3 responder antes de recriar o laboratório. Na bateria de 21/12/2026 o GNS3 ficou ~1 h 45
        sem responder e 9 repetições da REDE-02 queimaram no 'up'; agora a bateria espera até ``--gns3-wait-min``."""
        if self.args.dry_run:
            return True
        probe = [sys.executable, "-c", "import sys; from qnetlab.lab import Lab; "
                 "Lab(sys.argv[1], sys.argv[2]).client.version()", str(ROOT / topo), str(ROOT / self.args.workdir)]
        deadline = time.time() + 60 * self.args.gns3_wait_min
        waited = False
        while True:
            try:
                res = self.runner(probe, cwd=ROOT, env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
                                  capture_output=True, text=True, timeout=120)
                ok, why = res.returncode == 0, (res.stderr or res.stdout or "")[-160:]
            except subprocess.TimeoutExpired:
                ok, why = False, "tempo esgotado"
            if ok:
                if waited:
                    self.note(f"{tag}: GNS3 voltou a responder", "CAMP", self.lab_name(topo), OK, {})
                return True
            if time.time() >= deadline:
                return False
            if not waited:
                self.say(f"GNS3 sem responder ({why.strip()}); esperando até {self.args.gns3_wait_min} min")
            waited = True
            time.sleep(30)

    def lab_name(self, topo: str) -> str:
        from qnetlab.config import load_topology
        return load_topology(str(ROOT / topo)).name

    def deployed(self, topo: str) -> bool:
        state = ROOT / self.args.workdir / self.lab_name(topo) / "state.json"
        try:
            return bool(json.loads(state.read_text()).get("project_id"))
        except (OSError, ValueError):
            return False

    def ensure_only(self, topo: str, level: str) -> bool:
        """Derruba todo outro laboratório do QNetLab implantado (mesmo plano de IPs: só um no ar por vez)."""
        env = self.lab_name(topo)
        others = [t for t in self.all_topologies() if t != topo and self.deployed(t)]
        for t in others:
            self.run(f"derrubar {self.lab_name(t)}", level, env, self.q(["destroy"], t), mandatory=False, timeout=600)
        if self.args.dry_run:
            self.say(f"(plano) {level} {env:14} derrubar qualquer outro laboratório do QNetLab que estiver no ar")
            return True
        rivals = self.rival_projects(topo)
        if rivals:
            self.note("conflito de projetos", level, env, FAILED, mandatory=True, detail={
                "summary": f"projetos do GNS3 com CHRs ligados fora do controle do QNetLab: {rivals}",
                "reason": "pare-os no GNS3 e rode de novo"})
            return False
        return True

    def all_topologies(self) -> List[str]:
        return sorted(str(p.relative_to(ROOT)) for p in (ROOT / "topologies").glob("*.yaml"))

    def rival_projects(self, topo: str) -> List[str]:
        try:
            lab = self.lab(topo)
            mine = {c.name for c in lab.plan.chrs()}
            out = []
            for p in lab.client.list_projects() or []:
                if p.get("status") != "opened" or p.get("name") == lab.topo.project_name:
                    continue
                nodes = lab.client.list_nodes(p["project_id"]) or []
                if any(n.get("name") in mine and n.get("status") == "started" for n in nodes):
                    out.append(str(p.get("name")))
            return out
        except Exception as exc:                                   # noqa: BLE001 - sem GNS3: o 'up' dirá
            self.say(f"   (não foi possível listar projetos do GNS3: {exc})")
            return []

    def verify(self, name: str, level: str, topo: str, timeout: float = 240, mandatory: bool = True,
               ok_rcs: Sequence[int] = (0,)) -> Tuple[Step, Dict[str, Any]]:
        env = self.lab_name(topo)
        dest = self.out / env / f"verify-{re.sub(r'[^A-Za-z0-9_.-]+', '_', name)}.json"
        st = self.run(name, level, env, self.q(["verify"], topo, "--timeout", str(int(timeout))), mandatory=mandatory,
                      ok_rcs=ok_rcs, timeout=timeout + 120, stdout_to=dest)
        rep: Dict[str, Any] = {}
        if not self.args.dry_run:
            try:
                rep = json.loads(dest.read_text())
            except (OSError, ValueError):
                rep = {}
            st.detail["verify"] = {"_ok": rep.get("_ok"), "failed": (rep.get("_summary") or {}).get("failed")}
        return st, rep

    def pytest(self, name: str, level: str, topo: Optional[str], marker: str, paths: Sequence[str],
               mandatory: bool = True, env_extra: Optional[Dict[str, str]] = None) -> Step:
        env = self.lab_name(topo) if topo else "offline"
        junit = self.out / env / f"junit-{re.sub(r'[^A-Za-z0-9_.-]+', '_', name)}.xml"
        if not self.args.dry_run:
            junit.parent.mkdir(parents=True, exist_ok=True)
        argv = [sys.executable, "-m", "pytest", *paths, "-v", "-rs", f"--junitxml={junit}"]
        if marker:
            argv += ["-m", marker]
        env_vars: Dict[str, Optional[str]] = {"QNETLAB_TOPOLOGY": topo, "QNETLAB_WORKDIR": self.args.workdir,
                                             "QNETLAB_DISRUPTIVE": None, "QNETLAB_CAMPAIGN": None, **(env_extra or {})}
        st = self.run(name, level, env, argv, mandatory=mandatory, ok_rcs=(0, 5), timeout=6 * 3600, env_vars=env_vars)
        if env_extra:
            st.detail["env"] = dict(env_extra)
        if self.args.dry_run:
            return st
        j = parse_junit(junit)
        st.detail["pytest"] = j
        if st.rc == 5 or j["tests"] == j["skipped"]:
            st.status = SKIPPED if j["tests"] == 0 else INCONCLUSIVE
        elif st.rc != 0:
            unknown = [f for f in j["failures"] if not f["known"]]
            if not unknown and not self.args.strict:
                st.status = KNOWN
        if st.status != OK:
            self.say(f"   => {st.status}: {j['passed']} ok, {j['failed']} falhas, {j['errors']} erros, {j['skipped']} pulados")
        self.write_summary()
        return st

    def copy_artifacts(self, topo: str) -> None:
        """Copia evidências, bench, capturas e saídas geradas durante a bateria para o diretório de resultados."""
        if self.args.dry_run:
            return
        env = self.lab_name(topo)
        src = ROOT / self.args.workdir / env
        for sub, pattern in (("evidence", "*.json"), ("bench", "*.json"), ("captures", "*.pcap"), ("logs", "kml-*.jsonl")):
            for f in (src / sub).glob(pattern):
                if f.stat().st_mtime >= self.t0:
                    dst = self.out / env / sub / f.name
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(f, dst)

    # ------------------------------------------------------------------ níveis
    def n0(self) -> None:
        self.pytest("suíte offline", "N0", None, "", ["tests"])
        for t in self.envs():
            self.run(f"validate {Path(t).stem}", "N0", "offline", self.q(["validate"], t), timeout=120)

    def envs(self) -> List[str]:
        return [e.strip() for e in self.args.envs.split(",") if e.strip()]

    def environment(self, topo: str, primary: bool) -> None:
        env = self.lab_name(topo)
        levels = self.levels()
        later = ["N1 testes", "N2 testes", "verify pós-N2"] + (
            ["REDE-02", "FID-00 repetições", "FID-08 atraso"] if primary else [])
        if not self.ensure_only(topo, "prep"):
            self.skip_rest(env, "prep", later, "conflito de projetos no GNS3")
            return
        up = self.run("bench up --recreate", "prep", env,
                      self.q(["bench", "up"], topo, "--recreate", "--label", "battery-up"), ok_rcs=(0,), timeout=1800)
        if up.status != OK and not self.args.dry_run:
            self.skip_rest(env, "prep", later, f"'up' falhou (rc={up.rc}): veja {up.log}")
            return
        v, _ = self.verify("verify inicial", "prep", topo)
        if v.status != OK and not self.args.dry_run:
            self.skip_rest(env, "prep", later, "verify inicial reprovado: o laboratório não está pronto")
            return
        self.run("limpar filtros", "prep", env, self.q(["fault", "clear"], topo, "--all"), mandatory=False, timeout=300)
        if "n1" in levels:
            self.pytest("N1 testes", "N1", topo, "lab and not disruptive and not campaign", ["tests/lab"])
        if "n2" in levels:
            self._cleanup.append(("limpar filtros", self.q(["fault", "clear"], topo, "--all")))
            self.pytest("N2 testes", "N2", topo, "disruptive and not campaign", ["tests/lab"])
            self.run("limpar filtros pós-N2", "N2", env, self.q(["fault", "clear"], topo, "--all"), mandatory=False,
                     timeout=300)
            self.verify("verify pós-N2", "N2", topo)
            if primary:
                if self.args.kme_outage_min != 0:
                    self.kme_outage(topo)
                if self.args.delay_ms > 0:
                    self.delay_check(topo)
        if "reps" in levels and primary and self.args.reps > 0:
            self.repetitions(topo)
        self.copy_artifacts(topo)

    def kme_outage(self, topo: str) -> None:
        env = self.lab_name(topo)
        lab = self.lab(topo)
        site = sorted(lab.plan.sites)[1]
        sp = lab.plan.sites[site]
        site_chrs = {c.name for c in sp.chrs}
        affected = set(site_chrs)                                # + pontas opostas dos túneis do site
        for t in lab.plan.tunnels:
            if t.protected and ({t.a, t.b} & site_chrs):
                affected |= {t.a, t.b}
        kme, expected = sp.kme.name, sorted(affected)
        if self.args.kme_outage_min > 0:
            wait = int(self.args.kme_outage_min * 60)
        else:                                                    # automático: esgota o cache e sobra 2 min
            wait = lab.topo.ipsec.qkd_cache_size * lifetime_s(lab.topo.ipsec.proposal_lifetime) + 120
        self._cleanup.append((f"religar {kme}", self.q(["fault", "node"], topo, kme, "start")))
        stop = self.run(f"REDE-02 parar {kme}", "N2", env, self.q(["fault", "node"], topo, kme, "stop"), timeout=300,
                        mandatory=False)
        if stop.status == OK or self.args.dry_run:
            self.say(f"   aguardando {wait}s com {kme} parado (cache de chaves x proposal_lifetime + 2 min)")
            if not self.args.dry_run:
                time.sleep(wait)
            st, rep = self.verify(f"REDE-02 verify com {kme} parado", "N2", topo, timeout=90, mandatory=False,
                                  ok_rcs=(0, 3))
            if not self.args.dry_run:
                status, why = evaluate_kme_outage(rep, st.rc or 0, expected)
                st.status = status
                st.detail.update({"summary": why, "kme": kme, "expected_failed": expected, "waited_s": wait})
        self.run(f"REDE-02 religar {kme}", "N2", env, self.q(["fault", "node"], topo, kme, "start"), timeout=300)
        self.verify("REDE-02 verify após religar", "N2", topo)

    def delay_check(self, topo: str) -> None:
        env = self.lab_name(topo)
        lab = self.lab(topo)
        t = next((t for t in lab.plan.tunnels if t.protected), None)
        if t is None:
            self.note("FID-08 atraso", "N2", env, SKIPPED, {"reason": "sem túnel protegido"})
            return
        nodes = (lab.plan.sites[lab.plan.chr(t.a).site].node.name, lab.plan.sites[lab.plan.chr(t.b).site].node.name)
        up = self.run("FID-08 atraso: recriar", "N2", env,
                      self.q(["bench", "up"], topo, "--recreate", "--label", "fid08-delay"), timeout=1800, mandatory=False)
        if up.status != OK and not self.args.dry_run:
            self.note("FID-08 atraso", "N2", env, SKIPPED, {"reason": "up falhou"})
            return
        self._cleanup.append(("limpar filtros", self.q(["fault", "clear"], topo, "--all")))
        self.run("FID-08 aplicar atraso", "N2", env,
                 self.q(["fault", "link"], topo, t.a, t.b, "--kind", "ring", "--delay", str(self.args.delay_ms)),
                 timeout=120, mandatory=False)
        self.run("FID-08 carga", "N2", env, self.q(["run"], topo), timeout=1800, mandatory=False)
        self.run("FID-08 limpar filtro", "N2", env, self.q(["fault", "clear"], topo, "--all"), timeout=300)
        if self.args.dry_run:
            return
        out = ROOT / self.args.workdir / env
        try:
            summary = json.loads((out / "plots" / "summary.json").read_text())
        except (OSError, ValueError):
            summary = {}
        status, detail = evaluate_delay(summary, nodes, self.args.delay_ms)
        detail["summary"] = (f"Δ RTT p50 = {detail.get('delta_ms')} ms (esperado {detail.get('expected_ms')} ms, "
                             f"erro {detail.get('error_pct')} %)") if "delta_ms" in detail else detail.get("reason", "")
        self.note("FID-08 atraso", "N2", env, status, detail, mandatory=True)
        tar = out / "output" / "output.tar.gz"
        if tar.exists():
            shutil.copy2(tar, self.out / env / "fid08-delay.tar.gz")

    def repetitions(self, topo: str) -> None:
        env = self.lab_name(topo)
        lab = self.lab(topo)
        window = lab.topo.load.warmup_s + lab.topo.load.duration_s + 30
        per_rep: List[float] = []
        invalid: List[str] = []
        govs = [g.strip() for g in (self.args.governor_ab or "").split(",") if g.strip()]
        by_gov: Dict[str, List[float]] = {}
        for i in range(1, self.args.reps + 1):
            label = f"rep{i:02d}"
            gov = govs[(i - 1) % len(govs)] if govs else None
            if gov:                                             # FID-01 do TCC: regimes alternados na mesma sessão
                import shlex
                g = self.run(f"FID-00 {label} governador {gov}", "N2", env,
                             shlex.split(self.args.governor_cmd.format(gov=gov)), timeout=60, mandatory=False)
                if g.status != OK and not self.args.dry_run:
                    invalid.append(f"{label}: não foi possível pôr o governador em {gov} (veja {g.log})")
                    continue
            up = self.run(f"FID-00 {label} up", "N2", env,
                          self.q(["bench", "up"], topo, "--recreate", "--label", f"battery-{label}"),
                          timeout=1800, mandatory=False)
            if up.status != OK and not self.args.dry_run:
                invalid.append(f"{label}: up/verify falhou")
                continue
            sampler = None
            if not self.args.dry_run:                           # DES-05: CPU/RAM durante a janela de medição
                sampler = subprocess.Popen(
                    self.q(["bench", "sample"], topo, "--duration", str(window), "--label", f"battery-{label}-run"),
                    cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            run = self.run(f"FID-00 {label} carga", "N2", env, self.q(["run"], topo), timeout=1800, mandatory=False)
            if sampler is not None:
                try:
                    sampler.wait(timeout=window + 60)
                except subprocess.TimeoutExpired:
                    sampler.kill()
            if self.args.dry_run:
                continue
            out = ROOT / self.args.workdir / env
            tar = out / "output" / "output.tar.gz"
            if run.status == OK and tar.exists():
                (self.out / env / "reps").mkdir(parents=True, exist_ok=True)
                shutil.copy2(tar, self.out / env / "reps" / f"{label}.tar.gz")
                try:
                    probes = json.loads((out / "plots" / "summary.json").read_text()).get("probes", [])
                    p50 = [p["rtt_p50_ms"] for p in probes if p.get("rtt_p50_ms") is not None]
                    per_rep.append(statistics.median(p50))
                    run.detail["rtt_p50_median_ms"] = round(statistics.median(p50), 3)
                    if gov:
                        by_gov.setdefault(gov, []).append(statistics.median(p50))
                        run.detail["governor"] = gov
                except (OSError, ValueError, statistics.StatisticsError):
                    invalid.append(f"{label}: sem summary.json")
                sat = sorted((out / "bench").glob(f"battery-{label}-run-*.json"))
                if sat:
                    s = json.loads(sat[-1].read_text()).get("saturation", {})
                    run.detail["saturation"] = s
                    if s.get("valid") is False:
                        invalid.append(f"{label}: CPU do host saturada na medição (DES-05)")
            else:
                invalid.append(f"{label}: carga falhou")
        if self.args.dry_run:
            return
        stats = rep_stats(per_rep)
        stats["invalid"] = invalid
        if by_gov:
            stats["by_governor"] = {g: rep_stats(v) for g, v in by_gov.items()}
            if len(by_gov) == 2:
                from qnetlab.telemetry.probes import paired_difference
                (ga, va), (gb, vb) = sorted(by_gov.items())
                n = min(len(va), len(vb))
                stats["governor_difference"] = {"a": ga, "b": gb, **paired_difference(va[:n], vb[:n])}
        stats["summary"] = (f"{stats.get('n', 0)} repetições com dados; p50 mediano {stats.get('p50_median_ms')} ms, "
                            f"CV {stats.get('cv_pct')} %; {len(invalid)} com ressalva") if per_rep else "nenhuma repetição válida"
        self.extra["fid00"] = stats
        self.note("FID-00 repetições", "N2", env, OK if per_rep and len(invalid) < self.args.reps else FAILED, stats,
                  mandatory=True)

    def scale(self) -> None:
        envs = SCALE_ENVS + (["topologies/ring12.yaml"] if self.args.scale_ring12 else [])
        for topo in envs:
            env = self.lab_name(topo)
            if not self.ensure_only(topo, "N3"):
                continue
            up = self.run("bench up --recreate", "N3", env,
                          self.q(["bench", "up"], topo, "--recreate", "--label", "battery-scale"), timeout=3600,
                          mandatory=False)
            if up.status == OK or self.args.dry_run:
                self.verify("verify", "N3", topo, timeout=600, mandatory=False)
            self.copy_artifacts(topo)
            self.run(f"derrubar {env}", "N3", env, self.q(["destroy"], topo), mandatory=False, timeout=600)

    def soak(self, topo: str) -> None:
        env = self.lab_name(topo)
        hours = self.args.soak_hours
        if not self.ensure_only(topo, "N3"):
            return
        up = self.run("soak: up", "N3", env, self.q(["bench", "up"], topo, "--recreate", "--label", "battery-soak"),
                      timeout=1800, mandatory=False)
        if up.status != OK and not self.args.dry_run:
            return
        if self.args.dry_run:
            self.say(f"(plano) N3 {env:14} soak: {hours} h de verify a cada 10 min (sem carga: só o anel e os rekeys)")
            return
        end = time.time() + hours * 3600
        oks, fails = 0, []
        caps: List[Tuple[str, "subprocess.Popen[bytes]"]] = []
        if self.args.soak_capture:                              # Fase 5: separa antecipação e colisões de rekey
            lab = self.lab(topo)
            (self.out / env).mkdir(parents=True, exist_ok=True)
            for t in lab.plan.tunnels:
                if t.protected:
                    argv = self.q(["capture", "run"], topo, t.a, t.b, "--kind", "ring", "--duration",
                                  str(int(hours * 3600)), "--label", "soak")
                    log = open(self.out / env / f"soak-capture-{t.name}.log", "w")
                    caps.append((t.name, subprocess.Popen(argv, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)))
        while time.time() < end:
            st, rep = self.verify(f"soak verify {time.strftime('%H%M')}", "N3", topo, timeout=120, mandatory=False)
            if rep.get("_ok"):
                oks += 1
            else:
                fails.append({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                              "failed": (rep.get("_summary") or {}).get("failed")})
            time.sleep(max(0.0, min(600.0, end - time.time())))
        rekeys = {}
        for name, proc in caps:
            try:
                proc.wait(timeout=600)
            except subprocess.TimeoutExpired:
                proc.kill()
        if caps:
            from qnetlab.telemetry.ike import ike_messages, pair_exchanges, rekey_intervals, rekey_summary
            capdir = ROOT / self.args.workdir / env / "captures"
            for name, _ in caps:
                a, b = name.split("-", 1)
                files = sorted(capdir.glob(f"{a}-{b}-soak-*.pcap")) or sorted(capdir.glob(f"{b}-{a}-soak-*.pcap"))
                if not files:
                    rekeys[name] = {"error": "captura não encontrada"}
                    continue
                ex = pair_exchanges(ike_messages(files[-1]))
                iv = rekey_intervals(ex)
                side = [x for k, xs in iv.items() if k != "_tunnel" for x in xs]
                rs = rekey_summary(ex)
                rekeys[name] = {"count": rs["count"], "collisions": rs["collisions"], "unanswered": rs["unanswered"],
                                "by_requester": rs["by_requester"],
                                "median_interval_s": statistics.median(side) if side else None,
                                "pcap": str(files[-1])}
        self.note("soak", "N3", env, OK if not fails else FAILED,
                  {"summary": f"{oks} verify ok, {len(fails)} reprovados em {hours} h", "failures": fails,
                   "rekeys": rekeys}, mandatory=True)

    # ------------------------------------------------------------------ campanhas
    def campaigns(self) -> List[str]:
        out = []
        for c in (self.args.campaign or "").split(","):
            c = CAMPAIGN_ALIASES.get(c.strip().lower(), c.strip().lower())
            if c:
                out.append(c)
        return out

    def _wanted(self, tag: str) -> bool:
        """``--validation-filter REGEX``: roda só as execuções de validação cuja etiqueta casa (reexecuções)."""
        pat = self.args.validation_filter
        return not pat or re.search(pat, tag) is not None

    def campaign_run(self, campaign: str, topo: str, files: Sequence[str], tag: str,
                     env_extra: Optional[Dict[str, str]] = None, marker: Optional[str] = None,
                     disruptive: Optional[bool] = None) -> None:
        """Um experimento de campanha num laboratório recriado: up -> verify (portão) -> limpar filtros -> pytest."""
        env = self.lab_name(topo)
        if not self.wait_gns3(topo, tag):
            self.note(tag, "CAMP", env, FAILED, {"reason": f"GNS3 sem responder por {self.args.gns3_wait_min} min"})
            return
        if not self.ensure_only(topo, "CAMP"):
            self.skip_rest(env, "CAMP", [tag], "conflito de projetos no GNS3")
            return
        up = self.run(f"{tag}: up --recreate", "CAMP", env,
                      self.q(["bench", "up"], topo, "--recreate", "--label", f"camp-{re.sub(r'[^A-Za-z0-9]+', '-', tag)}"),
                      timeout=1800, mandatory=False)
        if up.status != OK and not self.args.dry_run:
            self.note(tag, "CAMP", env, FAILED, {"reason": f"'up' falhou (rc={up.rc}): veja {up.log}"})
            return
        v, _ = self.verify(f"{tag}: verify", "CAMP", topo, mandatory=False)
        if v.status != OK and not self.args.dry_run:
            self.note(tag, "CAMP", env, FAILED, {"reason": "verify reprovado: o laboratório não está pronto"})
            return
        self.run(f"{tag}: limpar filtros", "CAMP", env, self.q(["fault", "clear"], topo, "--all"), mandatory=False,
                 timeout=300)
        self._cleanup.append(("limpar filtros", self.q(["fault", "clear"], topo, "--all")))
        if disruptive is None:
            disruptive = campaign == "exaustao"
        if marker is None:
            marker = "campaign and disruptive" if disruptive else "campaign and not disruptive"
        st = self.pytest(tag, "CAMP", topo, marker, list(files), mandatory=False,
                         env_extra={"QNETLAB_CAMPAIGN": "1", "QNETLAB_DISRUPTIVE": "1" if disruptive else "0",
                                    **(env_extra or {})})
        st.detail["campaign"] = campaign
        self.copy_artifacts(topo)

    def run_campaigns(self) -> None:
        import random

        seed = self.args.seed if self.args.seed is not None else int(self.t0) % 100000
        rng = random.Random(seed)
        self.extra.setdefault("campaign_meta", {})["seed"] = seed
        orders: List[List[str]] = []
        for camp in self.campaigns():
            if camp == "ipsec":
                for rep in range(1, self.args.campaign_reps + 1):
                    envs = list(CAMPAIGNS["ipsec"])
                    rng.shuffle(envs)                                  # protocolo §2.4: ordem sorteada
                    orders.append([Path(t).stem for t, _ in envs])
                    for topo, files in envs:
                        self.campaign_run("ipsec", topo, files, f"ipsec rep{rep:02d} {Path(topo).stem}")
            elif camp == "exaustao":
                (r06_topo, r06), (s07_topo, s07), (r01_topo, r01) = CAMPAIGNS["exaustao"]
                for rep in range(1, self.args.exhaustion_reps + 1):
                    self.campaign_run("exaustao", r06_topo, r06, f"REDE-06 rep{rep:02d}")
                    self.campaign_run("exaustao", s07_topo, s07, f"SEG-07 rep{rep:02d}")
                    ratios = [r.strip() for r in self.args.rede01_ratios.split(",") if r.strip()]
                    rng.shuffle(ratios)
                    for ratio in ratios:
                        self.campaign_run("exaustao", r01_topo, r01, f"REDE-01 G/C={ratio} rep{rep:02d}",
                                          env_extra={"QNETLAB_REDE01_RATIOS": ratio})
            elif camp in VALIDATION:
                runs = [r for r in VALIDATION[camp] if self._wanted(r[0])]
                rng.shuffle(runs)                                      # protocolo: ordem sorteada
                for tag, topo, files, marker, disruptive, env_extra in runs:
                    self.campaign_run(camp, topo, files, tag, env_extra=env_extra, marker=marker,
                                      disruptive=disruptive)
                if camp == "rede" and self._wanted("REDE-02"):
                    topo, files = REDE02
                    for rep in range(1, self.args.rede10_reps + 1):     # REDE-10: um laboratório recriado por repetição
                        self.campaign_run(camp, topo, files, f"REDE-02 rep{rep:02d}",
                                          marker="campaign and disruptive", disruptive=True)
                    if not self.args.dry_run:
                        self.extra["rede10"] = consolidate_rede10(load_evidence(self.out, self.t0))
            else:
                known = ", ".join([*CAMPAIGNS, *VALIDATION])
                self.note(f"campanha {camp}", "CAMP", "-", FAILED, {"reason": f"campanha desconhecida (use {known})"},
                          mandatory=True)
        self.extra["campaign_meta"]["ipsec_orders"] = orders
        if not self.args.dry_run:
            self.extra["campaign"] = consolidate_campaign(load_evidence(self.out, self.t0))
            self.write_summary()

    def levels(self) -> List[str]:
        if self.args.only:
            return [x.strip().lower() for x in self.args.only.split(",") if x.strip()]
        return ["n0", "n1", "n2", "reps"]

    # ------------------------------------------------------------------ fluxo
    def plan_text(self) -> str:
        lv = self.levels()
        lines = [f"Resultados em: {self.out}", f"Níveis: {', '.join(lv)}"
                 + (" + N3 escala" if self.args.scale else "") + (f" + soak {self.args.soak_hours} h" if self.args.soak_hours else ""),
                 f"Ambientes (um por vez, recriados): {', '.join(self.envs())}"]
        deployed = [self.lab_name(t) for t in self.all_topologies() if self.deployed(t)]
        if deployed:
            lines.append(f"Serão DERRUBADOS (projetos do GNS3 removidos): {', '.join(deployed)}")
        if "reps" in lv:
            lines.append(f"FID-00: {self.args.reps} repetições no ambiente principal ({Path(self.envs()[0]).stem})")
        for c in self.campaigns():
            if c == "ipsec":
                lines.append(f"Campanha ipsec (DES-06/07): {len(CAMPAIGNS['ipsec'])} topologias x {self.args.campaign_reps} "
                             "repetições, ordem sorteada (cerca de 10 min cada)")
            elif c == "exaustao":
                lines.append(f"Campanha exaustao (REDE-06, SEG-07, REDE-01 G/C={self.args.rede01_ratios}) x "
                             f"{self.args.exhaustion_reps} (REDE-01: cerca de 1 h por razão)")
            elif c in VALIDATION:
                n = len([r for r in VALIDATION[c] if self._wanted(r[0])])
                extra = (f" + REDE-02 x {self.args.rede10_reps} (REDE-10)"
                         if c == "rede" and self._wanted("REDE-02") else "")
                lines.append(f"Campanha {c}: {n} execuções, cada uma num laboratório recriado{extra}")
        return "\n".join(lines)

    def execute(self) -> int:
        self.say("Bateria QNetLab\n" + self.plan_text())
        if not self.args.dry_run and not self.args.yes:
            if input("Continuar? [s/N] ").strip().lower() not in ("s", "sim", "y", "yes"):
                print("Abortado.")
                return 2
        try:
            if "n0" in self.levels():
                self.n0()
            if any(x in self.levels() for x in ("n1", "n2", "reps")):
                for i, topo in enumerate(self.envs()):
                    self.environment(topo, primary=(i == 0))
            if self.args.scale:
                self.scale()
            if self.args.soak_hours:
                self.soak(self.envs()[0])
            if self.campaigns():
                self.run_campaigns()
            if self.args.teardown:
                for t in self.all_topologies():
                    if self.deployed(t):
                        self.run(f"derrubar {self.lab_name(t)}", "fim", self.lab_name(t), self.q(["destroy"], t),
                                 mandatory=False, timeout=600)
        except KeyboardInterrupt:
            self.say("Interrompido: restaurando filtros e nós alterados pela bateria ...")
            for what, argv in reversed(self._cleanup):
                try:
                    subprocess.run(argv, cwd=ROOT, timeout=300, capture_output=True)
                    self.say(f"   {what}: ok")
                except (OSError, subprocess.SubprocessError) as exc:
                    self.say(f"   {what}: falhou ({exc})")
            self.extra["interrupted"] = True
            self.write_summary()
            return 130
        self.write_summary()
        bad = [s for s in self.steps if s.mandatory and s.status == FAILED]
        self.say(f"Concluída em {(time.time() - self.t0) / 60:.0f} min: {len(bad)} etapa(s) obrigatória(s) com falha. "
                 f"Resumo: {self.out / 'summary.md'}" if not self.args.dry_run else "Plano acima (nada foi executado).")
        return 1 if bad else 0

    # ------------------------------------------------------------------ resumo
    def git(self) -> Dict[str, Any]:
        try:
            commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
            dirty = bool(subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=ROOT,
                                        capture_output=True, text=True).stdout.strip())
            return {"commit": commit, "dirty": dirty}
        except OSError:
            return {}

    def write_summary(self) -> None:
        if self.args.dry_run:
            return
        data = {"started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.t0)),
                "updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "minutes": round((time.time() - self.t0) / 60, 1), "git": self.git(),
                "args": {k: v for k, v in vars(self.args).items()}, "steps": [asdict(s) for s in self.steps], **self.extra}
        (self.out / "summary.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str))
        (self.out / "summary.md").write_text(render_markdown(data))


def render_markdown(data: Dict[str, Any]) -> str:
    icon = {OK: "✅", FAILED: "❌", SKIPPED: "⏭️", INCONCLUSIVE: "⚠️", KNOWN: "🔶", PLANNED: "…"}
    g = data.get("git", {})
    lines = [f"# Bateria QNetLab — {data['started']}", "",
             f"Commit `{g.get('commit', '?')}`{' (árvore modificada)' if g.get('dirty') else ''} · "
             f"{data['minutes']} min" + (" · **interrompida**" if data.get("interrupted") else ""), "",
             "| # | Nível | Ambiente | Etapa | Resultado | Tempo | Detalhe |", "|---|---|---|---|---|---|---|"]
    for i, s in enumerate(data["steps"], 1):
        d = s.get("detail") or {}
        if "pytest" in d:
            p = d["pytest"]
            det = f"{p['passed']} ok, {p['failed']} falhas, {p['errors']} erros, {p['skipped']} pulados"
        elif "verify" in d:
            v = d["verify"]
            det = "verify ok" if v.get("_ok") else f"reprovou: {', '.join((v.get('failed') or {}).keys()) or '?'}"
            if d.get("summary"):
                det = d["summary"]
        else:
            det = d.get("summary") or d.get("reason") or ""
        lines.append(f"| {i} | {s['level']} | {s['env']} | {s['name']} | {icon.get(s['status'], '')} {s['status']}"
                     f"{'' if s['mandatory'] else ' (opcional)'} | {s['seconds']:.0f}s | {det} |")
    fails = [(s, f) for s in data["steps"] for f in ((s.get("detail") or {}).get("pytest") or {}).get("failures", [])]
    if fails:
        lines += ["", "## Falhas de teste", ""]
        for s, f in fails:
            tag = f" — 🔶 achado conhecido: {f['known']}" if f.get("known") else ""
            lines.append(f"- `{f['test']}` ({s['env']}): {f['message']}{tag}")
    if data.get("campaign"):
        lines += render_campaign(data["campaign"])
    if data.get("fid00"):
        f = data["fid00"]
        lines += ["", "## FID-00 (linha de base)", "", f"- {f.get('summary')}"] + [f"- ressalva: {x}" for x in f.get("invalid", [])]
    lines += ["", "Logs de cada etapa em `logs/`; JUnit, verify, evidências, bench e capturas por ambiente.", ""]
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog="Detalhes no topo do arquivo.")
    ap.add_argument("--envs", default=",".join(DEFAULT_ENVS),
                    help="topologias, separadas por vírgula; a primeira é a principal (padrão: %(default)s)")
    ap.add_argument("--only", help="níveis: n0,n1,n2,reps (padrão: todos; 'none' = nenhum, ex.: só --campaign)")
    ap.add_argument("--reps", type=int, default=10, help="repetições da linha de base FID-00 (padrão: 10; 0 = nenhuma)")
    ap.add_argument("--kme-outage-min", type=float, default=-1,
                    help="REDE-02: minutos com o KME parado (-1 = automático, cache x lifetime + 2 min; 0 = não roda)")
    ap.add_argument("--delay-ms", type=float, default=20.0, help="FID-08 atraso por sentido (0 = não roda)")
    ap.add_argument("--scale", action="store_true", help="N3: ring6 e ring8")
    ap.add_argument("--soak-hours", type=float, default=0.0, help="N3: horas de verify periódico no ambiente principal")
    ap.add_argument("--campaign", default="", help="campanhas de experimentos: ipsec,exaustao (padrão: nenhuma)")
    ap.add_argument("--campaign-reps", type=int, default=3, help="repetições da campanha ipsec (padrão: 3)")
    ap.add_argument("--exhaustion-reps", type=int, default=1, help="repetições da campanha exaustao (padrão: 1)")
    ap.add_argument("--rede01-ratios", default="0.5,1.5", help="razões G/C do REDE-01 (padrão: %(default)s)")
    ap.add_argument("--rede10-reps", type=int, default=10,
                    help="REDE-10: repetições da REDE-02 revisada na campanha rede (padrão: 10)")
    ap.add_argument("--validation-filter", default="", metavar="REGEX",
                    help="campanhas de validação: roda só as execuções cuja etiqueta casa (ex.: 'REDE-0[235]|SEG')")
    ap.add_argument("--gns3-wait-min", type=float, default=30,
                    help="espera a API do GNS3 voltar até N min antes de cada execução de campanha (padrão: 30)")
    ap.add_argument("--scale-ring12", action="store_true", help="N3: inclui o anel de 12 sites (REDE-07/DES-02)")
    ap.add_argument("--soak-capture", action="store_true",
                    help="N3: captura os enlaces de todos os túneis durante o soak (rekeys, colisões, antecipação)")
    ap.add_argument("--governor-ab", default="",
                    help="FID-00: alterna o governador da CPU entre as repetições, ex.: powersave,performance")
    ap.add_argument("--governor-cmd", default="sudo -n cpupower frequency-set -g {gov}",
                    help="comando que troca o governador ({gov} é substituído; padrão: %(default)s)")
    ap.add_argument("--seed", type=int, help="semente do sorteio da ordem das campanhas (padrão: derivada da hora)")
    ap.add_argument("--strict", action="store_true", help="achados conhecidos contam como falha")
    ap.add_argument("--teardown", action="store_true", help="derruba todos os laboratórios no fim")
    ap.add_argument("--workdir", default="build", help="diretório de artefatos do qnetlab (padrão: build)")
    ap.add_argument("--results", help="diretório de resultados (padrão: results/battery-<UTC>)")
    ap.add_argument("--dry-run", action="store_true", help="só mostra o plano")
    ap.add_argument("-y", "--yes", action="store_true", help="não pergunta antes de derrubar/subir laboratórios")
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    for t in [*args.envs.split(","), *(SCALE_ENVS if args.scale else [])]:
        if t.strip() and not (ROOT / t.strip()).exists():
            print(f"Topologia não encontrada: {t}", file=sys.stderr)
            return 2
    return Battery(args).execute()


if __name__ == "__main__":
    sys.exit(main())
