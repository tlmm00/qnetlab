#!/usr/bin/env python3
"""DES-08 — esforço da montagem MANUAL do ``qkd-ring4`` pela interface do GNS3, para comparar com o QNetLab.

Protocolo (docs/15-manual-baseline.md): o participante segue o roteiro de montagem; este cronômetro registra cada
etapa, cada intervenção humana e cada erro que exigiu retrabalho. No fim, a montagem só conta se o MESMO
``qnetlab verify`` do framework aprovar o laboratório montado à mão.

    python scripts/manual_effort.py record --participant P1          # cronômetro interativo
    python scripts/manual_effort.py compare results/manual-*.json --bench build/qkd-ring4/bench/up-*.json

Teclas no modo ``record`` (seguidas de Enter):

    s <etapa>   começa a etapa (fecha a anterior)      i [n]   n intervenções (padrão 1: um comando, clique, arrasto)
    e <nota>    erro que exigiu retrabalho             p       pausa / retoma (o tempo pausado não conta)
    q           termina e grava o JSON

Uma "intervenção" é uma ação humana atômica: um comando digitado ou colado no console, um clique ou arrasto na
interface, um arquivo editado e salvo. A mesma definição vale para o QNetLab (``make up`` = 1 intervenção).
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

ROOT = Path(__file__).resolve().parents[1]

STAGES = ["projeto e nós", "enlaces", "inicialização", "gerenciamento (console)", "atualização do RouterOS",
          "PKI e certificados", "KMEs", "endereçamento", "OSPF", "IPsec/PPK", "verificação"]


# ------------------------------------------------------------------------------------------------ registro
class Recorder:
    def __init__(self, participant: str, topology: str, clock=time.time):
        self.clock = clock
        self.data: Dict[str, Any] = {"participant": participant, "topology": topology,
                                     "started": clock(), "events": []}
        self.paused_at: Optional[float] = None
        self.paused_total = 0.0

    def _ev(self, kind: str, **kw: Any) -> None:
        self.data["events"].append({"t": round(self.clock() - self.data["started"] - self.paused_total, 3),
                                    "kind": kind, **kw})

    def handle(self, line: str) -> bool:
        """Processa uma linha; devolve False quando a gravação termina."""
        cmd, _, arg = line.strip().partition(" ")
        if cmd == "p":
            if self.paused_at is None:
                self.paused_at = self.clock()
                self._ev("pause")
            else:
                self.paused_total += self.clock() - self.paused_at
                self.paused_at = None
                self._ev("resume")
            return True
        if self.paused_at is not None:
            return True                                    # nada conta enquanto pausado
        if cmd == "s":
            self._ev("stage", name=arg or "?")
        elif cmd == "i":
            self._ev("intervention", n=int(arg) if arg.strip().isdigit() else 1)
        elif cmd == "e":
            self._ev("error", note=arg)
        elif cmd == "q":
            self._ev("end")
            return False
        return True


def summarize_manual(rec: Dict[str, Any]) -> Dict[str, Any]:
    ev = rec["events"]
    end = next((e["t"] for e in reversed(ev) if e["kind"] == "end"), ev[-1]["t"] if ev else 0.0)
    stages: Dict[str, Dict[str, float]] = {}
    cur, t_cur = None, 0.0
    for e in ev:
        if e["kind"] in ("stage", "end"):
            if cur is not None:
                st = stages.setdefault(cur, {"s": 0.0, "interventions": 0, "errors": 0})
                st["s"] = round(st["s"] + e["t"] - t_cur, 3)
            if e["kind"] == "stage":
                cur, t_cur = e["name"], e["t"]
        elif cur is not None and e["kind"] == "intervention":
            stages.setdefault(cur, {"s": 0.0, "interventions": 0, "errors": 0})["interventions"] += e.get("n", 1)
        elif cur is not None and e["kind"] == "error":
            stages.setdefault(cur, {"s": 0.0, "interventions": 0, "errors": 0})["errors"] += 1
    return {"participant": rec.get("participant"), "topology": rec.get("topology"), "total_s": round(end, 3),
            "interventions": sum(e.get("n", 1) for e in ev if e["kind"] == "intervention"),
            "errors": sum(1 for e in ev if e["kind"] == "error"), "stages": stages,
            "verify_ok": rec.get("verify_ok")}


def summarize_bench(report: Dict[str, Any]) -> Dict[str, Any]:
    """Relatório ``bench up`` do QNetLab (DES-03): tempo total e por etapa; 1 intervenção (o comando)."""
    raw = report.get("stages") or []
    stages = ({s["stage"]: s.get("seconds") for s in raw if isinstance(s, dict) and "stage" in s}
              if isinstance(raw, list) else dict(raw))
    total = report.get("total_seconds") or (round(sum(v for v in stages.values() if isinstance(v, (int, float))), 3)
                                            or None)
    return {"total_s": total, "interventions": 1, "errors": 0, "stages": stages,
            "verify_ok": report.get("verify_ok")}


def compare(manual: Sequence[Dict[str, Any]], bench: Sequence[Dict[str, Any]], sites: int = 4) -> Dict[str, Any]:
    """Critério da DES-08 (registrado antes): mediana do tempo total E das intervenções do QNetLab menores que as da
    montagem manual, contando só as montagens manuais aprovadas pelo ``verify``."""
    m = [summarize_manual(r) for r in manual]
    valid = [x for x in m if x.get("verify_ok") is True]
    b = [summarize_bench(r) for r in bench]
    med = lambda xs: statistics.median(xs) if xs else None          # noqa: E731
    out = {"manual": m, "manual_valid": len(valid), "bench": b,
           "manual_total_s_median": med([x["total_s"] for x in valid]),
           "manual_interventions_median": med([x["interventions"] for x in valid]),
           "manual_errors_median": med([x["errors"] for x in valid]),
           "qnetlab_total_s_median": med([x["total_s"] for x in b if x["total_s"]]),
           "qnetlab_interventions": 1}
    if out["manual_total_s_median"] and out["qnetlab_total_s_median"]:
        per_site = out["manual_total_s_median"] / sites
        out["manual_extrapolated_s"] = {n: round(per_site * n, 1) for n in (6, 8, 12)}
        out["passed"] = (out["qnetlab_total_s_median"] < out["manual_total_s_median"]
                         and out["qnetlab_interventions"] < (out["manual_interventions_median"] or 0))
    else:
        out["passed"] = None
    return out


# ------------------------------------------------------------------------------------------------ CLI
def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("record", help="cronômetro interativo da montagem manual")
    r.add_argument("--participant", required=True)
    r.add_argument("--topology", default="topologies/ring4.yaml")
    r.add_argument("--out", default=str(ROOT / "results"))
    r.add_argument("--verify", action="store_true", help="roda 'qnetlab verify' no fim e grava o resultado")
    c = sub.add_parser("compare", help="compara montagens manuais com relatórios 'bench up' (DES-03)")
    c.add_argument("manual", nargs="+")
    c.add_argument("--bench", nargs="+", required=True)
    c.add_argument("--sites", type=int, default=4)
    args = ap.parse_args(argv)

    if args.cmd == "compare":
        res = compare([json.loads(Path(p).read_text()) for p in args.manual],
                      [json.loads(Path(p).read_text()) for p in args.bench], args.sites)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["passed"] else 1

    rec = Recorder(args.participant, args.topology)
    print("Etapas sugeridas: " + " | ".join(STAGES))
    print("s <etapa> · i [n] · e <nota> · p (pausa) · q (fim)")
    try:
        while rec.handle(input("> ")):
            pass
    except (EOFError, KeyboardInterrupt):
        rec.handle("q")
    if args.verify:
        import subprocess
        res = subprocess.run([sys.executable, "-m", "qnetlab.cli", "verify", "-t", args.topology],
                             cwd=ROOT, capture_output=True, text=True)
        rec.data["verify_ok"] = res.returncode == 0
        rec.data["verify_tail"] = (res.stdout + res.stderr)[-2000:]
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"manual-{args.participant}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.json"
    path.write_text(json.dumps(rec.data, indent=2, ensure_ascii=False))
    print(json.dumps(summarize_manual(rec.data), indent=2, ensure_ascii=False))
    print(f"gravado em {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
