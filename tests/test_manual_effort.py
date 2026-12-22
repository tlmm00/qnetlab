"""scripts/manual_effort.py (DES-08): registro da montagem manual e comparação com o bench up, sem laboratório."""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("manual_effort", ROOT / "scripts" / "manual_effort.py")
M = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(M)


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def _record(clock, script):
    r = M.Recorder("P1", "topologies/ring4.yaml", clock=clock)
    for dt, line in script:
        clock.t += dt
        r.handle(line)
    return r.data


def test_recorder_counts_stages_interventions_errors_and_pauses():
    c = Clock()
    data = _record(c, [(0, "s projeto e nós"), (10, "i 3"), (5, "i"), (60, "e nó errado"), (0, "p"), (500, "p"),
                       (25, "s enlaces"), (40, "i 8"), (20, "q")])
    s = M.summarize_manual(data)
    assert s["total_s"] == 160.0                           # 500 s pausados não contam
    assert s["interventions"] == 12 and s["errors"] == 1
    assert s["stages"]["projeto e nós"] == {"s": 100.0, "interventions": 4, "errors": 1}
    assert s["stages"]["enlaces"]["s"] == 60.0


def test_compare_requires_verified_manual_runs():
    c = Clock()
    manual = []
    for total in (3000, 3600, 4200):
        d = _record(c, [(0, "s tudo"), (10, "i 200"), (total - 10, "q")])
        d["verify_ok"] = True
        manual.append(d)
    bad = _record(c, [(0, "s tudo"), (100, "q")])
    bad["verify_ok"] = False
    bench = [{"stages": [{"stage": "deploy", "seconds": 40.0}, {"stage": "verify", "seconds": 37.0}],
              "verify_ok": True}]
    res = M.compare(manual + [bad], bench)
    assert res["manual_valid"] == 3 and res["manual_total_s_median"] == 3600
    assert res["qnetlab_total_s_median"] == 77.0 and res["passed"] is True
    assert res["manual_extrapolated_s"][8] == 7200.0
