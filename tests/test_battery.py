"""scripts/run_battery.py: avaliações puras, plano (--dry-run) e fluxo com uma CLI falsa (sem GNS3)."""
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("run_battery", ROOT / "scripts" / "run_battery.py")
B = importlib.util.module_from_spec(_spec)
sys.modules["run_battery"] = B
_spec.loader.exec_module(B)


@pytest.mark.parametrize("text, secs", [("1m", 60), ("30s", 30), ("1h", 3600), ("00:01:30", 90), ("2d", 172800)])
def test_lifetime_s(text, secs):
    assert B.lifetime_s(text) == secs


def test_lifetime_s_rejects_garbage():
    with pytest.raises(ValueError):
        B.lifetime_s("um minuto")


def _junit(tmp_path, cases):
    xml = ['<testsuites><testsuite name="pytest">']
    for name, kind, msg in cases:
        body = {"pass": "", "fail": f'<failure message="{msg}">trace</failure>',
                "skip": f'<skipped message="{msg}"/>', "error": f'<error message="{msg}"/>'}[kind]
        xml.append(f'<testcase classname="tests.lab.x" name="{name}">{body}</testcase>')
    xml.append("</testsuite></testsuites>")
    p = tmp_path / "j.xml"
    p.write_text("".join(xml))
    return p


def test_parse_junit_counts_and_known_findings(tmp_path):
    j = B.parse_junit(_junit(tmp_path, [
        ("test_a", "pass", ""), ("test_b", "skip", "inconclusivo"),
        ("test_fid08_loss_is_applied_once_per_direction[1.0-tunnel]", "fail", "modelo double"),
        ("test_c", "error", "boom")]))
    assert (j["passed"], j["skipped"], j["failed"], j["errors"], j["tests"]) == (1, 1, 1, 1, 4)
    known = {f["test"].split("::")[1]: f["known"] for f in j["failures"]}
    assert "ubridge" in known["test_fid08_loss_is_applied_once_per_direction[1.0-tunnel]"]
    assert known["test_c"] is None
    assert B.parse_junit(tmp_path / "nao-existe.xml")["tests"] == 0


AFFECTED = ["MKT12", "MKT21", "MKT22", "MKT31"]        # site 2 do ring4 + pontas opostas dos túneis dele


@pytest.mark.parametrize("rc, failed, status", [
    (3, AFFECTED, B.OK),                         # bateria de 02/12: detecção correta (o 1º avaliador dizia "falhou")
    (0, [], B.INCONCLUSIVE),                     # cache ainda cobria os rekeys (o que aconteceu em 24/11)
    (3, ["MKT21", "MKT12"], B.INCONCLUSIVE),
    (3, AFFECTED + ["MKT11"], B.FAILED),
])
def test_evaluate_kme_outage(rc, failed, status):
    rep = {"_ok": rc == 0, "_summary": {"failed": {n: ["IPsec: ..."] for n in failed}}}
    assert B.evaluate_kme_outage(rep, rc, AFFECTED)[0] == status


def test_kme_outage_expects_site_chrs_and_tunnel_peers(tmp_path, monkeypatch):
    bat = B.Battery(_args(tmp_path, "--dry-run", "--envs", "topologies/ring4.yaml", "--only", "n2", "--delay-ms", "0"),
                    runner=lambda *a, **k: None)
    seen = {}
    monkeypatch.setattr(B, "evaluate_kme_outage", lambda rep, rc, exp: seen.setdefault("exp", exp) and (B.OK, ""))
    monkeypatch.setattr(B.time, "sleep", lambda s: None)
    bat.args.dry_run = False                      # só o cálculo do conjunto; os comandos são falsos
    bat.verify = lambda *a, **k: (B.Step("v", "N2", "x", rc=3), {})
    bat.run = lambda *a, **k: B.Step("r", "N2", "x", status=B.OK)
    bat.kme_outage("topologies/ring4.yaml")
    assert seen["exp"] == AFFECTED


def _summary(cross, other):
    probes = [{"src": "NODE1", "dst": "NODE2", "rtt_p50_ms": cross}, {"src": "NODE2", "dst": "NODE1", "rtt_p50_ms": cross}]
    probes += [{"src": "NODE3", "dst": "NODE4", "rtt_p50_ms": other}, {"src": "NODE4", "dst": "NODE1", "rtt_p50_ms": other}]
    return {"probes": probes}


def test_evaluate_delay_matches_24_nov_result():
    status, d = B.evaluate_delay(_summary(45.1, 4.3), ("NODE1", "NODE2"), 20)   # +40,8 ms medido em 24/11
    assert status == B.OK and d["delta_ms"] == pytest.approx(40.8) and d["error_pct"] == 2.0
    assert B.evaluate_delay(_summary(25.0, 4.3), ("NODE1", "NODE2"), 20)[0] == B.FAILED
    assert B.evaluate_delay({"probes": []}, ("NODE1", "NODE2"), 20)[0] == B.INCONCLUSIVE


def test_rep_stats():
    s = B.rep_stats([4.2, 4.6, 4.6, 4.5])
    assert s["n"] == 4 and s["p50_median_ms"] == 4.55 and 0 < s["cv_pct"] < 5
    assert B.rep_stats([]) == {}


# ------------------------------------------------------------------------------------------- fluxo
def _args(tmp_path, *extra):
    return B.build_parser().parse_args(["--workdir", str(tmp_path / "build"), "--results", str(tmp_path / "res"),
                                        "--yes", *extra])


def test_dry_run_plans_everything_and_executes_nothing(tmp_path, monkeypatch, capsys):
    def boom(*a, **k):
        raise AssertionError("o --dry-run não pode executar comandos")
    monkeypatch.setattr(subprocess, "Popen", boom)
    bat = B.Battery(_args(tmp_path, "--dry-run", "--reps", "2"), runner=boom)
    assert bat.execute() == 0
    names = [(s.env, s.name) for s in bat.steps]
    assert ("offline", "suíte offline") in names
    assert ("qkd-ring4", "bench up --recreate") in names and ("qkd-ring4-control", "bench up --recreate") in names
    assert ("qkd-ring4", "FID-00 rep02 carga") in names and ("qkd-ring4-control", "FID-00 rep01 carga") not in names
    assert any(n.startswith("REDE-02 parar KME2") for _, n in names)                 # site 2 do anel
    assert ("qkd-ring4", "FID-08 aplicar atraso") in names
    assert not (tmp_path / "res").exists()
    assert "(plano)" in capsys.readouterr().out


def _marker(argv):
    """Valor do último ``-m`` (o primeiro é o de ``python -m pytest``)."""
    idx = [i for i, a in enumerate(argv) if a == "-m"]
    return argv[idx[-1] + 1] if len(idx) > 1 else ""


class FakeCli:
    """Responde como a CLI do qnetlab e o pytest: grava JUnit, devolve verify em JSON, registra a ordem."""

    def __init__(self, verify_ok=True, fid08_fails=True):
        self.calls, self.verify_ok, self.fid08_fails = [], verify_ok, fid08_fails

    def __call__(self, argv, **kw):
        self.calls.append(argv)
        out, rc = "", 0
        if "pytest" in argv:
            junit = Path(next(a for a in argv if a.startswith("--junitxml=")).split("=", 1)[1])
            cases = '<testcase classname="t" name="test_ok"/>'
            marker = _marker(argv)
            if marker.startswith("campaign"):
                self.campaign(argv, kw.get("env") or {}, junit)
                return subprocess.CompletedProcess(argv, 0, "", "")
            if marker.startswith("disruptive") and self.fid08_fails:
                cases += ('<testcase classname="t" name="test_fid08_loss_is_applied_once_per_direction[1.0-tunnel]">'
                          '<failure message="double"/></testcase>')
                rc = 1
            junit.write_text(f"<testsuites><testsuite>{cases}</testsuite></testsuites>")
        elif argv[3] == "run":                         # [python, -m, qnetlab.cli, run, -t, topo, -w, work]
            work = Path(argv[argv.index("-w") + 1]) / ("qkd-ring4-control" if "control" in argv[5] else "qkd-ring4")
            (work / "plots").mkdir(parents=True, exist_ok=True)
            (work / "output").mkdir(parents=True, exist_ok=True)
            (work / "output" / "output.tar.gz").write_bytes(b"tar")
            (work / "plots" / "summary.json").write_text(json.dumps(_summary(4.6, 4.4)))
        elif "verify" in argv:
            out = json.dumps({"_ok": self.verify_ok, "_summary": {"failed": {} if self.verify_ok else {"MKT11": ["x"]}}})
            rc = 0 if self.verify_ok else 3
        return subprocess.CompletedProcess(argv, rc, out, "")


    def campaign(self, argv, env, junit):
        """Grava uma evidência de campanha como o harness faria (no build/<lab>/evidence)."""
        topo = env["QNETLAB_TOPOLOGY"]
        lab = "qkd-" + Path(topo).stem
        ev = Path(env["QNETLAB_WORKDIR"]) / lab / "evidence"
        ev.mkdir(parents=True, exist_ok=True)
        n = len(list(ev.glob("*.json")))
        if any("des07" in a for a in argv):
            rec = {"id": "DES-07", "test": "t::test_des07", "outcome": "passed", "environment": {"lab": lab},
                   "results": {"ppk_mode": "qkd", "rekeys": {"count": 3, "rtt_p50_ms": 12.0, "rtt_max_ms": 20.0,
                                                               "collisions": 0}, "ping": {"longest_outage_s": 0.0}}}
        elif any("rede01" in a for a in argv):
            rec = {"id": "REDE-01", "test": "t::test_rede01[0.5]", "outcome": "failed", "environment": {"lab": lab},
                   "results": {"ratio_target": float(env.get("QNETLAB_REDE01_RATIOS", "0.5")),
                               "links": [{"link": "KME1-KME2", "ratio": 0.52, "first_down_s": 900}]}}
        else:
            rec = None
        if rec:
                (ev / f"{rec['id']}-{n}.json").write_text(json.dumps(rec))
        junit.write_text('<testsuites><testsuite><testcase classname="t" name="test_x"/></testsuite></testsuites>')


@pytest.fixture()
def quiet(monkeypatch):
    monkeypatch.setattr(B.Battery, "rival_projects", lambda self, topo: [])
    monkeypatch.setattr(B.Battery, "git", lambda self: {"commit": "abc1234", "dirty": False})
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: type("P", (), {"wait": lambda self, timeout=None: 0})())


def test_full_run_with_known_finding_passes(tmp_path, quiet):
    cli = FakeCli()
    bat = B.Battery(_args(tmp_path, "--envs", "topologies/ring4.yaml", "--reps", "1", "--kme-outage-min", "0",
                          "--delay-ms", "0"), runner=cli)
    assert bat.execute() == 0
    st = {s.name: s.status for s in bat.steps}
    assert st["N2 testes"] == B.KNOWN and st["N1 testes"] == B.OK and st["verify inicial"] == B.OK
    assert st["FID-00 repetições"] == B.OK and (tmp_path / "res" / "qkd-ring4" / "reps" / "rep01.tar.gz").exists()
    md = (tmp_path / "res" / "summary.md").read_text()
    assert "achado conhecido" in md and "ubridge" in md
    order = [" ".join(a) for a in cli.calls]
    i_up = next(i for i, a in enumerate(order) if "bench up" in a)
    i_clear = next(i for i, a in enumerate(order) if "fault clear" in a)
    i_n1 = next(i for i, a in enumerate(order) if "lab and not disruptive" in a)
    assert i_up < i_clear < i_n1                                          # filtros limpos antes dos testes


def test_strict_turns_known_finding_into_failure(tmp_path, quiet):
    bat = B.Battery(_args(tmp_path, "--envs", "topologies/ring4.yaml", "--only", "n2", "--strict",
                          "--kme-outage-min", "0", "--delay-ms", "0"), runner=FakeCli())
    assert bat.execute() == 1


def test_failed_verify_abandons_the_environment(tmp_path, quiet):
    cli = FakeCli(verify_ok=False)
    bat = B.Battery(_args(tmp_path, "--envs", "topologies/ring4.yaml", "--only", "n1,n2"), runner=cli)
    assert bat.execute() == 1
    st = {s.name: s.status for s in bat.steps}
    assert st["verify inicial"] == B.FAILED and st["N1 testes"] == B.SKIPPED and st["N2 testes"] == B.SKIPPED
    assert not any("pytest" in a for a in cli.calls)                      # nenhum teste rodou em laboratório quebrado


def test_other_deployed_labs_are_destroyed_first(tmp_path, quiet):
    st = tmp_path / "build" / "qkd-ring4" / "state.json"
    st.parent.mkdir(parents=True)
    st.write_text(json.dumps({"project_id": "abc"}))                      # ring4 no ar
    cli = FakeCli()
    bat = B.Battery(_args(tmp_path, "--envs", "topologies/ring4-control.yaml", "--only", "n1"), runner=cli)
    bat.execute()
    first = " ".join(cli.calls[0])
    assert "destroy" in first and "ring4.yaml" in first


# ------------------------------------------------------------------------------------------- campanhas
def test_campaign_dry_run_plans_each_experiment_in_a_recreated_lab(tmp_path, capsys):
    bat = B.Battery(_args(tmp_path, "--dry-run", "--only", "none", "--campaign", "ipsec,exaustão", "--campaign-reps", "2",
                          "--rede01-ratios", "0.5,1.5", "--seed", "7"), runner=lambda *a, **k: None)
    assert bat.execute() == 0
    names = [(s.env, s.name) for s in bat.steps]
    ups = [n for _, n in names if n.endswith("up --recreate")]
    assert len([n for n in ups if n.startswith("ipsec")]) == 2 * len(B.CAMPAIGNS["ipsec"])
    assert {n for n in ups if not n.startswith("ipsec")} == {"REDE-06 rep01: up --recreate", "SEG-07 rep01: up --recreate",
                                                           "REDE-01 G/C=0.5 rep01: up --recreate",
                                                           "REDE-01 G/C=1.5 rep01: up --recreate"}
    assert not any(n == "suíte offline" for _, n in names)                      # --only none
    orders = bat.extra["campaign_meta"]["ipsec_orders"]
    assert len(orders) == 2 and sorted(orders[0]) == sorted(orders[1])
    again = B.Battery(_args(tmp_path, "--dry-run", "--only", "none", "--campaign", "ipsec", "--campaign-reps", "2",
                            "--seed", "7"), runner=lambda *a, **k: None)
    again.execute()
    assert again.extra["campaign_meta"]["ipsec_orders"] == orders               # semente fixa: mesma ordem


def test_campaign_flow_runs_pytest_with_campaign_env_and_consolidates(tmp_path, quiet):
    cli = FakeCli()
    bat = B.Battery(_args(tmp_path, "--only", "none", "--campaign", "ipsec,exaustao", "--campaign-reps", "1",
                          "--rede01-ratios", "0.5", "--seed", "1"), runner=cli)
    calls = []
    orig = cli.__call__

    def spy(argv, **kw):
        calls.append((argv, kw.get("env") or {}))
        return orig(argv, **kw)
    bat.runner = spy
    assert bat.execute() == 0
    py = [(a, e) for a, e in calls if "pytest" in a]
    assert all(e["QNETLAB_CAMPAIGN"] == "1" for _, e in py)
    rede01 = next(e for a, e in py if any("rede01" in x for x in a))
    assert rede01["QNETLAB_REDE01_RATIOS"] == "0.5" and rede01["QNETLAB_DISRUPTIVE"] == "1"
    des = next(a for a, e in py if any("des07" in x for x in a))
    assert _marker(des) == "campaign and not disruptive"
    c = bat.extra["campaign"]
    assert c["outcomes"]["DES-07"] == {"passed": 4} and c["outcomes"]["REDE-01"] == {"failed": 1}
    assert {r["lab"] for r in c["des07"]} == {"qkd-ring4", "qkd-ring4-control", "qkd-ring4-ppk-none", "qkd-ring4-ppk-static"}
    md = (tmp_path / "res" / "summary.md").read_text()
    assert "## Campanhas" in md and "DES-07 — rekey" in md and "REDE-01 — esgotamento" in md


def test_consolidate_campaign_des06_paired_overhead_and_rede06():
    recs = []
    for rep, diff in enumerate((0.30, 0.25, 0.35)):
        recs.append({"id": "DES-06", "_lab": "qkd-ring4-control", "outcome": "passed", "test": "t::lat[1400]",
                     "results": {"ip_size_bytes": 1400,
                                 "per_kind": {"tunnel": {"rounds_p50_ms": [2.9, 3.0]}, "clear": {"rounds_p50_ms": [2.6, 2.7]}},
                                 "overhead_ms": {"p50": {"n": 2, "median_diff": diff}}}})
    recs.append({"id": "DES-06", "_lab": "qkd-ring4-plain", "outcome": "passed", "test": "t::udp[50.0]",
                 "results": {"offered_mbps": 50.0, "per_kind": {"clear": {"runs": [{"mbps": 49.9, "lost_pct": 0.0,
                                                                                    "jitter_ms": 0.1}]}}}})
    recs.append({"id": "REDE-06", "_lab": "qkd-ring4-scarce", "outcome": "passed", "test": "t::r06[15s]",
                 "results": {"lifetime": "15s", "per_tunnel": {"A": {"keys_per_nominal_rekey": 1.1, "ping": {"longest_outage_s": 0.05}},
                                                               "B": {"keys_per_nominal_rekey": 1.3, "ping": {"longest_outage_s": 0.2}}},
                             "rekeys_on_captured_link": {"collisions": 2},
                             "resources": {"saturation": {"host_cpu_p95": 70.0}}}})
    c = B.consolidate_campaign(recs)
    lat = {(r["kind"]): r for r in c["des06_latency"]}
    assert lat["tunnel"]["rounds"] == 6 and lat["tunnel"]["rtt_p50_ms"] == pytest.approx(2.95)
    assert c["des06_paired_overhead_ms"] == [{"ip_size": 1400, "reps": 3, "median": 0.3, "min": 0.25, "max": 0.35}]
    assert c["des06_udp"][0]["mbps"] == 49.9
    r06 = c["rede06"][0]
    assert (r06["lifetime"], r06["keys_per_rekey"], r06["collisions"], r06["longest_outage_s"]) == ("15s", 1.2, 2, 0.2)
    lines = "\n".join(B.render_campaign(c))
    assert "Sobrecarga pareada" in lines and "REDE-06" in lines


# ------------------------------------------------------------------------------- validação (plano de ação)
def test_validation_campaigns_plan_one_recreated_lab_per_run(tmp_path):
    bat = B.Battery(_args(tmp_path, "--dry-run", "--only", "none", "--campaign", "fidelidade,segurança,rede",
                          "--rede10-reps", "3", "--seed", "3"), runner=lambda *a, **k: None)
    assert bat.execute() == 0
    ups = [s.name for s in bat.steps if s.name.endswith("up --recreate")]
    expected = sum(len(v) for v in B.VALIDATION.values()) + 3
    assert len(ups) == expected
    assert len([n for n in ups if n.startswith("REDE-02 rep")]) == 3
    assert any(n.startswith("FID-04 ring4-life30s") for n in ups) and any(n.startswith("SEG disruptivos") for n in ups)


def test_validation_files_and_topologies_exist():
    for runs in B.VALIDATION.values():
        for _tag, topo, files, _m, _d, _e in runs:
            assert (ROOT / topo).exists(), topo
            for f in files:
                assert (ROOT / f.split("::")[0]).exists(), f
    assert (ROOT / B.REDE02[0]).exists()


def test_consolidate_rede10_reports_cv_and_failed_sets():
    recs = [{"id": "REDE-02", "results": {"time_to_failure_s": {"MKT21": t, "MKT12": t + 30}, "recovery_s": r}}
            for t, r in ((300, 10), (330, 12), (315, 11))]
    recs.append({"id": "REDE-02", "results": {"time_to_failure_s": {"MKT21": 310}, "recovery_s": 9}})
    c = B.consolidate_rede10(recs)
    assert c["n"] == 4 and c["same_failed_set"] is False
    assert c["time_to_failure"]["MKT21"]["n"] == 4 and c["time_to_failure"]["MKT21"]["cv_pct"] < 5
    assert c["recovery"]["median"] == 10.5


def test_validation_filter_reruns_only_the_matching_runs(tmp_path):
    bat = B.Battery(_args(tmp_path, "--dry-run", "--only", "none", "--campaign", "fidelidade,seguranca,rede",
                          "--rede10-reps", "2", "--validation-filter", "REDE-0[23]|SEG disruptivos|FID-03 ring4$",
                          "--seed", "5"), runner=lambda *a, **k: None)
    assert bat.execute() == 0
    ups = sorted(s.name for s in bat.steps if s.name.endswith("up --recreate"))
    assert ups == ["FID-03 ring4: up --recreate", "REDE-02 rep01: up --recreate", "REDE-02 rep02: up --recreate",
                   "REDE-03: up --recreate", "SEG disruptivos: up --recreate"]
