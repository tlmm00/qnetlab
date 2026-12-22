"""KML: modelo de geração do KMS-sim, leitura dos pools/CHRs, ajuste do KME e análise do esgotamento (sem laboratório)."""
import json
import types

import pytest

from qnetlab.addressing import build_plan
from qnetlab.config import load_topology
from qnetlab.errors import RouterOsError
from qnetlab.telemetry.kml import (KmlProbe, KmlSampler, analyze_exhaustion, generation_rates, kma_links,
                                   link_series, params_for_rate, predicted_exhaustion_s, rate, retune_kme)


@pytest.fixture(scope="module")
def ring4(ring4_path):
    topo = load_topology(ring4_path)
    return types.SimpleNamespace(topo=topo, plan=build_plan(topo))


def test_kma_links_pair_each_kme_link_with_the_tunnel_between_the_same_sites(ring4):
    links = kma_links(ring4.plan)
    assert len(links) == 4
    for l in links:
        assert l.tunnel and len(l.chrs) == 2
        sites = {ring4.plan.chr(c).site for c in l.chrs}
        assert sites == {l.site_a, l.site_b}
        assert l.generator_id == min(l.id_a, l.id_b)


def test_generation_rates_follow_the_kms_sim_schedule(ring4):
    links = kma_links(ring4.plan)
    rates = generation_rates(links, 5, 0.5)
    load = {}
    for l in links:
        load[l.generator_id] = load.get(l.generator_id, 0) + 1
    for l in links:
        n = load[l.generator_id]
        assert rates[l.label] == pytest.approx(10 / (5 + n * 9 * 0.5))
    assert sorted(load.values()) == [1, 1, 2]          # num anel, o KME de menor ID gera para os dois vizinhos


def test_params_for_rate_inverts_the_model(ring4):
    links = kma_links(ring4.plan)
    target = 1.1 / 60                                   # 1,1 chave/min por par
    per_kme = {}
    for gid in {l.generator_id for l in links}:
        n = sum(1 for l in links if l.generator_id == gid)
        per_kme[gid] = params_for_rate(target, n)
    rates = generation_rates(links, 0, 0, per_kme=per_kme)
    assert all(r == pytest.approx(target, rel=1e-3) for r in rates.values())
    with pytest.raises(ValueError):
        params_for_rate(0, 1)


def test_predicted_exhaustion_and_rate():
    assert predicted_exhaustion_s(30, 0.5 / 60, 1.0 / 60) == pytest.approx(3600)
    assert predicted_exhaustion_s(30, 1.0, 1.0) is None
    assert rate([(0, 0), (10, 5), (20, 10)]) == pytest.approx(0.5)
    assert rate([(0, 1)]) is None and rate([(5, 1), (5, 2)]) is None


# ------------------------------------------------------------------------------------------- observação
class FakeDocker:
    def __init__(self, pools):
        self.pools, self.calls = pools, []

    def exec(self, node, argv, timeout=60):
        self.calls.append((node, argv))
        if argv == ["true"]:
            return ""
        if "sqlite3" in argv[2]:
            rows = [[peer, st, n] for peer, d in self.pools.get(node, {}).items() for st, n in d.items()]
            return json.dumps(rows)
        return json.dumps({"sync_interval_s": 5, "generation_delay_s": 0.5})


class FakeRouter:
    def __init__(self, name, ring4, broken=False):
        self.name, self.ring4, self.broken = name, ring4, broken

    def qkd_status(self):
        if self.broken:
            raise RouterOsError("sem REST")
        return {"cache-state": "7", "total-keys-received": "42"}

    def ipsec_active_peers(self):
        t = self.ring4.plan.tunnel_of(self.name)
        return [{"remote-address": str(t.remote_addr(self.name)), "state": "established", "ppk": "true"},
                {"remote-address": "192.0.2.1", "state": "established", "ppk": "false"}]


def test_probe_sample_reads_pools_and_tunnel_peers(ring4):
    l = kma_links(ring4.plan)[0]
    other = l.id_b if l.generator == l.kme_a else l.id_a
    docker = FakeDocker({l.generator: {other: {"synchronized": 12, "used": 30}}})
    lab = types.SimpleNamespace(plan=ring4.plan, topo=ring4.topo)
    broken = l.chrs[0]
    probe = KmlProbe(lab, router_factory=lambda n: FakeRouter(n, ring4, broken=(n == broken)), docker=docker)
    s = probe.sample()
    assert s["pools"][l.generator] == {other: {"synchronized": 12, "used": 30}}
    r = s["routers"][l.chrs[1]]
    assert (r["cache"], r["received"], r["established"], r["ppk"]) == (7, 42, True, True)   # peer certo, não o outro
    assert "error_qkd" in s["routers"][broken] and s["routers"][broken]["established"] is True
    assert len(s["routers"]) == 8


def test_sampler_marks_events_and_writes_jsonl(tmp_path):
    clock = iter(range(100, 200))
    probe = types.SimpleNamespace(sample=lambda: {"ts": 1.0, "pools": {}, "routers": {}})
    sm = KmlSampler(probe, interval=0.01, path=tmp_path / "kml.jsonl", clock=lambda: next(clock))
    sm.take()
    sm.mark("retune", ratio=0.5)
    lines = [json.loads(x) for x in (tmp_path / "kml.jsonl").read_text().splitlines()]
    assert lines[0]["ts"] == 1.0 and lines[1]["event"] == "retune" and lines[1]["ratio"] == 0.5


def test_retune_rewrites_config_restarts_and_returns_old_values(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    docker = FakeDocker({})
    restarted = []
    faults = types.SimpleNamespace(node=lambda n, a: restarted.append((n, a)))
    old = retune_kme(docker, faults, "KME1", {"sync_interval_s": 54.5, "generation_delay_s": 54.5})
    assert old == {"sync_interval_s": 5, "generation_delay_s": 0.5}
    node, argv = docker.calls[0]
    assert node == "KME1" and argv[3] == "/etc/qnetlab/kme_config.yaml"
    assert json.loads(argv[4]) == {"sync_interval_s": 54.5, "generation_delay_s": 54.5}
    assert restarted == [("KME1", "stop"), ("KME1", "start")]          # stop+start; 'reload' do GNS3 quebrou o KME


def test_retune_script_really_edits_yaml(tmp_path):
    import subprocess
    import sys
    from qnetlab.telemetry.kml import RETUNE_SCRIPT
    p = tmp_path / "kme.yaml"
    p.write_text("listen: x\npeer_sync:\n  sync_interval_s: 5\n  generation_delay_s: 0.5\n  sync_threshold: 30\n")
    out = subprocess.run([sys.executable, "-c", RETUNE_SCRIPT, str(p), json.dumps({"sync_interval_s": 60})],
                         capture_output=True, text=True, check=True).stdout
    import yaml
    assert json.loads(out) == {"sync_interval_s": 5}
    cfg = yaml.safe_load(p.read_text())
    assert cfg["peer_sync"] == {"sync_interval_s": 60, "generation_delay_s": 0.5, "sync_threshold": 30}


# --------------------------------------------------------------------------------------------- análise
def _samples(link, other_id, timeline, other_pool=None):
    """timeline: [(ts, pool, generated_total, received, up, ppk)]; ``other_pool(ts, pool)``: pool do outro KME."""
    out = []
    other_kme = link.kme_b if link.generator == link.kme_a else link.kme_a
    gen_id = link.id_a if link.generator == link.kme_a else link.id_b
    for ts, pool, gen, rec, up, ppk in timeline:
        routers = {c: {"received": rec, "established": up, "ppk": ppk if up else None} for c in link.chrs}
        op = pool if other_pool is None else other_pool(ts, pool)
        out.append({"ts": ts, "pools": {link.generator: {other_id: {"synchronized": pool, "used": gen - pool}},
                                        other_kme: {gen_id: {"synchronized": op, "used": gen - op}}},
                    "routers": routers})
    return out


def test_analyze_exhaustion_rates_prediction_and_times(ring4):
    l = kma_links(ring4.plan)[0]
    other = l.id_b if l.generator == l.kme_a else l.id_a
    tl = []
    # aquecimento 0..600 s: consumo 1 chave/min; pool cheio (30)
    for t in range(0, 601, 60):
        tl.append((t, 30, 100 + t // 60, 10 + t // 60, True, True))
    # escassez a partir de 600 s: geração 0,5/min, consumo 1/min -> pool cai 0,5/min a partir de 30: zera em 3600 s
    pool, gen, rec = 30.0, 110.0, 20.0
    for t in range(660, 600 + 4200, 60):
        gen += 0.5
        if pool > 0:
            pool -= 0.5
            rec += 1
        else:
            rec += 0.5
        tl.append((t, int(pool), gen, rec, pool > 0, True))
    restore = 600 + 4200
    for t in range(restore, restore + 300, 60):
        tl.append((t, 10, gen + 10, rec, t >= restore + 120, True))
    res = analyze_exhaustion(_samples(l, other, tl), l, 0, 600, restore, restore + 300)
    assert res["cons_per_min"] == pytest.approx(1.0, rel=0.02)
    assert res["gen_per_min"] == pytest.approx(0.5, rel=0.05)
    assert res["ratio"] == pytest.approx(0.5, rel=0.05)
    assert res["pool_at_scarcity"] == 30
    assert res["observed_empty_s"] == pytest.approx(3600, abs=60)
    assert res["predicted_empty_s"] == pytest.approx(3600, rel=0.05)
    assert res["first_down_s"] == pytest.approx(3600, abs=60)
    assert res["recovered_after_restore_s"] == 120
    assert res["ppk_violations"] == 0 and 0.8 < res["up_fraction"] < 0.9


def test_analyze_without_outage_and_with_ppk_violation(ring4):
    l = kma_links(ring4.plan)[1]
    other = l.id_b if l.generator == l.kme_a else l.id_a
    tl = [(t, 30, 100 + t // 30, 10 + t // 60, True, t != 300) for t in range(0, 1201, 60)]
    res = analyze_exhaustion(_samples(l, other, tl), l, 0, 300, 1000, 1200)
    assert res["first_down_s"] is None and res["recovered_after_restore_s"] == 0
    assert res["predicted_empty_s"] is None and res["ratio"] == pytest.approx(2.0, rel=0.05)
    assert res["ppk_violations"] == 1
    assert all(v == [] for v in link_series([], l).values())



def test_retune_waits_until_the_container_answers(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    from qnetlab.errors import TelemetryError

    class Slow(FakeDocker):
        tries = 0

        def exec(self, node, argv, timeout=60):
            if argv == ["true"]:
                Slow.tries += 1
                if Slow.tries < 3:
                    raise TelemetryError("ainda subindo")
                return ""
            return super().exec(node, argv, timeout)
    faults = types.SimpleNamespace(node=lambda n, a: None)
    retune_kme(Slow({}), faults, "KME2", {"sync_interval_s": 60})
    assert Slow.tries == 3


def test_analyze_detects_refill_blind_generator_and_zero_generation(ring4):
    """Bateria de 08/12/2026: o gerador fica cheio (30) e não repõe; o pool do outro KME cai até zerar."""
    l = kma_links(ring4.plan)[0]
    other = l.id_b if l.generator == l.kme_a else l.id_a
    tl = [(t, 30, 41, 10 + t / 60, True, True) for t in range(0, 1801, 30)]   # gerador: 30 disponíveis sempre
    drain = lambda ts, pool: max(0, 30 - int(ts / 60))                         # noqa: E731 - outro KME: -1/min
    res = analyze_exhaustion(_samples(l, other, tl, other_pool=drain), l, 0, 300, 1700, 1800, threshold=30)
    assert res["gen_per_min"] == 0.0 and res["ratio"] == 0.0                     # G = 0 é resultado, não "sem taxa"
    assert res["refill_blind"] is True
    assert res["pool_at_scarcity"] == 25 and res["predicted_empty_s"] == pytest.approx(1500, rel=0.02)
    assert res["observed_empty_s"] == pytest.approx(1500, abs=30)
    assert res["pools_at_end"] == {l.kme_a if l.generator == l.kme_a else l.kme_b: 30,
                                   l.kme_b if l.generator == l.kme_a else l.kme_a: 2}
    ok = analyze_exhaustion(_samples(l, other, tl), l, 0, 300, 1700, 1800, threshold=30)
    assert ok["refill_blind"] is False
