"""Sondas do plano de dados: ping com interrupções, iperf3 -J, percentis e ping em segundo plano (sem laboratório)."""
import json

import pytest

from qnetlab.errors import TelemetryError
from qnetlab.telemetry.probes import (BackgroundPing, find_outages, iperf3_args, iperf3_run, parse_iperf3,
                                      parse_ping_timeline, percentile, ping_command)


def _ping_out(seqs, total, ts0=1000.0, interval=0.01, rtt=0.5, dup=()):
    lines = ["PING 10.0.3.10 (10.0.3.10) 56(84) bytes of data."]
    for s in seqs:
        lines.append(f"[{ts0 + s * interval:.6f}] 64 bytes from 10.0.3.10: icmp_seq={s} ttl=62 time={rtt} ms")
        if s in dup:
            lines.append(f"[{ts0 + s * interval:.6f}] 64 bytes from 10.0.3.10: icmp_seq={s} ttl=62 time={rtt} ms (DUP!)")
    lines += ["", "--- 10.0.3.10 ping statistics ---",
              f"{total} packets transmitted, {len(seqs)} received, {100 * (total - len(seqs)) / total:.0f}% packet loss",
              "__rc=1"]
    return "\n".join(lines)


def test_percentile_matches_linear_interpolation():
    xs = [1, 2, 3, 4, 5]
    assert percentile(xs, 50) == 3 and percentile(xs, 0) == 1 and percentile(xs, 100) == 5
    assert percentile([1, 2], 50) == 1.5 and percentile([7], 95) == 7 and percentile([], 50) is None
    assert percentile(list(range(101)), 95) == pytest.approx(95)


def test_ping_without_loss_has_no_outage():
    tl = parse_ping_timeline(_ping_out(range(1, 101), 100), 0.01)
    assert (tl.transmitted, tl.received, tl.lost) == (100, 100, 0)
    assert tl.outages == [] and tl.availability == 1.0
    s = tl.summary()
    assert s["rtt_p50_ms"] == 0.5 and s["outages"] == 0 and s["longest_outage_s"] == 0


def test_ping_outage_in_the_middle_and_at_the_end():
    got = [s for s in range(1, 201) if not (50 <= s <= 59) and s <= 190]     # buraco 50..59 e cauda 191..200
    tl = parse_ping_timeline(_ping_out(got, 200), 0.01)
    assert [(o.first_seq, o.last_seq, o.lost) for o in tl.outages] == [(50, 59, 10), (191, 200, 10)]
    assert tl.outages[0].duration_s == pytest.approx(0.1)
    assert tl.outages[0].start_ts == pytest.approx(1000.49)        # última resposta antes do buraco (seq 49)
    assert tl.longest_outage_s() == pytest.approx(0.1)
    assert tl.summary(min_lost=11)["outages"] == 0                # filtro de interrupções curtas


def test_ping_ignores_duplicates_and_lines_without_timestamp():
    out = _ping_out([1, 2, 3], 3, dup=(2,)).replace("[1000.010000] ", "")
    tl = parse_ping_timeline(out, 0.01)
    assert tl.received == 3 and tl.lost == 0 and 1 not in tl.reply_ts


def test_ping_sequence_wraparound_is_unrolled():
    lines = [f"64 bytes from x: icmp_seq={s} ttl=1 time=1 ms" for s in (65534, 65535, 0, 1)]
    tl = parse_ping_timeline("\n".join(lines), 0.01, transmitted=65537)
    assert tl.received == 4
    assert [(o.first_seq, o.last_seq) for o in tl.outages] == [(1, 65533)]


def test_find_outages_with_nothing_received():
    assert [(o.first_seq, o.last_seq) for o in find_outages([], 5, 0.2)] == [(1, 5)]
    assert find_outages([], 0, 0.2) == []


def test_ping_command_always_reports_rc_and_has_deadline():
    cmd = ping_command("10.0.3.10", 0.01, 30, size=1372)
    assert cmd.startswith("ping -n -D -i 0.01 -W 1 -w 30 -s 1372 10.0.3.10") and cmd.endswith("echo __rc=$?")


IPERF_TCP = {"start": {"test_start": {"protocol": "TCP"}},
             "end": {"sum_sent": {"bits_per_second": 2.0e8, "retransmits": 7},
                     "sum_received": {"bits_per_second": 1.9e8, "seconds": 10.0},
                     "cpu_utilization_percent": {"host_total": 55.5, "remote_total": 40.1}}}
IPERF_UDP = {"start": {"test_start": {"protocol": "UDP"}},
             "end": {"sum": {"bits_per_second": 4.9e7, "jitter_ms": 0.123, "lost_percent": 0.5, "packets": 4000,
                             "lost_packets": 20, "seconds": 10.0}, "cpu_utilization_percent": {}}}


def test_parse_iperf3_tcp_and_udp():
    t = parse_iperf3("lixo antes\n" + json.dumps(IPERF_TCP))
    assert t == {"protocol": "TCP", "mbps": 190.0, "sent_mbps": 200.0, "retransmits": 7, "seconds": 10.0,
                 "cpu_local_pct": 55.5, "cpu_remote_pct": 40.1}
    u = parse_iperf3(json.dumps(IPERF_UDP))
    assert (u["protocol"], u["mbps"], u["jitter_ms"], u["lost_pct"], u["lost_packets"]) == ("UDP", 49.0, 0.123, 0.5, 20)


def test_parse_iperf3_errors():
    with pytest.raises(TelemetryError, match="unable to connect"):
        parse_iperf3(json.dumps({"error": "unable to connect to server"}))
    with pytest.raises(TelemetryError, match="não é JSON"):
        parse_iperf3("{ quebrado")


def test_iperf3_args():
    assert iperf3_args("10.0.3.10", 10) == ["iperf3", "-c", "10.0.3.10", "-p", "5201", "-J", "-t", "10", "-P", "1"]
    assert iperf3_args("x", 5, udp_mbps=50, streams=4, length=1200)[-6:] == ["4", "-u", "-b", "50M", "-l", "1200"]


class FakeDocker:
    def __init__(self, outputs=None):
        self.calls, self.detached, self.outputs = [], [], list(outputs or [])

    def exec(self, node, argv, timeout=60):
        self.calls.append((node, list(argv)))
        if argv[0] == "iperf3":
            return json.dumps(IPERF_UDP)
        return self.outputs.pop(0) if self.outputs else ""

    def exec_detached(self, node, argv):
        self.detached.append((node, list(argv)))


def test_background_ping_start_and_fetch(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    d = FakeDocker(outputs=["", _ping_out([1, 2, 4], 4)])            # 1ª leitura: ainda sem resumo
    bp = BackgroundPing(d, "NODE1", "10.0.3.10", 0.01, 60, "rede01 l1").start()
    node, argv = d.detached[0]
    assert node == "NODE1" and "-w 60" in argv[2]
    assert "{ ping " in argv[2] and "echo __rc=$?; } > /tmp/qnetlab-ping-rede01_l1.log 2>&1" in argv[2]
    tl = bp.fetch(wait_s=30)
    assert tl.lost == 1 and [(o.first_seq, o.last_seq) for o in tl.outages] == [(3, 3)]


def test_background_ping_fetch_without_summary_fails(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    bp = BackgroundPing(FakeDocker(outputs=["64 bytes"] * 10), "NODE1", "x", 0.2, 5, "t")
    with pytest.raises(TelemetryError, match="não terminou"):
        bp.fetch(wait_s=0)


def test_iperf3_run_starts_one_shot_server_then_client(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    d = FakeDocker()
    res = iperf3_run(d, "NODE2", "NODE1", "10.0.3.10", 10, udp_mbps=50)
    assert d.detached == [("NODE2", ["iperf3", "-s", "-1", "-p", "5201"])]
    assert "'[i]perf3 -s'" in d.calls[0][1][2]                  # o pkill não pode casar com o próprio sh
    assert d.calls[-1][0] == "NODE1" and res["protocol"] == "UDP"


def test_paired_difference_detects_overhead_and_cancels_drift():
    from qnetlab.telemetry.probes import paired_difference
    drift = [0, 2, 0, 2, 0, 2, 0, 2, 0, 2]                      # o host muda de patamar entre rodadas
    clear = [2.5 + d for d in drift]
    tunnel = [2.8 + d for d in drift]                           # +0,3 ms em todas as rodadas
    r = paired_difference(tunnel, clear)
    assert r["n"] == 10 and r["median_diff"] == pytest.approx(0.3) and r["significant"]
    assert r["ci"][0] == pytest.approx(0.3) and r["ci"][1] == pytest.approx(0.3)
    same = paired_difference([1, 2, 1, 2, 1.1, 1.9], [1.05, 1.95, 1.0, 2.05, 1.05, 1.95])
    assert not same["significant"] and same["ci"][0] < 0 < same["ci"][1]
    assert paired_difference([], []) == {"n": 0}
    assert paired_difference(tunnel, clear) == r                # semente fixa: reprodutível


def test_background_ping_command_really_writes_ping_output_to_the_file(tmp_path):
    """Roda o comando de verdade num sh, com um 'ping' falso no PATH: o arquivo precisa ter as respostas E o __rc."""
    import os
    import subprocess
    fake = tmp_path / "bin" / "ping"
    fake.parent.mkdir()
    fake.write_text("#!/bin/sh\n"
                    "echo '[1000.000000] 64 bytes from 10.0.3.10: icmp_seq=1 ttl=62 time=0.5 ms'\n"
                    "echo '[1000.200000] 64 bytes from 10.0.3.10: icmp_seq=2 ttl=62 time=0.6 ms'\n"
                    "echo '2 packets transmitted, 2 received, 0% packet loss'\nexit 0\n")
    fake.chmod(0o755)

    class ShDocker:
        def exec_detached(self, node, argv):
            subprocess.run(argv, check=True, env={**os.environ, "PATH": f"{fake.parent}:{os.environ['PATH']}"})

        def exec(self, node, argv, timeout=60):
            return subprocess.run(argv, capture_output=True, text=True).stdout

    bp = BackgroundPing(ShDocker(), "NODE1", "10.0.3.10", 0.2, 5, f"t{os.getpid()}")
    bp.path = str(tmp_path / "ping.log")
    tl = bp.start().fetch(wait_s=5)
    assert (tl.transmitted, tl.received) == (2, 2) and tl.rtt_ms == [0.5, 0.6]
    assert "__rc=0" in (tmp_path / "ping.log").read_text()


def test_iperf3_kill_pattern_does_not_kill_its_own_shell():
    import shutil
    import subprocess
    if not shutil.which("pkill"):
        pytest.skip("sem pkill")
    ok = subprocess.run(["sh", "-c", "pkill -f '[i]perf3 -s' || true"], capture_output=True)
    assert ok.returncode == 0
    bad = subprocess.run(["sh", "-c", "pkill -f 'iperf3 -s' || true"], capture_output=True)
    assert bad.returncode != 0                                  # o padrão antigo: o sh se matava
