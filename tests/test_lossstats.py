"""Funções puras da FID-08 (tests/lab/lossstats.py): rodam sem laboratório."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent / "lab"))

from lossstats import (DirectionLoss, best_model, counter_delta, model_loss, parse_ping,  # noqa: E402
                       round_trip, wilson)


def test_wilson_matches_reference_values():
    lo, hi = wilson(32, 911)                         # FID-08 de 24/11: 32 perdas em 911 sondas
    assert (round(100 * lo, 1), round(100 * hi, 1)) == (2.5, 4.9)
    assert wilson(0, 100)[0] == pytest.approx(0.0, abs=1e-12) and wilson(100, 100)[1] == pytest.approx(1.0)
    with pytest.raises(ValueError):
        wilson(1, 0)


def test_models_and_round_trip():
    assert model_loss(0.01, 1) == pytest.approx(0.01)
    assert model_loss(0.01, 2) == pytest.approx(0.0199)
    assert round_trip(0.01, 0.01) == pytest.approx(0.0199)
    assert round_trip(model_loss(0.01, 2), model_loss(0.01, 2)) == pytest.approx(0.039403, abs=1e-6)


@pytest.mark.parametrize("p, applications, expect", [(0.05, 1, "single"), (0.05, 2, "double"), (0.10, 2, "double")])
def test_best_model_recovers_the_generating_model(p, applications, expect):
    n = 6000
    lost = round(n * model_loss(p, applications))
    dirs = [DirectionLoss(n, n - lost), DirectionLoss(n, n - lost)]
    r = best_model(p, dirs)
    assert r["best"] == expect and r["likelihood_ratio"] > 100
    d = dirs[0].as_dict(p)
    assert d["fits"][expect] is True and d["fits"]["single" if expect == "double" else "double"] is False


def test_one_percent_is_distinguishable_with_3000_packets():
    """Garante o tamanho de amostra do teste: com 3000 pacotes a 1 %, o IC exclui o modelo errado."""
    single = DirectionLoss(3000, 3000 - 30).as_dict(0.01)
    double = DirectionLoss(3000, 3000 - 60).as_dict(0.01)
    assert single["fits"] == {"single": True, "double": False}
    assert double["fits"] == {"single": False, "double": True}


def test_parse_ping_iputils_summary():
    out = ("PING 10.0.2.10 (10.0.2.10) 56(84) bytes of data.\n\n--- 10.0.2.10 ping statistics ---\n"
           "3000 packets transmitted, 2941 received, 1.96667% packet loss, time 60012ms\n"
           "rtt min/avg/max/mdev = 1.2/4.3/9.8/1.1 ms, pipe 2\n")
    assert parse_ping(out) == (3000, 2941)
    assert parse_ping("5 packets transmitted, 0 received, +5 errors, 100% packet loss") == (5, 0)
    with pytest.raises(ValueError):
        parse_ping("ping: connect: Network is unreachable")


def test_counter_delta_rejects_reset_counters():
    assert counter_delta({"tx": 10, "rx": 5}, {"tx": 3010, "rx": 2950}) == {"tx": 3000, "rx": 2945}
    with pytest.raises(ValueError, match="diminuiu"):
        counter_delta({"tx": 10, "rx": 5}, {"tx": 3, "rx": 9})
