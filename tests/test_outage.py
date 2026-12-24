"""Tests for outage detection from per-peer reachability."""

import pandas as pd
import pytest

from src.detection.correlator import correlate
from src.detection.evidence import build_prefix_evidence
from src.detection.fusion import fuse, outage_strength, severity_label

T0 = pd.Timestamp("2026-08-03", tz="UTC")
PEERS = [f"10.0.0.{i}" for i in range(20)]


def rec(minute, prefix, peer, kind, origin="100", path=None):
    return {"timestamp": T0 + pd.Timedelta(minutes=minute), "prefix": prefix, "peer_ip": peer,
            "update_type": kind, "origin_as": origin if kind == "A" else "",
            "as_path": (path or f"1 {origin}") if kind == "A" else ""}


def quiet_world():
    """Unrelated prefixes every peer reports on, so the feed count is known."""
    return [rec(m, f"198.51.{i}.0/24", p, "A", "900") for i in range(3) for p in PEERS for m in (0, 119)]


def outage(prefixes, origin="100", at=60.0, peers=PEERS, hunting=6):
    """Each peer tries ``hunting`` longer paths before it withdraws."""
    rows = [rec(1, pfx, p, "A", origin) for pfx in prefixes for p in PEERS]
    for pfx in prefixes:
        for p in peers:
            rows += [rec(at + k * 0.3, pfx, p, "A", origin, " ".join(["1", *"2345678"[:k + 1], origin]))
                     for k in range(hunting)]
            rows.append(rec(at + hunting * 0.3, pfx, p, "W", origin))
    return rows


def detect(rows):
    ev = build_prefix_evidence(pd.DataFrame(rows), 1)
    return ev[ev["outage_asn"].notna()]


BLOCK = [f"192.0.{i}.0/24" for i in range(25)]


def test_outage_with_path_hunting_is_found_and_names_the_network():
    rows = quiet_world() + outage(BLOCK)
    df = pd.DataFrame(rows)
    hunting = df[df["prefix"].isin(BLOCK) & (df["timestamp"] >= T0 + pd.Timedelta(minutes=60))]
    assert (hunting["update_type"] == "W").mean() < 0.2          # the old rule needed 0.9
    ev = detect(rows)
    assert set(ev["prefix"]) == set(BLOCK) and set(ev["outage_asn"]) == {"100"}
    incidents, _ = correlate(fuse(ev, None))
    assert len(incidents) == 1
    inc = incidents.iloc[0]
    assert (inc["incident_type"], inc["offending_asn"], inc["n_prefixes"]) == ("outage", "100", 25)
    assert inc["severity"] in ("high", "critical")
    assert inc["summary"].startswith("Possible outage: AS100 lost 25 prefixes")


def test_loss_seen_by_few_peers_is_not_an_outage():
    # The other peers stay silent because nothing changed for them.
    assert detect(quiet_world() + outage(BLOCK, peers=PEERS[:6])).empty


def test_route_that_comes_back_within_the_window_is_not_an_outage():
    rows = quiet_world() + outage(BLOCK, hunting=1)
    rows += [rec(60.6, pfx, p, "A") for pfx in BLOCK for p in PEERS]
    assert detect(rows).empty


def test_scheduled_beacons_are_ignored():
    assert detect(quiet_world() + outage(BLOCK, origin="12654")).empty


def test_network_that_always_churns_is_judged_against_its_own_past():
    churn = quiet_world()
    for k in range(10):
        churn += outage([f"203.0.{k * 5 + j}.0/24" for j in range(5)], at=5 + k * 10.0, hunting=1)
    last = detect(churn)
    assert last[last["window_start"] >= T0 + pd.Timedelta(minutes=60)].empty


def test_only_earlier_losses_count_towards_the_size():
    ev = detect(quiet_world() + outage(BLOCK[:2], at=60) + outage(BLOCK[2:10], at=64)).sort_values("window_start")
    assert ev["outage_prefixes"].tolist() == [2] * 2 + [10] * 8


@pytest.mark.parametrize("n,severity", [(1, "low"), (4, "low"), (5, "medium"), (19, "medium"),
                                        (20, "high"), (5000, "high")])
def test_severity_follows_the_number_of_prefixes(n, severity):
    assert severity_label(round(0.80 * outage_strength(n), 4)) == severity
