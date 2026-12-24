"""Tests for valley-free checking, rule evidence, fusion and incident correlation."""

import pandas as pd
import pytest

from src.detection.correlator import correlate
from src.detection.evidence import build_prefix_evidence
from src.detection.fusion import fuse, leak_strength, severity_label, visibility
from src.enrichment.as_relationships import ASRelationships, is_bogon_asn

# Topology: 1 and 3 are providers of 2; 1 is the provider of origin 10;
# 1 and 3 peer. Collector peer 4 sits behind 3 (that link is not judged).
EDGES = [(1, 2, -1), (3, 2, -1), (1, 10, -1), (1, 3, 0)]


@pytest.fixture
def rels():
    return ASRelationships(EDGES)


class TestValleyFree:
    def test_provider_to_provider_reexport_is_a_leak(self, rels):
        v = rels.check_path("4 3 2 1 10")
        assert v.valley_free is False
        assert v.leak_asn == 2

    def test_up_flat_down_path_is_valid(self, rels):
        v = rels.check_path("4 3 1 10")
        assert v.valley_free is True
        assert v.leak_asn is None

    def test_prepending_is_collapsed(self, rels):
        assert rels.check_path("4 3 2 2 2 1 10 10").leak_asn == 2

    def test_unknown_links_are_not_guessed(self, rels):
        v = rels.check_path("700 800 900")
        assert v.valley_free is None
        assert v.unknown_links == 1          # 900->800; 800->700 is the observer link

    def test_observer_link_is_skipped_by_default(self):
        # 2 is a customer of both 1 and 3; the final hop 2 -> 3 would be a
        # valley if judged, but it is the collector-feed link.
        r = ASRelationships(EDGES)
        assert r.check_path("3 2 1 10").valley_free is True
        strict = ASRelationships(EDGES, skip_observer_link=False)
        assert strict.check_path("3 2 1 10").leak_asn == 2

    def test_bogon_detection(self, rels):
        assert rels.check_path("4 64512 1 10").bogon_asn == 64512
        assert is_bogon_asn(23456) and is_bogon_asn(4200000001) and is_bogon_asn(0)
        assert not is_bogon_asn(3356) and not is_bogon_asn(131072)

    def test_annotation_is_observer_first(self, rels):
        ann = rels.check_path("4 3 1 10").annotation
        assert [a for a, _ in ann] == [4, 3, 1, 10]
        assert ann[-1][1] is None            # the origin received it from nobody


class FakeRPKI:
    def validate_detailed(self, prefix, origin):
        return ("invalid", "invalid-origin") if str(origin) == "666" else ("valid", None)


def _rec(minute, prefix, path, utype="A", peer="10.0.0.1"):
    hops = path.split()
    return {
        "timestamp": pd.Timestamp("2026-08-03T00:00:00Z") + pd.Timedelta(minutes=minute, seconds=5),
        "prefix": prefix, "origin_as": hops[-1] if utype == "A" else "",
        "as_path": path if utype == "A" else "", "update_type": utype, "peer_ip": peer,
    }


@pytest.fixture
def records():
    rows = []
    for m in range(10):
        rows.append(_rec(m, "192.0.2.0/24", "4 3 1 10"))
        for i in range(6):
            rows.append(_rec(m, f"198.51.{i}.0/24", "4 3 1 10"))
    rows.append(_rec(5, "192.0.2.0/24", "4 3 666", peer="10.0.0.2"))       # hijack
    rows.append(_rec(5, "192.0.2.0/24", "5 3 666", peer="10.0.0.3"))
    for i in range(6):                                                    # leak via AS2
        rows.append(_rec(6, f"198.51.{i}.0/24", "4 3 2 1 10", peer="10.0.0.2"))
    rows.append(_rec(7, "203.0.113.0/24", "4 3 64512 10"))                # bogon
    return pd.DataFrame(rows)


@pytest.fixture
def evidence(records, rels):
    return build_prefix_evidence(records, 1, rels, FakeRPKI())


class TestEvidence:
    def test_new_origin_with_prior(self, evidence):
        row = evidence[(evidence.prefix == "192.0.2.0/24") & (evidence.new_origins.str.len() > 0)]
        assert len(row) == 1
        assert row.iloc[0]["new_origins"] == ["666"]
        assert row.iloc[0]["prior_origins"] == ["10"]
        assert row.iloc[0]["rpki_invalid_origins"] == ["666"]
        assert row.iloc[0]["new_origin_peers"] == 2

    def test_bulk_new_leak_is_detected(self, evidence):
        leaks = evidence[evidence.new_leakers.str.len() > 0]
        assert set(leaks.prefix) == {f"198.51.{i}.0/24" for i in range(6)}
        assert all(x == ["2"] for x in leaks.new_leakers)

    def test_bogon(self, evidence):
        row = evidence[evidence.bogon_asns.str.len() > 0]
        assert list(row.prefix) == ["203.0.113.0/24"]

    def test_slicing_the_aggregation_changes_nothing(self, evidence, records, rels, monkeypatch):
        import src.detection.evidence as ev
        monkeypatch.setattr(ev, "EVIDENCE_ROWS_PER_SLICE", 3)
        sliced = build_prefix_evidence(records, 1, rels, FakeRPKI())
        # An empty slice yields None where a full one yields NaN; both mean "no value".
        a, b = (d.astype(object).where(d.notna(), None) for d in (evidence, sliced))
        pd.testing.assert_frame_equal(a, b)

    def test_as_lists_have_a_fixed_order(self, records, rels):
        """Fusion names the first AS, so an arbitrary order changes incident keys."""
        extra = [_rec(5, "192.0.2.0/24", f"4 3 {asn}", peer=f"10.0.1.{i}")
                 for i, asn in enumerate((9000, 77, 800))]
        ev = build_prefix_evidence(pd.concat([records, pd.DataFrame(extra)]), 1, rels)
        row = ev[(ev.prefix == "192.0.2.0/24") & (ev.new_origins.str.len() > 0)].iloc[0]
        assert row["new_origins"] == ["77", "666", "800", "9000"]

    def test_quiet_prefixes_produce_no_rows(self, evidence):
        assert len(evidence) == 1 + 6 + 1

    def test_first_announcement_after_withdrawal_is_not_an_origin_change(self, rels):
        df = pd.DataFrame([_rec(0, "192.0.2.0/24", "", utype="W"),
                           _rec(3, "192.0.2.0/24", "4 3 1 10")])
        assert build_prefix_evidence(df, 1, rels).empty


def _sub_records(origin="666", path="4 3 666"):
    """AS10 announces 192.0.0.0/16 throughout; a new /24 inside it appears late."""
    rows = [_rec(m, "192.0.0.0/16", "4 3 1 10") for m in range(20)]
    rows += [_rec(12, "192.0.2.0/24", path, peer=f"10.0.0.{i}") for i in range(5)]
    return pd.DataFrame(rows)


class LengthRPKI:
    """A ROA for the block without permission for smaller pieces."""
    def validate_detailed(self, prefix, origin):
        if prefix.endswith("/16"):
            return "valid", None
        return ("invalid", "invalid-length")


class TestSubprefixHijack:
    def test_new_piece_of_anothers_block_is_flagged(self, rels):
        a = fuse(build_prefix_evidence(_sub_records(), 1, rels), None, rels)
        assert len(a) == 1
        a = a.iloc[0]
        assert (a.alert_type, a.offending_asn, a.prior_origins) == ("hijack", "666", ["10"])
        assert a.components == {"subprefix_new_origin": pytest.approx(0.50)}
        assert a.offending_peers == 5

    def test_rpki_violation_raises_the_score_even_when_only_the_length_is_wrong(self, rels):
        a = fuse(build_prefix_evidence(_sub_records(), 1, rels, LengthRPKI()), None, rels).iloc[0]
        assert a.components == {"subprefix_rpki_invalid": pytest.approx(0.80)}

    def test_rpki_authorised_piece_is_ignored(self, rels):
        class Valid:
            def validate_detailed(self, prefix, origin):
                return "valid", None
        assert build_prefix_evidence(_sub_records(), 1, rels, Valid()).empty

    def test_owner_splitting_its_own_block_is_ignored(self, rels):
        assert build_prefix_evidence(_sub_records(path="4 3 1 10"), 1, rels).empty

    def test_customer_of_the_holder_is_ignored(self):
        r = ASRelationships([*EDGES, (10, 666, -1)])
        assert build_prefix_evidence(_sub_records(), 1, r).empty

    def test_prefix_from_the_warm_up_is_ignored(self, rels):
        df = _sub_records()
        early = _rec(0, "192.0.2.0/24", "4 3 666")
        assert build_prefix_evidence(pd.concat([df, pd.DataFrame([early])]), 1, rels).empty

    def test_ipv6(self, rels):
        rows = [_rec(m, "2001:db8::/32", "4 3 1 10") for m in range(20)]
        rows.append(_rec(12, "2001:db8:1::/48", "4 3 666"))
        ev = build_prefix_evidence(pd.DataFrame(rows), 1, rels)
        assert ev.iloc[0]["cover_prefix"] == "2001:db8::/32"

    def test_incident_summary_names_the_block_holder(self, rels):
        inc, _ = correlate(fuse(build_prefix_evidence(_sub_records(), 1, rels), None, rels))
        assert inc.iloc[0]["summary"].startswith("Possible sub-prefix hijack: AS666")
        assert "AS10" in inc.iloc[0]["summary"]


def test_leak_strength_grows_with_size_but_not_below_visibility():
    assert leak_strength(1, 0) == pytest.approx(0.6)       # chronic leaker: size unknown
    assert leak_strength(1, 5) == pytest.approx(0.6)
    assert leak_strength(1, 100) == pytest.approx(1.0)
    assert leak_strength(1, 10_000) == 1.0
    assert leak_strength(10, 5) == 1.0
    assert leak_strength(1, 10) < leak_strength(1, 50)
    assert leak_strength(1, float("nan")) == pytest.approx(0.6)


class TestFusionAndCorrelation:
    def test_types_and_actors(self, evidence, rels):
        alerts = fuse(evidence, None, rels)
        by_prefix = {r.prefix: r for r in alerts.itertuples()}
        hijack = by_prefix["192.0.2.0/24"]
        assert hijack.alert_type == "hijack" and hijack.offending_asn == "666"
        # RPKI-invalid new origin (0.90) scaled by visibility of 2 peers (0.7)
        assert hijack.components == {"hijack_rpki_invalid": pytest.approx(0.63)}
        assert by_prefix["198.51.0.0/24"].alert_type == "route_leak"
        assert by_prefix["198.51.0.0/24"].offending_asn == "2"
        assert by_prefix["203.0.113.0/24"].offending_asn == "64512"

    def test_related_new_origin_is_downweighted(self, rels):
        ev = pd.DataFrame([{
            "window_start": pd.Timestamp("2026-08-03T00:05Z"), "prefix": "192.0.2.0/24",
            "new_origins": ["2"], "prior_origins": ["1"], "origins": ["1", "2"],
            "new_origin_peers": 10, "rpki_invalid_origins": [], "new_leakers": [], "bogon_asns": [],
        }])
        a = fuse(ev, None, rels, min_score=0).iloc[0]
        assert "hijack_related" in a.components
        assert a.severity_score < 0.3

    def test_ml_only_rows_need_extreme_scores(self):
        ml = pd.DataFrame({
            "window_start": pd.Timestamp("2026-08-03T00:00Z"),
            "prefix": [f"10.{i}.0.0/16" for i in range(1000)],
            "anomaly_score": [0.2 - i / 1000 for i in range(1000)],
        })
        alerts = fuse(None, ml)
        assert 0 < len(alerts) <= 10
        assert set(alerts.alert_type) == {"ml_anomaly"}

    def test_correlation_groups_by_actor_and_splits_on_gap(self, evidence, rels):
        alerts = fuse(evidence, None, rels)
        incidents, tagged = correlate(alerts)
        leak = incidents[incidents.incident_type == "route_leak"]
        assert len(leak) == 1 and leak.iloc[0]["n_prefixes"] == 6
        assert tagged["incident_key"].notna().all()

        late = alerts[alerts.alert_type == "route_leak"].head(1).copy()
        late["window_start"] = late["window_start"] + pd.Timedelta(hours=1)
        inc2, _ = correlate(pd.concat([alerts, late]))
        assert (inc2.incident_type == "route_leak").sum() == 2

    def test_incident_keys_are_stable(self, evidence, rels):
        a, _ = correlate(fuse(evidence, None, rels))
        b, _ = correlate(fuse(evidence, None, rels))
        assert sorted(a.incident_key) == sorted(b.incident_key)


def test_scoring_helpers():
    assert visibility(1) == pytest.approx(0.6)
    assert visibility(50) == 1.0
    assert severity_label(0.9) == "critical"
    assert severity_label(0.1) == "info"
