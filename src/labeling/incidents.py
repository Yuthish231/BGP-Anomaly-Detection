"""
src/labeling/incidents.py
==========================
Catalogue of Documented BGP Routing Incidents

Why this file exists
--------------------
The project plan repeatedly defers supervised learning and quantitative
evaluation on the grounds that "reliable labels may not be available".
That is true in the strong sense — nobody publishes a per-window labelled
BGP corpus — but it is too pessimistic in practice. Three sources of
ground truth are obtainable, and this package implements all three:

  1. INCIDENT LABELS (this file)
     Publicly documented routing incidents with known dates, victim
     prefixes and offending ASNs. Windows overlapping an incident are
     positives; windows well outside it are negatives. Coarse, but real.

  2. RPKI VALIDATION  (src/labeling/rpki.py)
     Objective, per-announcement, and available for every recent day:
     an announcement whose (prefix, origin ASN) contradicts a signed ROA
     is RPKI-invalid. Not a perfect hijack oracle — most invalids are
     misconfigurations — but it is an independent, non-circular signal
     that no ML model in this pipeline had any hand in producing.

  3. SYNTHETIC INJECTION  (src/labeling/synthetic.py)
     Controlled hijack / leak / flap / burst events injected into real
     background traffic. Gives exact ground truth and lets detection rate
     be measured as a function of event magnitude.

Using all three is stronger than any one alone, and it is defensible in a
dissertation: (1) is realistic but sparse, (2) is dense but noisy, (3) is
exact but artificial. Agreement across them is the argument.

HONESTY REQUIREMENT
-------------------
Every entry below carries a ``confidence`` and a ``source`` field.

  "high"   — start/end are widely reported and consistent across sources
  "medium" — the date is certain, the intra-day timing is approximate
  "low"    — the event is real but the published timing is vague

Timings recorded here are from public incident write-ups, not from a
primary measurement. BEFORE any of these are used as evaluation ground
truth in the dissertation, verify the window against the raw data itself
(e.g. RIPEstat BGPlay for the victim prefix) and cite the primary source,
not this file. Treat ``end`` in particular as approximate: incident
reports usually state when service was restored, not when the last stray
announcement was withdrawn. ``verify_before_use=True`` marks entries whose
timing has NOT yet been checked against RIS data in this project.

Coverage note
-------------
RIPE RIS archives begin in 1999 and RouteViews in 1997, but early
collectors had few peers. Events before ~2003 are visible from only a
handful of vantage points. The pre-2003 worm events are included because
they are the standard benchmark set in the BGP anomaly detection
literature (the Slammer / Nimda / Code Red group used by Al-Rousan &
Trajkovic and much of the follow-on work), which makes them useful for
comparability even though their collector coverage is thin.
"""

from datetime import datetime, timezone


def _utc(s: str) -> datetime:
    """Parse 'YYYY-MM-DD HH:MM' as UTC."""
    return datetime.strptime(s, "%Y-%m-%d %H:%M").replace(tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# Incident taxonomy
# ---------------------------------------------------------------------------
# hijack       — an AS originates a prefix it does not hold
# leak         — routes propagated in violation of the valley-free policy
# outage       — mass withdrawal; the prefixes disappear rather than move
# instability  — large-scale churn without a single identifiable culprit
INCIDENT_TYPES = ("hijack", "leak", "outage", "instability")


KNOWN_BGP_EVENTS: dict[str, dict] = {

    # ---------------------------------------------------------------
    # Prefix hijacks
    # ---------------------------------------------------------------
    "youtube_hijack_2008": {
        "start": _utc("2008-02-24 18:47"),
        "end": _utc("2008-02-24 20:07"),
        "type": "hijack",
        "offending_asns": [17557],           # Pakistan Telecom
        "victim_asns": [36561],              # YouTube
        "victim_prefixes": ["208.65.153.0/24"],
        "description": (
            "Pakistan Telecom (AS17557) originated a more-specific /24 of "
            "YouTube's 208.65.152.0/22 while attempting to blackhole the "
            "service domestically; the announcement leaked globally."
        ),
        "confidence": "high",
        "source": "RIPE NCC, 'YouTube Hijacking: A RIPE NCC RIS Case Study' (2008)",
        "collectors": ["rrc00", "rrc01", "rrc03"],
        "verify_before_use": True,
        "notes": (
            "The canonical teaching example: a single more-specific /24 beats "
            "the legitimate /22 everywhere, so this is a clean test of the "
            "'very_specific_count' and 'origin_change_count' features."
        ),
    },

    "amazon_route53_hijack_2018": {
        "start": _utc("2018-04-24 11:05"),
        "end": _utc("2018-04-24 13:03"),
        "type": "hijack",
        "offending_asns": [10297],           # eNet
        "victim_asns": [16509],              # Amazon
        "victim_prefixes": [
            "205.251.192.0/24", "205.251.193.0/24",
            "205.251.195.0/24", "205.251.197.0/24", "205.251.199.0/24",
        ],
        "description": (
            "Amazon Route53 DNS prefixes hijacked to redirect MyEtherWallet "
            "users to a phishing server. Financially motivated, unambiguously "
            "malicious — unlike most incidents in this list."
        ),
        "confidence": "high",
        "source": "Internet Society / Oracle Dyn incident analyses (2018)",
        "collectors": ["rrc00"],
        "verify_before_use": True,
        "notes": (
            "Checked against rrc00 on 2026-12-25: the five prefixes appear at "
            "11:05:50 UTC and are last announced at 12:58:31. Only 2 of 34 peers "
            "saw them. See docs/evaluation.md."
        ),
    },

    "rostelecom_hijack_2020": {
        "start": _utc("2020-04-01 19:28"),
        "end": _utc("2020-04-01 20:00"),
        "type": "hijack",
        "offending_asns": [12389],           # Rostelecom
        "victim_asns": [],                   # ~200 networks; too many to list
        "victim_prefixes": [],
        "description": (
            "Rostelecom (AS12389) originated roughly 8,800 prefixes belonging "
            "to some 200 networks including major CDNs and cloud providers. "
            "Propagated widely for about an hour."
        ),
        "confidence": "medium",
        "source": "Qrator Labs / BGPmon incident reports (2020)",
        "collectors": ["rrc00"],
        "verify_before_use": True,
        "notes": "Broad, multi-prefix — should be very visible in collector-level features.",
    },

    # ---------------------------------------------------------------
    # Route leaks
    # ---------------------------------------------------------------
    "china_telecom_leak_2010": {
        "start": _utc("2010-04-08 15:50"),
        "end": _utc("2010-04-08 16:08"),
        "type": "leak",
        "offending_asns": [23724],           # China Telecom (IDC)
        "victim_asns": [],
        "victim_prefixes": [],
        "description": (
            "AS23724 announced roughly 50,000 prefixes it did not own for "
            "about 18 minutes."
        ),
        "confidence": "medium",
        "source": "BGPmon (2010); US-China Economic and Security Review Commission (2010)",
        "collectors": ["rrc00"],
        "verify_before_use": True,
    },

    "indosat_leak_2014": {
        "start": _utc("2014-04-02 18:26"),
        "end": _utc("2014-04-02 21:15"),
        "type": "leak",
        "offending_asns": [4761],            # Indosat
        "victim_asns": [],
        "victim_prefixes": [],
        "description": (
            "Indosat (AS4761) leaked on the order of 320,000 prefixes — most "
            "of the global routing table — during an internal maintenance error."
        ),
        "confidence": "medium",
        "source": "BGPmon (2014)",
        "collectors": ["rrc00"],
        "verify_before_use": True,
        "notes": "One of the largest leaks on record; a good stress test for volume features.",
    },

    "telekom_malaysia_leak_2015": {
        "start": _utc("2015-06-12 08:43"),
        "end": _utc("2015-06-12 11:15"),
        "type": "leak",
        "offending_asns": [4788],            # Telekom Malaysia
        "victim_asns": [3549],               # Level3 / Global Crossing
        "victim_prefixes": [],
        "description": (
            "Telekom Malaysia leaked roughly 179,000 prefixes to Level3, "
            "causing widespread packet loss well beyond Malaysia."
        ),
        "confidence": "medium",
        "source": "Dyn Research / BGPmon (2015)",
        "collectors": ["rrc00"],
        "verify_before_use": True,
    },

    "google_mainone_leak_2018": {
        "start": _utc("2018-11-12 21:12"),
        "end": _utc("2018-11-12 22:23"),
        "type": "leak",
        "offending_asns": [37282],           # MainOne (Nigeria)
        "victim_asns": [15169],              # Google
        "victim_prefixes": [],
        "description": (
            "MainOne mis-configured a peering filter and leaked Google prefixes "
            "to China Telecom, which propagated them onward; Google traffic was "
            "diverted through Nigeria, China and Russia."
        ),
        "confidence": "high",
        "source": "Internet Society / ThousandEyes / Google incident reports (2018)",
        "collectors": ["rrc00"],
        "verify_before_use": True,
        "notes": (
            "AS-path based: the origin AS stays legitimate, so origin-change "
            "features will NOT fire. Detecting it needs path features "
            "(new AS adjacency, valley-free violation). A useful negative "
            "control for the hijack-focused features."
        ),
    },

    "verizon_dqe_leak_2019": {
        "start": _utc("2019-06-24 10:30"),
        "end": _utc("2019-06-24 12:40"),
        "type": "leak",
        "offending_asns": [396531, 33154, 701],   # Allegheny, DQE, Verizon
        "victim_asns": [13335],                    # Cloudflare, among many
        "victim_prefixes": [],
        "description": (
            "A BGP optimiser at a small Pennsylvania network generated "
            "more-specific routes that were leaked upward through DQE to "
            "Verizon and then globally, blackholing large parts of Cloudflare "
            "and others."
        ),
        "confidence": "high",
        "source": "Cloudflare blog, 'How Verizon and a BGP Optimizer Knocked Large Parts of the Internet Offline' (2019)",
        "collectors": ["rrc00"],
        "verify_before_use": True,
        "notes": "Driven by synthetic more-specifics — 'very_specific_count' should spike hard.",
    },

    # ---------------------------------------------------------------
    # Mass withdrawal / outage
    # ---------------------------------------------------------------
    "facebook_outage_2021": {
        "start": _utc("2021-10-04 15:39"),
        "end": _utc("2021-10-04 21:50"),
        "type": "outage",
        "offending_asns": [32934],           # Facebook (self-inflicted)
        "victim_asns": [32934],
        "victim_prefixes": [],
        "description": (
            "Facebook withdrew the BGP routes to its own authoritative DNS "
            "prefixes during a backbone maintenance error, removing Facebook, "
            "Instagram and WhatsApp from the Internet for about six hours."
        ),
        "confidence": "high",
        "source": "Facebook engineering post-mortem; Cloudflare blog (2021)",
        "collectors": ["rrc00"],
        "verify_before_use": True,
        "notes": (
            "The best available test of the withdrawal features — and precisely "
            "the class of event the original parser could not have detected at "
            "all, since it dropped every withdrawal. Start checked against rrc00 "
            "on 2026-12-25: withdrawals of AS32934 prefixes begin at 15:40. The "
            "end time has not been checked. See docs/evaluation.md."
        ),
    },

    "rogers_outage_2022": {
        "start": _utc("2022-07-08 08:45"),
        "end": _utc("2022-07-08 23:00"),
        "type": "outage",
        "offending_asns": [812],            # self-inflicted
        "victim_asns": [812],
        "victim_prefixes": [],
        "description": (
            "A maintenance error in the core network of Rogers, a large "
            "Canadian provider, cut internet, phone and payment services for "
            "most of a day. Its routes were withdrawn and re-announced repeatedly."
        ),
        "confidence": "medium",
        "source": "Cloudflare blog on the Rogers outage (2022)",
        "collectors": ["rrc00"],
        "verify_before_use": True,
        "notes": "Used to test the outage detector, which was designed on facebook_outage_2021. In rrc00, withdrawals begin at 08:44 UTC.",
    },

    "optus_outage_2023": {
        "start": _utc("2023-11-07 17:04"),
        "end": _utc("2023-11-07 23:00"),
        "type": "outage",
        "offending_asns": [4804, 7474],            # self-inflicted
        "victim_asns": [4804, 7474],
        "victim_prefixes": [],
        "description": (
            "Optus, Australia's second largest provider, lost its national "
            "network for about half a day after a routine change caused core "
            "routers to disconnect themselves."
        ),
        "confidence": "medium",
        "source": "Optus submission to the Australian Senate inquiry; Cloudflare Radar (2023)",
        "collectors": ["rrc00"],
        "verify_before_use": True,
        "notes": "Used to test the outage detector, which was designed on facebook_outage_2021. In rrc00, withdrawals begin at 17:04 UTC.",
    },

    # ---------------------------------------------------------------
    # Worm / large-scale instability
    # These are the standard benchmark events in the BGP anomaly
    # detection literature. Collector coverage in 2001-2003 is thin.
    # ---------------------------------------------------------------
    "slammer_2003": {
        "start": _utc("2003-01-25 05:31"),
        "end": _utc("2003-01-27 00:00"),
        "type": "instability",
        "offending_asns": [],
        "victim_asns": [],
        "victim_prefixes": [],
        "description": (
            "SQL Slammer worm. Saturated links caused global BGP session resets "
            "and a sustained surge in announcements and withdrawals."
        ),
        "confidence": "medium",
        "source": "Standard benchmark in the BGP anomaly detection literature (e.g. Al-Rousan & Trajkovic, 2012)",
        "collectors": ["rrc04"],
        "verify_before_use": True,
        "notes": "Use rrc04; rrc00 coverage in 2003 is limited.",
    },

    "nimda_2001": {
        "start": _utc("2001-09-18 13:00"),
        "end": _utc("2001-09-20 00:00"),
        "type": "instability",
        "offending_asns": [],
        "victim_asns": [],
        "victim_prefixes": [],
        "description": "Nimda worm; sustained global BGP instability over ~2 days.",
        "confidence": "low",
        "source": "Standard benchmark in the BGP anomaly detection literature",
        "collectors": ["rrc04"],
        "verify_before_use": True,
    },

    "code_red_2001": {
        "start": _utc("2001-07-19 00:00"),
        "end": _utc("2001-07-20 00:00"),
        "type": "instability",
        "offending_asns": [],
        "victim_asns": [],
        "victim_prefixes": [],
        "description": "Code Red I worm; elevated BGP update volume.",
        "confidence": "low",
        "source": "Standard benchmark in the BGP anomaly detection literature",
        "collectors": ["rrc04"],
        "verify_before_use": True,
    },

    "moscow_blackout_2005": {
        "start": _utc("2005-05-25 09:37"),
        "end": _utc("2005-05-25 22:00"),
        "type": "instability",
        "offending_asns": [],
        "victim_asns": [],
        "victim_prefixes": [],
        "description": (
            "Moscow power blackout. A physical, non-malicious cause of mass "
            "BGP withdrawal — useful for arguing that an ML anomaly is not "
            "the same thing as an attack."
        ),
        "confidence": "low",
        "source": "Standard benchmark in the BGP anomaly detection literature",
        "collectors": ["rrc05"],
        "verify_before_use": True,
    },
}


# ---------------------------------------------------------------------------
# Query helpers
# ---------------------------------------------------------------------------

def list_events(
    incident_type: str | None = None,
    min_confidence: str | None = None,
) -> dict[str, dict]:
    """
    Return the catalogue, optionally filtered.

    Parameters
    ----------
    incident_type  : One of INCIDENT_TYPES.
    min_confidence : "low", "medium" or "high". Filters to entries at or
                     above that confidence level.
    """
    order = {"low": 0, "medium": 1, "high": 2}
    out = {}
    for name, ev in KNOWN_BGP_EVENTS.items():
        if incident_type and ev["type"] != incident_type:
            continue
        if min_confidence and order[ev["confidence"]] < order[min_confidence]:
            continue
        out[name] = ev
    return out


def events_overlapping(start: datetime, end: datetime) -> dict[str, dict]:
    """Return catalogue entries whose window intersects [start, end)."""
    return {
        name: ev
        for name, ev in KNOWN_BGP_EVENTS.items()
        if ev["start"] < end and ev["end"] > start
    }


def recommended_starter_events() -> list[str]:
    """
    The events worth attempting first, and why.

    Chosen for high-confidence timing, modern collector coverage (2018+,
    so rrc00 has a large peer set and RPKI data also exists for the same
    day), and complementary anomaly types — so the evaluation set exercises
    origin features, path features and withdrawal features rather than
    three variations of the same signal.
    """
    return [
        "amazon_route53_hijack_2018",   # hijack   — origin change, more-specifics
        "google_mainone_leak_2018",     # leak     — path change only, no origin change
        "verizon_dqe_leak_2019",        # leak     — more-specific explosion
        "facebook_outage_2021",         # outage   — withdrawal burst
    ]
