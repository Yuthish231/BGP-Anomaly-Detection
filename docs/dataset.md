# Dataset Documentation

## Overview

This document records BGP data sources, formats, acquisition decisions,
licensing terms, and known BGP incident datasets for the capstone project.

---

## 1. Primary Data Source: RIPE RIS

**URL**: https://data.ris.ripe.net/

**Operator**: RIPE NCC (Réseaux IP Européens Network Coordination Centre)

**Description**: 
RIPE Routing Information Service (RIS) collects BGP routing data from
approximately 30 globally distributed route collectors (rrc00–rrc26).
Each collector peers with multiple BGP speakers (autonomous systems)
and records all BGP UPDATE messages it receives.

**File Format**: MRT (Multi-threaded Routing Toolkit), RFC 6396
- **BGP4MP**: Incremental BGP UPDATE messages (what we use)
- **TABLE_DUMP_V2**: Full routing table snapshots (RIB dumps)

**File naming**:
```
updates.YYYYMMDD.HHMM.gz    ← BGP UPDATE stream (5-minute intervals)
bview.YYYYMMDD.HHMM.gz      ← RIB snapshot (every 8 hours)
```

**Update frequency**: Files produced every 5 minutes per collector

**Typical file size**: 1–10 MB compressed (varies by time of day and event)

**License**: Freely available for research. No registration required.
Cite RIPE NCC when publishing results.

**Best collectors for global coverage**:
- `rrc00` — LINX/London (many global peers, good starting point)
- `rrc01` — Vienna
- `rrc04` — Geneva/CERN
- `rrc11` — NYIIX/New York

---

## 2. Secondary Data Source: RouteViews

**URL**: http://archive.routeviews.org/

**Operator**: University of Oregon Route Views Project

**Description**:
The oldest BGP archive (since 1997). Complementary geographic coverage
to RIPE RIS. Archive covers many important historical BGP incidents.

**File naming**:
```
http://archive.routeviews.org/bgpdata/YYYY.MM/UPDATES/
```

**License**: Freely available for research.

---

## 3. Known BGP Incidents (Labelled Events)

The following documented incidents can be used to evaluate whether
our model flags the correct time periods.

| Event | Date | Description | Source |
|-------|------|-------------|--------|
| Pakistan Telecom YouTube Hijack | 2008-02-24 | AS17557 hijacked YouTube (AS36561) prefixes | RIPE, Renesys |
| Indosat Route Leak | 2014-04-02 | AS4761 leaked ~320k prefixes | RIPE, BGPMon |
| Cloudflare Outage | 2022-06-21 | Self-inflicted BGP misconfiguration | Cloudflare blog |
| Google Route Leak | 2018-11-12 | Nigerian ISP (AS37282) leaked Google routes | ThousandEyes |

These events are verifiable through public post-mortems and can serve
as qualitative validation points even without formal labels.

---

## 4. Development Dataset Strategy

### Phase 1 (current)
- Source: RIPE RIS rrc00
- Volume: Single 5-minute update file (~2-5 MB compressed)
- Purpose: Validate parser and feature extraction pipeline

### Phase 2
- Source: RIPE RIS rrc00
- Volume: 24-hour update stream (288 files × ~3 MB = ~864 MB raw)
- Purpose: Build feature distribution baseline

### Phase 3 (anomaly evaluation)
- Source: RIPE RIS rrc00 around a known incident date
- Example: 2008-02-24 (YouTube hijack)
- Volume: ±2 hours around the incident
- Purpose: Qualitative validation of anomaly detection

---

## 5. Raw Data Schema

Each parsed BGP UPDATE record has the following schema:

| Column | Type | Description | Null? |
|--------|------|-------------|-------|
| timestamp | datetime[UTC] | When the collector received the update | No |
| prefix | str | Announced/withdrawn NLRI (e.g. "8.8.8.0/24") | No |
| prefix_length | int | CIDR prefix length | No |
| origin_as | str | Last AS in AS_PATH (route originator) | Yes (withdrawals) |
| as_path | str | Space-separated AS numbers | Yes (withdrawals) |
| as_path_length | int | Number of AS hops | No |
| update_type | category | 'A' = Announce, 'W' = Withdraw | No |
| collector | str | RIPE RIS collector ID | No |
| peer_as | str | AS of the BGP peer | No |
| peer_ip | str | IP of the BGP peer | No |

---

## 6. Feature Schema

See `docs/features.md` for the ML feature schema.

---

## 7. Data Ethics and Licensing

- All RIPE RIS and RouteViews data is publicly available without registration
- BGP routing data is considered "infrastructure metadata" and contains no personal data
- Usage: Academic research only for this project
- Citation: RIPE NCC should be cited in any publications using their data

---

## 8. Notes on Data Quality

- BGP data is inherently noisy: route flaps, policy changes, and collector
  artefacts all produce "unusual" updates that are not security incidents
- A high false positive rate is expected initially
- The model should be evaluated against known incidents, not just raw anomaly count
- Withdrawn routes have no AS_PATH; this is expected and handled in the pipeline
