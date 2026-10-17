# Project Updates — October 2026

## Update, 18 October: full day running end to end

- **A full day of real data now runs through the whole pipeline**
  (2026-08-03, rrc00): 102.2M BGP updates → 1,439 windows and 10.5M
  prefix-windows → 19,519 incidents (49 critical, 184 high, 444 medium),
  all served by the dashboard.
- **Runs on a busy laptop.** Heavy stages were redesigned to work in
  bounded memory (peak < 1 GB) by processing prefixes in hash buckets and
  time in chunks, with on-disk working tables. Outputs were verified
  identical to the previous implementation.
- **Reproducibility bug fixed:** same-second updates were ordered
  arbitrarily, so flap counts varied between runs. Now ordered by file
  position; results are identical across runs.
- **Live feed verified:** 258,405 live updates from RIPE RIS Live in two
  minutes.
- **Still to do:** formal accuracy evaluation (injected events and real
  incidents), reducing low-severity ML-only incidents, and the write-up.

---

A short summary of what was analysed, improved and added in this round.
For the full state of the project see [`PROJECT_STATE.md`](../PROJECT_STATE.md).

---

## 1. Analysis: where the project stood

The data and ML pipeline (Phases 1–5) was solid: bgpkit parsing, DuckDB
features at two levels, three ground-truth sources and leak-free temporal
evaluation. Four gaps stood out:

| Gap | Why it mattered |
|---|---|
| Detection ran only on **collector-wide** windows | No alert could ever name a prefix or an AS — the dashboard would have had nothing actionable to show |
| **Route leaks were invisible** | RPKI checks only the origin, and a leak keeps the real origin. `new_as_edge_count` is a weak proxy that also fires on every new peering |
| Alerts were **thousands of independent rows** | One hijack of 40 prefixes over 12 minutes = hundreds of rows; no grouping into events |
| **Phase 6 not started** | `backend/main.py` was a health-check stub; no database, API or dashboard. `docker-compose.yml` referenced files that did not exist |

---

## 2. Improvements to the idea and the tools

| Before | After | Reason |
|---|---|---|
| Pure ML: "flag what is statistically unusual" | **Hybrid: rule evidence + ML, fused into one score** | Real systems (ARTEMIS, BGPalerter) are rule-led with statistical support. ML alone floods analysts with benign traffic-engineering events |
| No routing knowledge beyond RPKI | **CAIDA AS relationships + valley-free (Gao–Rexford) check** | The standard formal definition of a route leak (RFC 7908); it names the leaking AS |
| One alert per window | **Incident correlation** by offending AS + time gap | Analysts triage events, not rows |
| PostgreSQL required | **SQLAlchemy, SQLite by default**, PostgreSQL via `DATABASE_URL` | Runs on any machine with zero setup; production target unchanged |
| Labels only from RPKI, incidents, synthetic | **+ analyst feedback** (triage verdicts exported as labels) | A fourth, human-in-the-loop ground-truth source for the supervised models |

---

## 3. New features

### 3.1 Valley-free route-leak detection — `src/enrichment/as_relationships.py`
- Loads the CAIDA serial-2 snapshot **for the month of the data**, the same
  date-matching principle already used for RPKI.
- Walks each AS path origin → observer; a route that goes *down or across*
  and then *up or across again* is a leak, and the AS at that turn is named.
- Also flags **private/reserved ASNs** in public paths (RFC 6996/5398/7607).

### 3.2 Rule evidence — `src/detection/evidence.py`
For every (window, prefix), one DuckDB query reports:
- **New origin** for a prefix already announced by another AS (hijack shape)
- **RPKI invalid-origin**
- **New or spiking leaker** (see measured noise below)
- **Private/reserved ASN** in the path

### 3.3 Fusion and severity — `src/detection/fusion.py`
- Evidence and ML combine by **noisy-OR**, scaled by **visibility** (how many
  collector peers saw the offending route).
- A new origin that has a **business relationship** with the previous origin
  (customer/provider/peer in CAIDA) is down-weighted as a likely legitimate
  re-origination.
- Severity bands: critical ≥ 0.85, high ≥ 0.65, medium ≥ 0.45, low ≥ 0.25.
  The weights are stated priors, intended for a sensitivity analysis.

### 3.4 Incident correlation — `src/detection/correlator.py`
Groups alerts by offending AS (hijack, leak, RPKI-invalid, private ASN), by
time (outage, flapping, collector-wide) or by prefix (ML-only), with a
10-minute gap rule. Each incident gets a stable key, a plain-English summary,
evidence list and example AS path.

### 3.5 Prefix-level ML detection
The `detect` stage now also fits Isolation Forest on **prefix-level** features
and explains flagged rows with SHAP.

### 3.6 Database, API and dashboard (Phase 6)
- `src/storage/` — incidents, alerts, activity, pipeline runs. Re-publishing
  **keeps analyst triage** for incidents with the same key.
- `backend/` — FastAPI: statistics, activity, incidents (filter/search/sort),
  incident detail, **triage (PATCH)**, alerts, prefix and AS lookup, models,
  comparison, runs, **label export (JSON/CSV)**, real-time control.
- `frontend/` — React + Vite + Tailwind dashboard: Overview, Incidents,
  Incident detail (evidence, score breakdown, **annotated AS path**, triage),
  Prefix/AS lookup, Real-time, Models. Light/dark themes, works at phone width.

### 3.7 Real-time worker — `backend/services/realtime.py`
Runs the Half-Space Trees stream detector from the dashboard on **RIS Live**
or a **replay** of stored data, plus a per-update private-ASN check. Stream
alerts are grouped into stream incidents.

### 3.8 New pipeline stages
```
python -m src.pipeline --stages features,detect,correlate,publish --window 1min
```
`correlate` (evidence → fusion → incidents) and `publish` (to the database).

---

## 4. Measured on the real 30-minute rrc00 sample (2026-08-03)

These figures show that the machinery works and what it costs. **They are not
evaluation results** — 30 minutes of data is too little to report.

| What | Result |
|---|---|
| Valley-free violations, all links | 19% of announcements — **72% of them on the link into the collector peer** (vantage-point feeds) |
| After excluding that link | 5.5%, from 146 ASes — chronic CAIDA misinferences (AS6939 leads) |
| After "new or spiking leaker" filter | 22 route-leak incidents in 30 min |
| Private ASN found in real paths | **AS64515 in 59 (mostly IPv6) prefixes** — a genuine finding |
| Full chain (features → publish) | 1.78M updates → 2,328 alerts → **290 incidents** (1 critical, 3 high, 10 medium) in ~166 s |
| Evidence query | 228 s → **3.5 s** after restructuring |
| Streaming detector | **7.6× faster** (fixed per-record timestamp flooring); replay at ~12k records/s |

**Synthetic injection check** (8 injected events): hijack ×2, sub-prefix
hijack, route leak ×2, flap and outage were recovered. The **burst was
missed** — it added ~12.5k updates per window against a background of
62k ± 16k, i.e. below one standard deviation. Caveat: the injector uses
reserved ASNs, so the private-ASN check catches its hijacks and leaks
trivially. **Do not credit synthetic results to the valley-free check**;
evaluate it on `google_mainone_leak_2018` instead.

---

## 5. Tests

**86 passing** (63 existing + 23 new): valley-free logic, evidence, fusion,
correlation, publishing, and every API route including triage carry-over.

```
python -m pytest tests/ -m "not integration"
```

---

## 6. How to run the application

```powershell
.\venv\Scripts\Activate.ps1
python -m src.pipeline --stages features,detect,correlate,publish --window 1min
cd frontend; npm install; npm run build; cd ..
uvicorn backend.main:app --port 8000        # open http://localhost:8000
```
Development UI with hot reload: `npm --prefix frontend run dev` (port 5173,
proxies `/api` to 8000). Docker: `docker compose --profile backend up`
(the image build has not been tested yet).

---

## 7. Limitations and next steps

- **Data volume is still the main blocker.** Download 24h+
  (`python -m src.pipeline --hours 24 ...`) before quoting any number.
- **Update-only data has no baseline RIB**, so "new origin/leaker" can fire on
  prefixes that were simply quiet earlier. Seeding state from a RIB dump at the
  start of the range is the next improvement.
- CAIDA relationships are inferred; siblings and partial transit legitimately
  break valley-free.
- The live RIS feed path is written and validated by replay, but has not yet
  been run against the live feed.
- Fusion weights are priors; once enough analyst verdicts accumulate, learn
  them (e.g. logistic regression over the score components).
