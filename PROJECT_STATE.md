# BGP Anomaly Detection — Project State & Handoff

> **READ THIS FIRST.** This is the canonical state-of-project document.
> Any model or developer picking up this project should read this file
> before touching code or re-analysing the repository.
> Update it at the end of every significant work session.

| Field | Value |
|---|---|
| **Title** | AI-Based BGP Route Anomaly Detection Using Machine Learning |
| **Type** | MSc Cyber Security capstone |
| **Root** | The repository root (moved to a new laptop in December 2026) |
| **Last updated** | 2026-12-25 |
| **Tests** | 123 passing (`pytest -m "not integration"`) |
| **Python** | 3.12.10, venv at `.\venv\` |

---

## 1. Read this before anything else

**The project plan is in `README (2).md`** (identical content to the `.docx`).
It defines scope, architecture and a 7-phase roadmap. It has NOT been
rewritten — it is still the specification. This document records what has
actually been *built*, where it deviates from the plan, and why.

**Three things about the state of the work:**

1. The data pipeline was rebuilt on 2026-08-29 because it had two silent
   data-loss bugs. Everything measured before that date is invalid.
2. There is currently only **30 minutes** of BGP data on disk. That is
   enough to prove the pipeline works and nowhere near enough to train or
   evaluate a model. **Downloading 24h+ is the single highest-priority
   task.** See §7.
3. The "no labels exist" blocker in the original plan has been resolved.
   Three independent ground-truth sources are implemented. Supervised
   models are now legitimately trainable.
4. **2026-10-05:** hybrid rule + ML detection, incident correlation, and the
   whole of Phase 6 (DB, FastAPI, React dashboard, real-time worker) were
   added. See section 4b and `docs/UPDATES.md` (the short user-facing summary).
5. **2026-10-18:** the pipeline now runs a FULL DAY (2026-08-03, 102M updates)
   end to end in bounded memory, and the dashboard serves it. The live RIS
   feed has been exercised. See section 4c.
6. **2026-12-25:** set up on a new laptop and made compatible with DuckDB 2.x.
   See section 4d.

---

## 2. What the system does

```
RIPE RIS / RouteViews archives          RIPE RIS Live (WebSocket)
            |                                       |
            v                                       v
   src/ingestion/bgp_loader.py            src/realtime/streaming_detector.py
   (time-range, concurrent, resumable)      (RISLiveClient)
            |                                       |
            v                                       |
   src/parsing/bgp_parser.py                        |
   (bgpkit -> Parquet, one file per MRT)            |
            |                                       |
            v                                       |
   src/preprocessing/cleaner.py                     |
            |                                       |
            +-----------------+---------------------+
            |                 |                     |
            v                 v                     v
   src/features/extractor.py  src/labeling/   StreamingWindowState
   (DuckDB SQL over Parquet)  rpki.py               |
            |                 incidents.py          v
            |                 synthetic.py    HalfSpaceTrees (online)
            |                       |               |
     +------+------+                |               v
     |             |                |            alerts
  collector     prefix              |
  features      features            |
     |             |                |
     +------+------+                |
            v                       v
     src/models/            ground-truth labels
     isolation_forest.py  <---------+
     comparison.py
     supervised.py
            |
            v
     runs/*.json  (provenance)
```

---

## 3. Current status by phase

| Phase | Plan | Actual state |
|---|---|---|
| 1 — Initialisation | Complete | **Complete** |
| 2 — Data acquisition & parsing | Complete | **Complete and rebuilt.** Multi-day downloader, bgpkit parser, IPv6 + withdrawals fixed |
| 3 — Feature engineering | In progress | **Complete.** 37 collector-level + 26 prefix-level features, DuckDB SQL |
| 4 — ML baseline & evaluation | In progress | **Full day processed (1,439 windows, 10.5M prefix-windows).** Injected events and the 2021 Facebook outage tested 2026-12-25 (`docs/evaluation.md`) |
| 5 — Real-time detection | Not started | **Complete.** Replay verified; live RIS feed verified 2026-10-17 (258k updates in 120 s) |
| 6 — Backend / DB / dashboard | Not started | **Complete (2026-10-05).** SQLAlchemy (SQLite/Postgres), FastAPI, React dashboard, triage |
| 7 — Testing & documentation | Not started | 123 tests; `docs/UPDATES.md`; dissertation write-up not begun |

**Bottom line:** the system works end to end on a full day of real data.
What is missing is reliable outage detection, more real incidents and the write-up.

---

## 4. What was changed on 2026-08-29, and why

### 4.1 Two silent data-loss bugs (critical)

Measured on one real file, `rrc00 updates.20260803.0000.gz`:

| | Old pipeline | Actual file contents |
|---|---|---|
| Records parsed | 50,000 | 395,256 |
| Withdrawals | **0** | 27,373 |
| IPv6 records | **0** | 163,044 (41%) |
| Time span | 38 seconds | 5 minutes |

**Bug 1 — every withdrawal was dropped.** The parser read
`bgp_message['withdrawn']`. mrtparse names that key `withdrawn_routes`, so
the lookup always returned `[]`. Consequently `withdrawal_count`,
`withdrawal_ratio` and every flap feature were structurally zero. A
withdrawal-based event such as the Facebook 2021 outage was undetectable
in principle, not just in practice.

**Bug 2 — every IPv6 update was dropped.** The parser only read the `nlri`
list, which by definition holds IPv4. IPv6 travels in `MP_REACH_NLRI` (attr
14) and `MP_UNREACH_NLRI` (attr 15). 41% of the data was invisible.

Combined with an unlifted 50,000-record development cap, the model was
trained on ~13% of the data, biased to IPv4 announcements, covering 38
seconds. **Both bugs are fixed, and both have regression tests**
(`tests/test_parser.py::TestMultiprotocolAndWithdrawals`).

### 4.2 Parser backend: mrtparse → pybgpkit-parser

The plan ruled out PyBGPStream because it needs a C toolchain on Windows.
Correct at the time, but `pybgpkit-parser` — Python bindings over the Rust
`bgpkit-parser` crate — ships a prebuilt `cp39-abi3-win_amd64` wheel. No
compiler needed, and it is roughly 10x faster, handles IPv6 and withdrawals
natively, and exposes communities, next-hop, MED, LOCAL_PREF and aggregator.

mrtparse is kept as an automatic fallback (`PARSER_BACKEND=auto`) and its
two bugs were fixed too, so the fallback path is correct rather than merely
present.

### 4.3 Cleaner was destroying signal

The duplicate key was `(timestamp, prefix, peer_as, update_type)` — which
treats two announcements of the same prefix from the same peer in the same
second **with different AS paths** as duplicates. Those are path changes:
exactly the event the project detects. It removed 8,722 of 50,000 records
(17%). The key now includes `as_path` and `peer_ip`.

### 4.4 The window-size problem

RIPE RIS publishes one file per **5 minutes**. With 5-minute windows,
**1 file = 1 feature row**. The previous run had one file, so to get any
rows at all the window was shrunk to 5 seconds, producing 8 rows. A
5-second "announcements per window" count measures parser interleaving, not
routing behaviour, and every temporal feature becomes meaningless.

The loader now takes a datetime range and downloads concurrently:

| Duration | Files | 5-min rows | 1-min rows | Approx. size |
|---|---|---|---|---|
| 1 hour | 12 | 12 | 60 | ~55 MB |
| 24 hours | 288 | 288 | 1,440 | ~1.3 GB |
| 7 days | 2,016 | 2,016 | 10,080 | ~9 GB |

### 4.5 Two-level features (the biggest design change)

The original design produced one feature row per window, aggregated over
every prefix. That is right for detecting large-scale **instability** and
matches the literature. It is **wrong for detecting a hijack**: one prefix
out of ~8,000 moves a collector-wide average by a fraction of a percent.
The signal is averaged into nothing — a dilution problem no amount of
model tuning can fix.

So both levels are now extracted:

- **collector level** — one row per window. Answers *"is something wrong?"*
- **prefix level** — one row per (window, prefix). Answers *"with what?"*,
  and gives the dashboard something to name in an alert.

Verified on 30 minutes of real data: 29 collector windows vs **137,231
prefix-windows containing 141 genuine MOAS conflicts** — hijack-relevant
signal that the collector view hides completely.

### 4.6 Feature extraction: Python loops → DuckDB SQL

The old extractor looped windows in Python with a nested `groupby` per
prefix. Fine at 41k records; a day of rrc00 is ~100M and it would not
finish. It is now SQL executed by DuckDB directly over the Parquet
directory — streaming, out-of-core, multi-threaded. A pandas DataFrame is
accepted as a source too, so tests exercise the same SQL.

### 4.7 IPv6 thresholds

`is_host_route` and `is_very_specific` compared `prefix_length` against 25
and 32 unconditionally. Applied to IPv6 that is meaningless — a /32 IPv6
prefix is a large ISP allocation, not a host route. Now address-family
aware (/25+ and /32 for IPv4; /49+ and /128 for IPv6). This only became
visible once IPv6 was actually being parsed.

### 4.8 Isolation Forest severity thresholds were unreachable

Severity used hardcoded cut-offs (`-0.05` suspicious, `-0.15` anomalous).
`decision_function` has no absolute scale — on the first real dataset every
score fell in `[-0.02, +0.19]`, so `-0.15` could never be reached and the
severity column was permanently "normal". Thresholds are now calibrated as
quantiles of the training score distribution and stored on the model.

### 4.9 Labels now exist

See §5. This is what unblocks Phase 4 and the supervised models.

### 4.10 Other

- `joblib` + a human-readable `.metadata.json` sidecar instead of bare pickle.
- Non-ASCII characters removed from `print()` — they crashed on the Windows
  cp1252 console.
- `pipeline.py`: one entry point, writes `runs/run_<ts>.json` provenance.
- Prefix validation memoised over distinct prefixes (~13x fewer calls).

---

## 4b. What was added on 2026-10-05, and why

**Gaps found:** detection only scored collector-wide windows (no alert could
name a prefix/AS); route leaks were undetectable (RPKI is origin-only);
alerts were not grouped; Phase 6 did not exist; docker-compose referenced
missing `Dockerfile.backend` and `scripts/init_db.sql`.

1. **Valley-free route-leak check** — `src/enrichment/as_relationships.py`.
   CAIDA serial-2, date-matched by month, cached in `data/external/caida/`.
   The link into the collector peer is **skipped by default**: on real rrc00
   data it produced 72% of all violations (vantage-point full-table feeds look
   like peering to CAIDA). Remaining background: 5.5% of announcements, 146
   ASes, led by AS6939 — misinference, not leaks. Also flags bogon ASNs.
2. **Rule evidence** — `src/detection/evidence.py`. Per (window, prefix):
   new origin with a *prior announced* origin, RPKI invalid-origin, new leak,
   bogon ASN. A leak counts only if the leaker is new after a warm-up (10% of
   the span) with >= 5 prefixes, or spikes to >= max(20, 5x its median).
   **Every step is a materialised temp table**: as one CTE chain DuckDB took
   228 s; now 3.5 s. Prior origin must come from announcements — counting
   withdrawals produced 133 false "hijacks" by one AS.
3. **Fusion** — `src/detection/fusion.py`. Noisy-OR of stated prior weights,
   scaled by visibility (peers that saw the offending route). A new origin with
   a CAIDA relationship to the old origin is down-weighted. ML-only rows need
   the top 1% of prefix-level IF scores. Flap threshold = max(20, dataset
   p99.9) (a fixed 4 flips matched 10% of all rows).
4. **Correlation** — `src/detection/correlator.py`. Key by offending AS / time
   / prefix depending on type; 10-min gap (`INCIDENT_GAP_MINUTES`); stable
   SHA1 incident keys so triage survives re-publishing.
5. **Pipeline** — `detect` now also fits a prefix-level IF (SHAP on flagged
   rows only). New stages `correlate` (default) and `publish` (`--publish`).
   Outputs in `data/results/`.
6. **Storage** — `src/storage/`. `DATABASE_URL` defaults to SQLite
   `data/bgp_anomaly.db`. Publishing replaces batch rows, keeps stream rows,
   and carries analyst status/notes over by incident key. SQLite returns naive
   datetimes: the API normalises everything to UTC (`backend/schemas.py`).
7. **API** — `backend/`. Routes in `routes/overview.py`, `routes/incidents.py`,
   `routes/realtime.py`. `/api/feedback/export` turns confirmed/false-positive
   verdicts into labels — a fourth ground-truth source.
8. **Real-time worker** — `backend/services/realtime.py`, replay or RIS Live,
   HST + live bogon check, stream incidents. `StreamingWindowState.add` now
   buckets by integer epoch seconds: `Timestamp.floor` per record was ~70% of
   runtime (now 7.6x faster, ~12k records/s on replay).
9. **Dashboard** — `frontend/` (React 19, Vite 6 — Node 20.16 is too old for
   Vite 7+, Tailwind 4, Recharts). Served by FastAPI from `frontend/dist`.

**Real 30-min sample, end to end:** 1.78M updates -> 2,328 alerts -> 290
incidents (1 critical, 3 high, 10 medium, 276 low). Genuine finding: private
AS64515 in paths for 59 (mostly IPv6) prefixes. **Injected events:** 6 of 8
recovered; the burst is below 1 SD of background and is missed. The injector
uses reserved ASNs, so the bogon check catches synthetic hijacks/leaks
trivially — never credit synthetic leak recall to the valley-free check.

---

## 4c. Full-day scale work (2026-10-07 to 2026-10-18)

**Why:** the first full-day run never finished. The machine has 13.9 GB RAM
but typically only **1.5–2.5 GB free** (browser, Steam, Spotify, Docker…).
The old feature SQL spilled 15 GB and, with a fixed 6 GB DuckDB cap, the OS
swapped and the job stalled for hours without failing.

1. **Parallel parse and clean** — one process per 5-minute file
   (`PIPELINE_WORKERS`, default min(4, CPUs−2)). Parse of 282 files ~40 min.
2. **`src/duckdb_util.py`** — every heavy DuckDB session: memory cap = half of
   *currently free* RAM (`DUCKDB_MEMORY_LIMIT=auto`), 4 threads, on-disk
   throwaway work DB in `data/.duckdb_tmp/` (compressed), deleted afterwards.
3. **Feature engine rewrite** (`src/features/extractor.py`):
   - prefix buckets `hash(prefix) % K` (~6M records each,
     `FEATURE_ROWS_PER_SLICE`): LAG taxonomy, first-seen origin, MOAS and all
     prefix-level features are exact per bucket;
   - time chunks for history-free collector aggregates (exact per window);
   - AS-edge novelty from DISTINCT paths only (was ~450M exploded rows);
   - `extract_to_parquet()` writes via DuckDB COPY, no pandas round-trip.
   **Verified identical** to the previous SQL on the 30-min sample, unsliced
   and forced into 7 buckets/7 chunks.
4. **Determinism bug fixed** — `ORDER BY timestamp` left same-second records
   (MRT has 1 s resolution) in arbitrary order, so flip/dup counts changed
   run to run. Tiebreak on `file_row_number` (file order). Counts moved
   ≤0.5% vs the old output; now identical across runs.
5. **Evidence rewrite** (`src/detection/evidence.py`) — no per-record
   materialisation; verdicts per DISTINCT path / (prefix, origin) in batches,
   keeping only bad ones; final pass reads only candidate groups.
   **Verified identical** to the previous output.
6. **Detect** — `score_prefix_file()` fits the prefix IF on a 300k reservoir
   sample (seed 42), scores in 250k-row batches straight to Parquet, SHAP on
   the top 1% capped at 2,000 rows.
7. **Correlate** — `fusion.load_ml_candidates()` selects the ML rows in DuckDB
   (cume_dist = pandas pct-rank) instead of loading 10M rows into pandas.
8. **Inject** — `src/evaluation/injection.py` injects one event per file
   instead of concatenating a day in pandas; injector sort is now stable.

**Full-day result (2026-08-03, rrc00, 1-min windows)** — run manifest
`runs/run_20261017T204548Z.json`:

| | |
|---|---|
| Updates processed | 102,209,692 |
| Collector windows | 1,439 (72 flagged by IF: 15 anomalous, 57 suspicious) |
| Prefix-windows | 10,547,182 (524,382 flagged, 2,003 SHAP-explained) |
| Evidence rows | 80,824 |
| Alerts → incidents | 126,637 → 19,519 (49 critical, 184 high, 444 medium, 18,842 low) |
| Incident types | ml_anomaly 16,545 · rpki_invalid 1,197 · hijack 792 · route_leak 789 · bogon_path 149 · collector 31 · outage 15 · flapping 1 |
| Stage times | features ~50 min compute · detect 8.7 min · correlate 9.2 min · publish 3.3 min |
| Peak worker RAM | < 1 GB |

The features stage wall time in the manifest (14,660 s) includes a ~3 h
pause while the PC slept — the run resumed and completed correctly.

**Live RIS feed (Phase 5) verified 2026-10-17:** 258,405 live updates from
rrc00 in 120 s (~2,150/s); HST learning (needs ~250 windows before alerting).

**Known noise:** 16,545 of 19,519 incidents are low-severity ML-only, keyed
per prefix. The dashboard's highest-severity views are unaffected; reducing
this (e.g. group ML-only by time, or raise the ML floor) is a refinement.

---

## 4d. New laptop and DuckDB 2.x (2026-12-25)

1. **DuckDB 2.x** (tested with 2.0.1) removed two things the code used: the
   `x -> ...` lambda syntax (`src/features/extractor.py`, now `lambda x: ...`,
   which needs DuckDB >= 1.3) and `fetchone()` on relations
   (`src/pipeline.py`, now `duckdb.execute`). Features for the first two files
   of 2026-08-03 are identical to the October output on every column.
2. **Live page** listed stream incidents only if they were among the 20 newest
   of all incidents, so a replay showed none once a full day was loaded.
   `/api/incidents` now takes `source=batch|stream`.
3. **UTC date:** the correlate stage took the data date in the machine's local
   timezone, so on a UTC+05:30 machine data starting after 18:30 UTC was
   checked against the next day's ROAs. The October run (from 00:00) was not
   affected.
4. **Injection:** injected files could not be read by DuckDB 2 (nanosecond
   timestamps), and the truth table listed at most 50 prefixes per event, so
   correct detections of large events were scored as false positives.
   Comparison runs from August used the truncated labels.
5. **Dashboard database:** refreshed on 2026-12-25 with the sub-prefix rule,
   leak-size scoring and the outage detector (24,390 batch incidents, run
   `run_20261224T225048Z`). Local backups: `data/bgp_anomaly_october_2026.db`,
   `data/bgp_anomaly_before_outage_detector.db` and `data/results/october_2026/`.
   Refresh with `python -m src.pipeline --stages correlate,publish --window 1min`.
6. **Evidence stage:** the final aggregation runs in slices, because it ran out
   of memory with about 1.3 GB free. AS lists are now sorted: their order was
   arbitrary, so the named AS, and with it the incident key that carries triage
   over, could change between runs. Scores were not affected.
7. **Not transferred:** the raw MRT files (`data/raw/`), `venv/` and
   `node_modules/`. Parsed and cleaned Parquet, features, results and the
   database are present. Recreate the environment with
   `py -V:3.12 -m venv venv` and `pip install -r requirements.txt`. Re-parsing
   needs a fresh download.

---

## 5. Ground truth — the three sources

The plan said labels were unavailable and deferred supervised learning
indefinitely. It also floated using Isolation Forest's own output as
pseudo-labels — that is **circular** and would only measure how well one
model imitates another. Three non-circular sources are now implemented.

### 5.1 RPKI validation — `src/labeling/rpki.py`

Compares each announcement's (prefix, origin AS) against signed ROAs.
Dense, objective, externally verifiable, and **date-matched**: RIPE archives
a daily ROA dump per RIR back to 2011, so a 2018 announcement is validated
against the 2018 ROA set rather than today's.

Verified on real data (2026-08-03, 982,543 ROA payloads across all 5 RIRs):

```
valid      241,621   72.30% of announcements
invalid        178    0.05%   (116 wrong-origin, 62 maxLength)
not-found   92,416   27.65%
```

**Limitations that must appear in the dissertation:**
- Most invalids are **stale ROAs or maxLength misconfiguration, not
  attacks**. `validate_detailed()` separates wrong-origin from
  too-specific for exactly this reason.
- ~28% of announcements have no ROA, so recall measured against RPKI is a
  **lower bound**.
- **Origin-only.** Route leaks keep a legitimate origin and stay
  RPKI-valid. Never evidence leak detection with RPKI.

### 5.2 Documented incidents — `src/labeling/incidents.py`

13 real routing incidents with timings, victim prefixes and offending ASNs.
Every entry carries `confidence` and `source`, and `verify_before_use=True`
meaning **the timing has not yet been checked against RIS data in this
project**. Verify against RIPEstat BGPlay and cite the primary source, not
this file, before using any of them as evaluation ground truth.

`recommended_starter_events()` returns four with high-confidence timings,
modern collector coverage, and *complementary anomaly types*:

| Event | Type | Why it is in the set |
|---|---|---|
| `amazon_route53_hijack_2018` | hijack | origin change + more-specifics |
| `google_mainone_leak_2018` | leak | **origin unchanged** — origin features must stay silent |
| `verizon_dqe_leak_2019` | leak | more-specific explosion |
| `facebook_outage_2021` | outage | withdrawal burst |

### 5.3 Synthetic injection — `src/labeling/synthetic.py`

Injects controlled anomalies into **cleaned records, before feature
extraction** — so the real feature pipeline decides what the event looks
like, rather than us guessing what a hijack does to 37 columns.

Six types, all verified working: `hijack`, `subprefix_hijack`,
`route_leak`, `flap`, `burst`, `outage`. Attacker ASNs come from RFC 5398 /
RFC 6996 reserved ranges so synthetic events can never be mistaken for real
ones.

The `route_leak` generator deliberately **preserves the origin AS** and
inserts the leaker mid-path. Origin features will not fire; path-novelty
features should. That makes it the discriminating test of whether
`new_as_edge_count` earns its place.

**What injection measures:** sensitivity to a *known* anomaly shape as a
function of magnitude. **What it does not measure:** performance on real
attacks. Report it alongside the other two, never alone.

---

## 6. Verified results so far

Everything below is from **30 minutes** of rrc00 data. These numbers
demonstrate the machinery works. **They are not results** — the sample is
far too small. Do not quote them.

**Pipeline throughput** (6 files, 2.08M records):
- Parse: ~26 s/file (395k records)
- Clean: 2,080,000 → 1,882,126 records; 165,587 withdrawals; 727k IPv6
- Features: 29 collector windows, 137,231 prefix-windows in 45 s

**Detector comparison** (prefix level, synthetic labels, 25,195 rows, 0.63% positive):

| Detector | Avg precision | ROC-AUC | P@20 | FPR |
|---|---|---|---|---|
| IsolationForest | 0.0564 | 0.746 | 0.20 | 0.006 |
| Threshold(p99) | 0.0317 | 0.619 | 0.10 | 0.006 |
| HalfSpaceTrees | 0.0309 | 0.569 | 0.20 | 0.006 |
| EWMA z-score | 0.0275 | 0.665 | 0.15 | 0.006 |
| LocalOutlierFactor | 0.0081 | 0.601 | 0.00 | 0.006 |

Chance = 0.0063, so Isolation Forest is ~9x better than random — but the
absolute number is low and 30 minutes of data cannot support a conclusion.

**Explainability works.** Real output from the detect stage:

```
2026-08-03 00:28:00  score=-0.0155  anomalous
  indicator: possible prefix hijack (MOAS / new origin); possible route
             leak (unseen AS adjacency); route flapping; AS_PATH loop
  driven by: unique_as_path_count=22480 (impact -0.301),
             max_prepend_count=35 (-0.211), unique_origin_as_count=2449 (-0.208)
```

---

## 7. Next actions, in priority order

### PRIORITY 1 — gradual outages
The outage detector (`src/detection/outage.py`) was designed on Facebook 2021 and
tested unchanged on two others (`docs/evaluation.md`): Rogers 2022 passed (735 of
740 prefixes), Optus 2023 failed (68 of 149) because it fell in two steps and
stalled just below LOST_SHARE for longer than RAPID_MINUTES. Facebook, Rogers and
Optus have now all been seen: a fix needs a **different** outage as its test.

### PRIORITY 1b — reduce the noise of the sub-prefix rule
The rule (`_subprefix_verdicts` in `evidence.py`) and leak-size scoring
(`leak_strength` in `fusion.py`) doubled detections at medium or higher on
unseen injected events (24 -> 48 of 105) but raised medium incidents from 25
to 45 per hour. About a third of its flags are networks of one organisation
(AS721 blocks) with no CAIDA link; try the CAIDA AS-to-organisation dataset.
See `docs/evaluation.md`. Any further change must be tested
with **new seeds**: 1-5 and 101-105 have been seen.

### PRIORITY 2 — more real hijacks, and a real leak
Amazon Route 53 2018 was tested unchanged (`docs/evaluation.md`): all 5 prefixes
flagged in the first minute and the attacker named, but at low severity (0.30,
one peer, no RPKI record), rank 920 of 1,371. Candidate change: raise the score
when one AS takes several prefixes of one holder at once. Test it on a hijack
other than Amazon, for example `rostelecom_hijack_2020`. Also test
`google_mainone_leak_2018`; no real leak has been tested.

### PRIORITY 3 — full evaluation matrix
Run every detector against all three label sources at both feature levels.
This is the core results chapter. `python -m src.pipeline --hours 24 --rpki --inject --compare`

### PRIORITY 4 — seed state from a RIB dump
Update files only show prefixes that change, so "new origin / new leaker"
fires on prefixes that were merely quiet earlier. Load the RIB dump at the
start of the range to initialise the `fo`/`fl` history in `evidence.py`.

### PRIORITY 5 — reduce ML-only incident noise
16,545 low-severity ML-only incidents per day. Group ML-only alerts by time
window rather than per prefix, or raise `ML_PERCENTILE_FLOOR`.

### PRIORITY 6 — learn the fusion weights
Once analyst verdicts accumulate (`/api/feedback/export`), fit the weights
in `fusion.WEIGHTS` (e.g. logistic regression on alert `components`).

---

## 8. How to run everything

```powershell
.\venv\Scripts\Activate.ps1

# --- one-command pipeline ---------------------------------------------
python -m src.pipeline --hours 24                      # download..detect
python -m src.pipeline --hours 6 --inject --compare    # evaluation run
python -m src.pipeline --stages features,detect        # re-run late stages
python -m src.pipeline --event facebook_outage_2021 --pad-hours 3

# --- individual stages -------------------------------------------------
python -m src.ingestion.bgp_loader --hours 24
python -m src.ingestion.bgp_loader --start 2026-08-03 --end 2026-08-04
python -m src.ingestion.bgp_loader --summary
python -m src.parsing.bgp_parser
python -m src.preprocessing.cleaner
python -m src.features.extractor --window 1min --level both
python -m src.models.isolation_forest

# --- ground truth ------------------------------------------------------
python -m src.labeling.rpki --date 2026-08-03 --input <clean.parquet>
python -m src.labeling.synthetic --input <clean.parquet>

# --- evaluation --------------------------------------------------------
python -m src.models.comparison --features <F.parquet> --truth <T.parquet>
python -m src.models.supervised --features <F.parquet> --truth <T.parquet> \
    --algorithm random_forest        # or xgboost

# --- real-time ---------------------------------------------------------
python -m src.realtime.streaming_detector --replay <clean.parquet>
python -m src.realtime.streaming_detector --live --duration 300 --host rrc00

# --- detection, storage, application ----------------------------------
python -m src.pipeline --stages features,detect,correlate,publish --window 1min
python -m src.enrichment.as_relationships --input <clean.parquet>
cd frontend; npm install; npm run build; cd ..        # once
uvicorn backend.main:app --port 8000                   # UI at /, docs at /docs
npm --prefix frontend run dev                          # UI dev server :5173
python -m src.storage.export_site                      # data for the hosted copy

# --- tests -------------------------------------------------------------
python -m pytest tests/ -v -m "not integration"        # 126 tests
```

---

### Hosted copy

https://yuthish231.github.io/BGP-Anomaly-Detection/ is a read-only copy on GitHub Pages.
Pages has no Python or database, so `npm run build:hosted` makes a build that
reads exported files instead of the API. Triage and real-time detection are
left out. After refreshing the database, run `export_site`, commit
`frontend/hosted` and push to `v1`; the workflow does the rest. Analyst notes
and local folder names are never exported.

---

## 9. File map

```
src/
  config.py                      All settings. Import it; never hardcode.
  pipeline.py                    Stage orchestrator + run manifests.
  ingestion/bgp_loader.py        Time-range download, RIS + RouteViews.
  parsing/bgp_parser.py          MRT -> Parquet. bgpkit + mrtparse backends.
  preprocessing/cleaner.py       Validation, dedup, derived columns, report.
  features/extractor.py          DuckDB SQL features, collector + prefix.
                                 Exports COLLECTOR_FEATURES, PREFIX_FEATURES.
  labeling/
    incidents.py                 13 documented incidents + query helpers.
    rpki.py                      ROA validation, historical + live.
    synthetic.py                 6 anomaly injectors + window labellers.
  models/
    isolation_forest.py          Baseline + SHAP + interpretation layer.
    comparison.py                6-detector benchmark harness.
    supervised.py                RF / XGBoost with TimeSeriesSplit.
    random_forest.py             Thin alias -> supervised.py
    xgboost_model.py             Thin alias -> supervised.py
  realtime/streaming_detector.py Half-Space Trees + RIS Live client.
  enrichment/as_relationships.py CAIDA relationships, valley-free, bogon ASN.
  detection/evidence.py          Rule evidence per (window, prefix), DuckDB.
  detection/fusion.py            Noisy-OR scoring, severity, alert types.
  detection/outage.py            Outages from per-peer reachability.
  detection/correlator.py        Alerts -> incidents.
  storage/db.py, publish.py      SQLAlchemy models; results -> DB.
  storage/export_site.py         Database -> static files for the hosted dashboard.
  evaluation/metrics.py          Evaluation utilities.
  evaluation/hijack_eval.py      Scores detection against a documented hijack.
  evaluation/outage_eval.py      Scores detection against a documented outage.
  evaluation/injection_eval.py   Injection evaluation with clean-run control.

backend/                         FastAPI: main.py, schemas.py, routes/, services/realtime.py
frontend/                        React dashboard (src/pages, src/components)
  src/hostedApi.js               Answers API reads from static files (hosted build only)
  hosted/data/                   Exported results, about 9 MB. Generated; do not edit.
.github/workflows/pages.yml      Builds and publishes the hosted copy on a push to v1

data/
  raw/<collector>/               Downloaded MRT + manifest.jsonl. NEVER EDIT.
  processed/                     Per-file Parquet, *_clean, *_rpki, *_injected
  features/                      collector_w*.parquet, prefix_w*.parquet
  external/rpki/<date>/          Cached ROA dumps
  external/caida/                Cached CAIDA AS-relationship snapshots
  results/                       evidence / alerts / incidents Parquet
  bgp_anomaly.db                 SQLite application DB (default)
models/trained/                  *.joblib + *.metadata.json
runs/                            Run manifests — provenance for every result
```

---

## 10. Key decisions and their reasoning

1. **bgpkit over mrtparse** — a Windows wheel exists, so the reason for
   avoiding a compiled parser no longer applies. 10x faster, correct on
   IPv6 and withdrawals. mrtparse retained as fallback.
2. **DuckDB for features** — out-of-core SQL over Parquet; the Python-loop
   version cannot process a day of data.
3. **Two feature levels** — collector for events, prefix for hijacks.
   Aggregating away the prefix destroys the hijack signal irrecoverably.
4. **1-minute default window** — 5x more rows than 5-minute from the same
   download, and still long enough to be behaviourally meaningful.
   Configurable via `FEATURE_WINDOW_MINUTES`.
5. **Three label sources, reported separately** — realistic/sparse,
   dense/noisy, exact/artificial. Agreement across them is the argument.
   Never collapse them into one accuracy number.
6. **TimeSeriesSplit, never a random split** — BGP windows are
   autocorrelated; a shuffled split leaks the future into training and
   silently inflates every metric.
7. **Average precision over ROC-AUC** — positives are <1%; ROC-AUC is
   dominated by the negative class and flatters everything.
8. **Half-Space Trees for real-time** — a frozen batch model cannot handle
   the concept drift the plan itself lists as a limitation.
9. **Quantile-calibrated severity** — `decision_function` has no absolute
   scale, so fixed thresholds are meaningless.
10. **Baselines are mandatory** — Threshold(p99) and EWMA are in every
    comparison. "Isolation Forest detects anomalies" means nothing without
    evidence it beats a control chart.
11. **Rules lead, ML supports** — protocol evidence (RPKI, valley-free,
    bogon, new origin) is precise; ML catches the unanticipated. Fused by
    noisy-OR with visibility scaling; weights are stated priors.
12. **Novelty, not presence** — persistent violations (stale ROAs, CAIDA
    misinference) exist from the start; only new ones count as evidence.

---

## 11. Rules for future sessions

- **Do not** re-initialise the project or reinstall packages.
- **Do not** run bare `python` — use `.\venv\Scripts\python.exe` or activate.
- **Do not** modify `data/raw/`.
- **Do not** use `"5T"` as a pandas frequency; pandas 3.x wants `"5min"`.
- **Do not** use a random train/test split. Temporal only. See §10.6.
- **Do not** cap parsing with `max_records` outside smoke tests — it
  truncates the time window and biases every temporal feature.
- **Do not** treat RPKI-invalid as "confirmed hijack". See §5.1.
- **Do not** quote the numbers in §6 or §4b — 30 minutes of data is not a result.
- **Do not** credit synthetic route-leak recall to the valley-free check;
  injected leakers are reserved ASNs and are caught by the bogon check.
- **Do not** write test triage verdicts into the real DB; they become
  exported labels.
- **Do not** raise `DUCKDB_MEMORY_LIMIT` above free RAM or reintroduce
  per-record pandas loads of a full day — the machine often has <2 GB free
  and the job swaps and stalls rather than failing.
- **Do not** delete `data/.duckdb_tmp/work_*.duckdb` while a run is active.
- **Port 8000** is used by a Docker container on this machine; run the API on
  another port (e.g. `uvicorn backend.main:app --port 8001`) or stop it.
- **Do** add non-ASCII characters to logs if you like, but never to
  `print()`; the Windows console is cp1252 and will crash.
- **Do** update this file at the end of each session.

The user is an MSc Cyber Security student who understands BGP theory.
Explain implementation decisions; skip basic networking exposition.

---

## 12. Known gaps and honest limitations

**Gaps in the build:**
- The outage detector misses part of gradual outages (Optus 2023).
- The one real hijack tested (Amazon 2018) was found but rated low. No real leak tested yet.
- `Dockerfile.backend` image build not tested.
- No RIB-dump seeding, so novelty checks have a warm-up false-positive tail.
- Incident timings in `incidents.py` are unverified against RIS data.
- No integration test covering the full parse→detect chain.
- `evaluation/metrics.py` predates the rework and has not been revisited.

**Methodological limitations for the dissertation:**
- A collector sees only its peers' view of routing, not ground truth about
  the Internet.
- Legitimate routing changes (maintenance, traffic engineering, anycast)
  look anomalous. False positives are the dominant practical problem.
- An ML anomaly is not an attack. Every output in this system is worded as
  an *indicator*.
- The AS_SET flattening in the parser (first member) is an approximation;
  `n_origin_asns` retains the set size so its effect is measurable.
- MRT timestamps are 1-second resolution, so byte-identical announcements
  from one peer inside one second are indistinguishable from duplicates.
  This slightly undercounts AADup flapping; `dedup=False` measures it.
- Streaming state uses bounded LRU caches; an evicted AS edge reappears as
  "new", which is a slow false-positive drip traded against unbounded memory.

---

## 13. Academic references

1. Liu, Ting & Zhou (2008) — *Isolation Forest*, ICDM.
2. Labovitz et al. (1998) — *Internet routing instability*, IEEE/ACM ToN.
   (source of the AADup/AADiff/WADiff update taxonomy used in features)
3. Zhao et al. (2001) — *An analysis of BGP multiple origin AS (MOAS) conflicts*, IMW.
4. Lad et al. (2006) — *PHAS: a prefix hijack alert system*, USENIX Security.
5. Hu & Mao (2007) — *Accurate real-time identification of IP prefix hijacking*, IEEE S&P.
6. Sermpezis et al. (2018) — *ARTEMIS: neutralizing BGP hijacking within a minute*, IEEE/ACM ToN.
7. Al-Rousan & Trajković (2012) — *Machine learning models for classification of BGP anomalies*, IEEE HPSR.
   (the collector-level feature formulation this project extends)
8. Tan, Ting & Liu (2011) — *Fast anomaly detection for streaming data*, IJCAI.
   (Half-Space Trees)
9. Lundberg & Lee (2017) — *A unified approach to interpreting model predictions*, NeurIPS. (SHAP)
10. RFC 6396 (MRT format), RFC 6480 (RPKI), RFC 6811 (Origin Validation),
    RFC 4760 (Multiprotocol BGP), RFC 7908 (Route leak definitions).
