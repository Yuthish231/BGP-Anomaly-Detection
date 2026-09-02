# Project Workflow — Plain-English Overview

> **Audience:** anyone writing up, reviewing, or presenting this project.
> This document explains *what the system does and how the pieces fit
> together*, in ordinary language. It deliberately avoids code detail.
> For engineering specifics see `PROJECT_STATE.md` and the other files in
> `docs/`.

---

## 1. What problem does this solve?

The **Border Gateway Protocol (BGP)** is the system that decides how traffic
travels between the large networks that make up the Internet (your ISP,
Google, a bank, a university, and so on). Each network announces "you can
reach these addresses through me", and everyone else trusts those
announcements.

That trust is the weakness. When a network makes a wrong or malicious
announcement, traffic can be silently redirected, dropped, or spied on.
Well-known examples:

| Type | What happens | Real case |
|---|---|---|
| **Prefix hijack** | A network claims addresses it does not own | Amazon Route 53, 2018 |
| **Route leak** | Routes are passed on to networks that should never have seen them | Google / MainOne, 2018 |
| **Route flapping** | A route is announced and withdrawn over and over, destabilising routing | Common misconfiguration |
| **Outage** | A network suddenly withdraws all its routes | Facebook, 2021 |

Spotting these events today mostly relies on hand-written rules and expert
eyeballs. **This project builds a machine-learning system that learns what
"normal" routing looks like and automatically flags activity that does not
fit** — from both historical archives and, optionally, a live feed.

---

## 2. The workflow in one sentence

> Download real BGP data → turn it into a clean table → summarise it into
> measurable "behaviour" numbers → let models learn normal behaviour and
> score everything → explain the suspicious windows → (optionally) show
> them on a dashboard.

---

## 3. Architecture at a glance

```
                        ┌──────────────────────────────────────┐
                        │           BGP DATA SOURCES           │
                        │  RIPE RIS archives  ·  RouteViews    │
                        │  (history)                           │
                        │  RIPE RIS Live (real-time feed)      │
                        └───────────────┬──────────────────────┘
                                        │
                 ┌──────────────────────┴───────────────────────┐
                 │ HISTORICAL PATH                LIVE PATH      │
                 ▼                                              ▼
      ┌────────────────────┐                        ┌────────────────────────┐
      │ 1. INGESTION       │                        │  Real-time detector    │
      │ download raw files │                        │  reads the live stream │
      └─────────┬──────────┘                        │  and scores each       │
                ▼                                   │  update as it arrives  │
      ┌────────────────────┐                        │  (online model)        │
      │ 2. PARSING         │                        └───────────┬────────────┘
      │ decode raw files   │                                    │
      │ into plain records │                                    ▼
      └─────────┬──────────┘                             live alerts
                ▼
      ┌────────────────────┐
      │ 3. CLEANING        │
      │ validate, de-dupe, │
      │ add helper columns │
      └─────────┬──────────┘
                ▼
      ┌────────────────────────────────────────────┐
      │ 4. FEATURE EXTRACTION                       │
      │ summarise activity into numbers, two views:│
      │   • collector view — "is something wrong?"  │
      │   • prefix view    — "which address block?" │
      └───────┬───────────────────────────┬────────┘
              │                           │
              ▼                           ▼
   ┌────────────────────┐      ┌──────────────────────────────┐
   │ 5. GROUND TRUTH    │      │ 6. MODELS                    │
   │ (labels for tests) │      │  • Isolation Forest (main)   │
   │  • RPKI checks     │─────▶│  • Random Forest / XGBoost   │
   │  • known incidents │      │  • simple statistical baselines│
   │  • synthetic events│      └───────────────┬──────────────┘
   └────────────────────┘                      ▼
                                 ┌──────────────────────────────┐
                                 │ 7. SCORING + EXPLANATION     │
                                 │ anomaly score, severity,     │
                                 │ plain-language "indicator"   │
                                 │ and the numbers that drove it│
                                 └───────────────┬──────────────┘
                                                 ▼
                                 ┌──────────────────────────────┐
                                 │ 8. EVALUATION / COMPARISON   │
                                 │ how well did each model do?  │
                                 │ results saved with full      │
                                 │ provenance in runs/          │
                                 └───────────────┬──────────────┘
                                                 ▼
                                 ┌──────────────────────────────┐
                                 │ 9. BACKEND + DASHBOARD       │
                                 │ (planned) API + web UI to    │
                                 │ browse alerts and evidence   │
                                 └──────────────────────────────┘
```

*All stages after ingestion are chained by a single command
(`src/pipeline.py`), and every run writes a record of exactly what it did.*

### Same diagram, rendered (for slides / reports)

```mermaid
flowchart TD
    A[BGP data sources<br/>RIPE RIS · RouteViews · RIS Live] --> B[1 · Ingestion<br/>download raw files]
    A -->|live stream| L[Real-time detector<br/>online model scores<br/>each update as it arrives]
    B --> C[2 · Parsing<br/>decode into plain records]
    C --> D[3 · Cleaning<br/>validate · de-duplicate · enrich]
    D --> E[4 · Feature extraction<br/>collector view + prefix view]
    G[5 · Ground truth<br/>RPKI · known incidents · synthetic] --> F
    E --> F[6 · Models<br/>Isolation Forest · Random Forest / XGBoost · baselines]
    F --> H[7 · Scoring + explanation<br/>score · severity · plain-language indicator]
    H --> I[8 · Evaluation + comparison<br/>results saved with full provenance]
    I --> J[9 · Backend + dashboard<br/>planned]
    L --> K[Live alerts]
```

---

## 4. The stages, explained simply

### Stage 1 — Ingestion (getting the data)
BGP data is published free of charge by two large collector projects,
**RIPE RIS** and **RouteViews**. They save a file every 5 minutes containing
every routing update their sensors saw. This stage downloads those files for
a chosen time range (e.g. "the last 24 hours", or "around the Facebook
outage"). It never re-downloads a file it already has.

**Output:** raw data files on disk, left untouched from that point on.

### Stage 2 — Parsing (making the data readable)
The raw files are in a compact binary format built for machines, not people.
Parsing turns each entry into a plain row: *when*, *which address block*,
*which networks the traffic passes through*, *announced or withdrawn*.

**Output:** a structured table (one row per routing update).

### Stage 3 — Cleaning (removing noise, not signal)
Checks each row is valid, removes true duplicates, and adds a few helper
columns (e.g. "is this IPv6?", "how specific is this address block?"). Care
is taken *not* to throw away genuine routing changes that merely look like
duplicates — those are exactly what we want to detect.

**Output:** a clean, trustworthy table.

### Stage 4 — Feature extraction (turning activity into behaviour numbers)
A single routing update means little on its own. What matters is the
*pattern* over a short period. This stage slices time into windows
(1 minute by default) and, for each window, computes descriptive numbers
such as:

- how many announcements and withdrawals happened
- how many different networks and origin networks were involved
- how long and how variable the network paths were
- how often a path or origin changed (a hijack signal)
- how "bursty" the timing was (a flapping signal)

It produces **two views of the same data**:

| View | Answers | Why it exists |
|---|---|---|
| **Collector view** — one row per time window | *"Is something wrong on the network right now?"* | Good at spotting big, wide instability |
| **Prefix view** — one row per (time window, address block) | *"Which specific address block is the problem?"* | A hijack of one block is invisible in a collector-wide average; this keeps that signal |

**Output:** two feature tables ready for the models.

### Stage 5 — Ground truth (so we can measure success)
An unsupervised model can flag oddities, but to *prove* it works we need
known answers to compare against. The project uses **three independent
sources**, reported separately (never merged into one score):

| Source | What it gives | Honest limitation |
|---|---|---|
| **RPKI validation** | Cryptographically-signed records of who really owns each address block; every announcement is checked against them | Only catches wrong *origin*; most "invalid" results are stale paperwork, not attacks |
| **Documented incidents** | A list of ~13 real, published routing incidents with timings and victims | Timings must be re-verified against the data before use |
| **Synthetic injection** | Artificial hijacks / leaks / outages inserted into real data on purpose | Measures sensitivity to a *known* shape, not real-world performance |

The argument for the system is **agreement across all three**, not a single
headline accuracy number.

### Stage 6 — Models (learning normal, flagging the rest)

| Model | Type | Role |
|---|---|---|
| **Isolation Forest** | Unsupervised | Main baseline. Learns normal behaviour with no labels and isolates the unusual windows. |
| **Random Forest / XGBoost** | Supervised | Used once labels exist (from Stage 5). Learns the difference between normal and anomalous directly. |
| **Threshold / EWMA baselines** | Simple statistics | Controls. If the ML models can't beat a basic control chart, they aren't earning their place. |
| **Half-Space Trees** | Online / streaming | For the live feed. Updates itself continuously so it copes with routing that legitimately changes over time. |

Time is always respected when splitting data for training and testing — the
model is never allowed to "see the future", which would make results look
better than they are.

### Stage 7 — Scoring and explanation
For every window the system outputs:

- an **anomaly score** and a **severity** (normal / suspicious / anomalous),
  with severity thresholds calibrated to the actual data rather than guessed
- a plain-language **indicator**, e.g. *"possible prefix hijack (new
  origin); route flapping"*
- the **specific numbers that drove the decision**, so an analyst can see
  *why* a window was flagged

Every output is worded as an **indicator**, never "confirmed attack" — an
unusual pattern is a reason to look, not a verdict.

### Stage 8 — Evaluation and comparison
Runs every model against every available label source and produces a
comparison table (average precision, ROC-AUC, precision@k, false-positive
rate). Because anomalies are rare (well under 1% of windows), **average
precision** is the headline metric, not plain accuracy.

Every run writes a manifest to `runs/` recording the exact settings, row
counts, timings, and library versions — so any figure that ends up in the
dissertation can be reproduced.

### Stage 9 — Backend and dashboard *(planned)*
A web API and dashboard to browse detected anomalies, see the supporting
evidence, and view routing activity over time. The detection output already
carries the "indicator" and "explanation" fields the dashboard needs. This
stage is not yet built.

---

## 5. What you get out of the system

| Artefact | Location | Contents |
|---|---|---|
| Clean routing table | `data/processed/` | Every parsed, validated BGP update |
| Feature tables | `data/features/` | Behaviour numbers per time window (both views) |
| Anomaly results | `data/features/anomaly_results.parquet` | Score, severity, indicator, explanation per window |
| Trained models | `models/trained/` | Saved models plus a readable summary of how each was built |
| Run manifests | `runs/` | Full provenance for every pipeline run |
| Comparison tables | `runs/` | Model-vs-model results against each label source |

---

## 6. Current status

| Stage | State |
|---|---|
| 1 Ingestion | ✅ Built — multi-day downloader working |
| 2 Parsing | ✅ Built and rebuilt — now handles IPv6 and withdrawals correctly |
| 3 Cleaning | ✅ Built |
| 4 Feature extraction | ✅ Built — both collector and prefix views |
| 5 Ground truth | ✅ Built — all three sources implemented |
| 6 Models | ✅ Framework built — full results pending a larger dataset |
| 7 Scoring + explanation | ✅ Built — verified on real data |
| 8 Evaluation | ✅ Harness built — awaiting the full data run |
| 9 Backend + dashboard | ⬜ Not started |

**The single biggest outstanding task is downloading enough data** (24 hours
or more) to produce results that can actually be reported. The machinery is
finished and verified on a small sample; the sample is too small to draw
conclusions from.

---

## 7. Mini-glossary

| Term | Plain meaning |
|---|---|
| **BGP** | The protocol networks use to tell each other which Internet addresses they can deliver traffic to |
| **Prefix** | A block of Internet addresses (e.g. `203.0.113.0/24`) |
| **AS (Autonomous System)** | One large network under a single administration (an ISP, a cloud provider, a university) |
| **AS path** | The chain of networks a route passes through |
| **Origin AS** | The network that originally announced a prefix — the claimed owner |
| **Announcement / Withdrawal** | "You can reach this block through me" / "You can no longer reach this block through me" |
| **Collector** | A listening point (e.g. `rrc00`) that records the routing updates its peers send it |
| **MRT** | The standard file format BGP archives are stored in |
| **RPKI / ROA** | A cryptographic record of which network is really allowed to originate a given prefix |
| **MOAS** | "Multiple Origin AS" — the same prefix announced by two different networks at once; a classic hijack sign |
| **Feature / feature window** | A row of summary numbers describing routing behaviour over a short slice of time |
| **Unsupervised model** | Learns "normal" from unlabelled data and flags the rest |
| **Supervised model** | Learns from examples that are already labelled normal or anomalous |
| **Average precision** | A success measure suited to rare events, where plain accuracy is misleading |
| **Provenance / manifest** | A saved record of exactly how a result was produced, so it can be reproduced |
