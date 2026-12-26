# AI-Based BGP Route Anomaly Detection

> **MSc Cyber Security Capstone Project**  
> An end-to-end machine learning system for detecting anomalous BGP routing behaviour from historical and live BGP update streams.

> **[Open the live dashboard](https://yuthish231.github.io/BGP-Anomaly-Detection/)**: a read-only copy with saved results from one
> day of BGP data. Alerts are automatic and unverified.

> **[!] Working on this project? Read [`PROJECT_STATE.md`](PROJECT_STATE.md) first.**  
> It is the canonical handoff document: what is actually built, what changed
> and why, verified results, and the prioritised next actions.  
> The full specification lives in `README (2).md`; this file is the overview.  
> A detailed report is in [`docs/Project_Report_Detailed.docx`](docs/Project_Report_Detailed.docx).

## Quick start

```powershell
.\venv\Scripts\Activate.ps1

# Everything, end to end (downloads ~1.3 GB for 24h of rrc00)
python -m src.pipeline --hours 24

# Evaluation run with synthetic ground truth and a detector benchmark
python -m src.pipeline --hours 6 --inject --compare

# Re-analyse data already on disk and load the results into the dashboard DB
python -m src.pipeline --stages features,detect,correlate,publish --window 1min

# API + dashboard (build the UI once: cd frontend; npm install; npm run build)
uvicorn backend.main:app --port 8000          # http://localhost:8000  (API docs: /docs)

# Update the hosted copy: export the database, commit frontend/hosted, push to v1
python -m src.storage.export_site

# Tests
python -m pytest tests/ -v -m "not integration"
```

> **What's new (Oct 2026):** hybrid rule + ML detection (RPKI, CAIDA valley-free
> route-leak check, private-ASN check), incident correlation, analyst triage,
> FastAPI backend and React dashboard. Summary: [`docs/UPDATES.md`](docs/UPDATES.md).

---

## Project Overview

Border Gateway Protocol (BGP) is the routing protocol that holds the global Internet together. Because BGP was designed for trust, not security, it is inherently vulnerable to:

- **Prefix hijacking** — a malicious or misconfigured AS announces prefixes it does not legitimately own
- **Route leaks** — routes are propagated beyond their intended scope, violating policy
- **Route flapping** — repeated announcement/withdrawal cycles destabilise routing tables
- **AS-path anomalies** — unexpected changes in the set of ASes through which traffic flows

This project builds a machine-learning pipeline that learns normal BGP behaviour from historical data and flags statistically anomalous routing events — without relying on manually crafted rules.

---

## Architecture

```
BGP Data Sources (RIPE RIS / RouteViews)
          ↓
     MRT Parser  (src/parsing/)
          ↓
  Data Preprocessing  (src/preprocessing/)
          ↓
  Feature Extraction  (src/features/)
          ↓
   ┌──────────────────────┐     ┌──────────────────────────────┐
   │  ML detectors        │     │  Rule evidence (src/detection)│
   │  Isolation Forest    │     │  RPKI · CAIDA valley-free ·   │
   │  (collector+prefix)  │     │  private ASN · new origin     │
   └──────────┬───────────┘     └──────────────┬───────────────┘
              └────────── Fusion (noisy-OR) ───┘
                              ↓
                 Incident correlation (by actor + time)
                              ↓
          SQLite / PostgreSQL  (src/storage/)
                              ↓
   FastAPI Backend (backend/)  ←  real-time worker (RIS Live / replay)
                              ↓
   React Dashboard  (frontend/)
```

---

## Technology Stack

| Layer | Technology |
|-------|-----------|
| Language | Python 3.12 |
| BGP/MRT Parsing | pybgpkit-parser (Rust), mrtparse fallback |
| Data Processing | pandas, NumPy, PyArrow, DuckDB |
| Machine Learning | scikit-learn (Isolation Forest, LOF, RF), XGBoost, River (Half-Space Trees), SHAP |
| Routing knowledge | RIPE RPKI ROA archive, CAIDA AS-relationships (serial-2) |
| Visualization | Matplotlib, Plotly, Seaborn; Recharts in the dashboard |
| Backend API | FastAPI + Uvicorn |
| Database | SQLAlchemy 2 — SQLite by default, PostgreSQL via `DATABASE_URL` |
| Frontend | React 19 + Vite 6 + Tailwind CSS 4 |
| Testing | pytest (126 tests) |

---

## Project Structure

```
bgp-anomaly-detection/
├── README.md
├── .gitignore
├── requirements.txt
├── .env.example
├── docker-compose.yml
│
├── data/
│   ├── raw/           ← Original downloaded BGP data (never modified)
│   ├── processed/     ← Parsed structured records
│   ├── features/      ← Engineered ML feature datasets
│   └── samples/       ← Small development samples
│
├── notebooks/
│   ├── 01_data_exploration.ipynb
│   ├── 02_bgp_analysis.ipynb
│   └── 03_feature_analysis.ipynb
│
├── src/
│   ├── config.py                ← Central configuration
│   ├── ingestion/               ← Download / acquire BGP data
│   ├── parsing/                 ← MRT/BGP update parsing
│   ├── preprocessing/           ← Cleaning, deduplication, normalisation
│   ├── features/                ← Feature extraction and engineering
│   ├── models/                  ← ML model implementations
│   ├── labeling/                ← RPKI, documented incidents, synthetic injection
│   ├── enrichment/              ← CAIDA AS relationships, valley-free check
│   ├── detection/               ← Rule evidence, fusion, incident correlation
│   ├── storage/                 ← SQLAlchemy models + publisher
│   ├── realtime/                ← Streaming detector + RIS Live client
│   └── evaluation/              ← Metrics and evaluation utilities
│
├── backend/                     ← FastAPI REST API
│   ├── main.py
│   ├── routes/                  ← overview, incidents, realtime
│   ├── services/realtime.py     ← background stream worker
│   └── schemas.py
│
├── frontend/                    ← React dashboard
├── models/trained/              ← Serialised trained models
├── tests/                       ← Unit and integration tests
└── docs/                        ← Project documentation
```

---

## Quick Start

```bash
# 1. Clone the repository
git clone <repo-url>
cd bgp-anomaly-detection

# 2. Create Python virtual environment
python -m venv venv
venv\Scripts\activate          # Windows
# source venv/bin/activate     # Linux/macOS

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure environment
cp .env.example .env
# Edit .env with your settings

# 5. Run the ingestion pipeline
python -m src.ingestion.bgp_loader

# 6. Parse BGP data
python -m src.parsing.bgp_parser

# 7. Extract features
python -m src.features.extractor

# 8. Train Isolation Forest baseline
python -m src.models.isolation_forest
```

---

## Development Milestones

- [x] Repository initialised
- [x] Project structure created
- [x] Python environment configured
- [x] Dependencies specified
- [x] BGP dataset identified and acquired (30 min sample; 24h+ still needed)
- [x] BGP parser working (IPv4 + IPv6, announcements + withdrawals)
- [x] Feature extraction implemented (collector + prefix level)
- [x] Isolation Forest baseline, detector comparison, supervised models
- [x] Ground truth: RPKI, documented incidents, synthetic injection
- [x] Hybrid rule + ML detection and incident correlation
- [x] FastAPI backend, database, React dashboard, analyst triage
- [x] Real-time detection path (replay verified; live RIS feed not yet run)
- [x] 24h dataset and evaluation on injected events ([`docs/evaluation.md`](docs/evaluation.md))
- [x] First real incident tested: 2021 Facebook outage, largely missed (see the evaluation)
- [x] New outage detector, built from that event
- [x] Tested on two unseen outages: Rogers 2022 passed, Optus 2023 narrowly failed
- [x] First real hijack: Amazon 2018, all prefixes found at once but rated low
- [ ] More real hijacks, and a real leak
- [ ] Validation against documented real incidents

---

## Documentation

| Document | Description |
|----------|-------------|
| [Updates, Oct 2026](docs/UPDATES.md) | **Short summary of the latest improvements and new features** |
| [Project Workflow](docs/project-workflow.md) | Plain-English overview of the whole workflow + architecture diagram (for reporting) |
| [Architecture](docs/architecture.md) | System design and component interactions |
| [Dataset](docs/dataset.md) | BGP data sources, formats, and acquisition |
| [Features](docs/features.md) | Feature engineering rationale and schema |
| [Research Notes](docs/research-notes.md) | Literature, algorithms, and findings |

---

## Academic Context

This project is developed as an MSc Cyber Security capstone. The pipeline is designed to be:

- **Reproducible** — fixed seeds, documented datasets, versioned models
- **Scientifically honest** — no fabricated results; evaluation reflects actual data
- **Academically rigorous** — all design choices are documented and justified
- **Extensible** — architecture supports real-time streaming and deep learning as future phases

---

## License

For academic use. See LICENSE for details.
