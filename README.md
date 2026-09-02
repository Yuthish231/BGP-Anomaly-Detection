# AI-Based BGP Route Anomaly Detection

> **MSc Cyber Security Capstone Project**  
> An end-to-end machine learning system for detecting anomalous BGP routing behaviour from historical and live BGP update streams.

> **[!] Working on this project? Read [`PROJECT_STATE.md`](PROJECT_STATE.md) first.**  
> It is the canonical handoff document: what is actually built, what changed
> and why, verified results, and the prioritised next actions.  
> The full specification lives in `README (2).md`; this file is the overview.

## Quick start

```powershell
.\venv\Scripts\Activate.ps1

# Everything, end to end (downloads ~1.3 GB for 24h of rrc00)
python -m src.pipeline --hours 24

# Evaluation run with synthetic ground truth and a detector benchmark
python -m src.pipeline --hours 6 --inject --compare

# Tests
python -m pytest tests/ -v -m "not integration"
```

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
   ┌──────────────────────┐
   │  Unsupervised        │   Isolation Forest
   │  Supervised          │   Random Forest / XGBoost
   └──────────────────────┘
          ↓
   Model Evaluation  (src/evaluation/)
          ↓
   Anomaly Classification
          ↓
   FastAPI Backend  (backend/)
          ↓
   React Dashboard  (frontend/)
```

---

## Technology Stack

| Layer | Technology |
|-------|-----------|
| Language | Python 3.12 |
| BGP/MRT Parsing | mrtparse |
| Data Processing | pandas, NumPy, PyArrow |
| Machine Learning | scikit-learn (Isolation Forest, Random Forest), XGBoost |
| Visualization | Matplotlib, Plotly, Seaborn |
| Backend API | FastAPI + Uvicorn |
| Database | PostgreSQL + SQLAlchemy |
| Frontend | React + Vite + Tailwind CSS |
| Testing | pytest |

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
│   └── evaluation/              ← Metrics and evaluation utilities
│
├── backend/                     ← FastAPI REST API
│   ├── main.py
│   ├── routes/
│   ├── services/
│   └── schemas/
│
├── frontend/                    ← React dashboard (later phase)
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
- [ ] BGP dataset identified and acquired
- [ ] BGP parser working
- [ ] Structured BGP records generated
- [ ] Feature extraction implemented
- [ ] Exploratory data analysis completed
- [ ] Initial feature dataset generated
- [ ] Isolation Forest baseline implemented
- [ ] Anomaly scores generated
- [ ] Basic tests written
- [ ] FastAPI backend implemented
- [ ] React dashboard implemented

---

## Documentation

| Document | Description |
|----------|-------------|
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
