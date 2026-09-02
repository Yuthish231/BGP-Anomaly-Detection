# AI-Based BGP Route Anomaly Detection Using Machine Learning

AI-Based BGP Route Anomaly Detection Using Machine Learning

COMPLETE PROJECT DOCUMENTATION

## 1. PROJECT OVERVIEW

Project Title:
AI-Based BGP Route Anomaly Detection Using Machine Learning

Domain:
Computer Networks, Machine Learning, Cybersecurity, Data Engineering and Web Development.

Project Goal:
Build an end-to-end system that analyzes Border Gateway Protocol (BGP) routing behavior and identifies potentially anomalous routing events using Machine Learning.

The system will first use historical BGP data to understand routing behavior, engineer meaningful features, train anomaly detection models and evaluate them. It will later be extended to process live BGP updates.

Potential anomalies include:
- Sudden Origin AS changes
- Unusual AS-path changes
- Route flapping
- Announcement spikes
- Withdrawal spikes
- Unusual prefix behavior
- Potential prefix hijacks
- Potential route leaks

Important principle:
An ML anomaly is not automatically a confirmed cyberattack. The system identifies suspicious or statistically unusual routing behavior that may require additional validation.

## 2. PROBLEM STATEMENT

BGP is the routing protocol used to exchange routing information between Autonomous Systems on the Internet. Because routing behavior is large-scale and dynamic, incidents such as prefix hijacking, route leaks, route instability and abnormal path changes can occur.

Traditional detection approaches often depend on manually defined rules and thresholds. However, static rules may fail to capture previously unseen or changing patterns. This project investigates whether Machine Learning can learn characteristics of BGP behavior and identify observations that significantly deviate from expected behavior.

## 3. PROJECT OBJECTIVES

Primary Objective:
Develop a Machine Learning-based system that analyzes BGP routing updates and identifies anomalous routing behavior.

Secondary Objectives:
- Collect real BGP routing data from public Internet measurement sources.
- Parse raw BGP data into structured records.
- Clean and preprocess routing data.
- Engineer meaningful network and temporal features.
- Develop an unsupervised anomaly detection baseline.
- Compare additional ML models when reliable labeled data is available.
- Evaluate detection quality using appropriate methods.
- Extend the system to consume real-time BGP updates.
- Store anomaly events and relevant metadata.
- Present results through an API and web dashboard.

## 4. HIGH-LEVEL ARCHITECTURE

BGP DATA SOURCES
(Historical: RIPE RIS / RouteViews)
(Future Live Source: RIPE RIS Live)
        |
        v
DATA INGESTION
(Historical Loader / Real-Time Stream Collector)
        |
        v
BGP PARSER
(Prefix, AS Path, Origin AS, Update Type, Peer, Timestamp)
        |
        v
CLEANING AND VALIDATION
        |
        v
FEATURE ENGINEERING
(AS Path Features, Prefix Features, Temporal Features, Origin Features)
        |
        +---------------------------+
        |                           |
        v                           v
OFFLINE ML TRAINING          REAL-TIME INFERENCE
(Isolation Forest,           (Trained Model,
 Random Forest*, XGBoost*)    Anomaly Score)
        |                           |
        v                           v
MODEL EVALUATION             ALERTING AND SEVERITY
        |                           |
        +-------------+-------------+
                      |
                      v
              DATABASE / STORAGE
                 PostgreSQL
                      |
                      v
               FASTAPI BACKEND
                      |
                      v
               REACT DASHBOARD

* Used when reliable labeled data is available.

## 5. DATA SOURCES

Historical sources will be investigated and selected based on accessibility, format and research suitability:
- RIPE RIS
- RouteViews
- Other legitimate public BGP research datasets where appropriate

Historical data is used for:
- Research
- Exploratory Data Analysis
- Feature engineering
- ML training
- Evaluation
- Reproducible experiments

Real-time data:
The planned live integration is RIPE RIS Live or another suitable legitimate BGP streaming source.

Key design principle:
Historical Data ----+
                   +----> Same Processing and Feature Pipeline ----> ML
Live Data ----------+

## 6. DATA INGESTION AND BGP PROCESSING

Step 1: Dataset Acquisition
Start with a manageable dataset rather than downloading massive Internet-scale archives. Prefer a limited collector and short time period during development.

Raw files are stored in:
data/raw/

Raw data must not be modified.

Step 2: Parsing
A suitable BGP/MRT parser converts raw records into a structured internal format.

Typical fields:
- timestamp
- collector
- peer_ip
- peer_as
- prefix
- update_type
- as_path
- origin_as

Step 3: Validation and Cleaning
Handle:
- Missing fields
- Invalid prefixes
- Malformed AS paths
- Invalid timestamps
- Duplicate records
- Invalid or unexpected update types

Track:
- Total input records
- Valid records
- Invalid records
- Removed records
- Duplicates

Step 4: Processed Dataset
Store processed data under:
data/processed/

Parquet is preferred for efficient large-scale storage. CSV samples may be created for inspection.

## 7. FEATURE ENGINEERING

Raw BGP records are transformed into meaningful ML features.

A. AS-Path Features
- AS path length
- Unique AS count
- Path change count
- Path repetition behavior
- Unusual path characteristics

B. Prefix Features
- Prefix length
- Prefix update frequency
- Announcement frequency
- Withdrawal frequency
- Prefix change frequency

C. Temporal Features
- Updates per minute/window
- Announcements per time window
- Withdrawals per time window
- Inter-update time
- Burst behavior

D. Origin Features
- Origin AS
- Origin AS changes
- Number of unique origins for a prefix
- New or unusual origin behavior

Features can be aggregated using configurable windows such as:
- 1 minute
- 5 minutes
- 15 minutes
- 1 hour

Example ML-ready record:
timestamp_window
prefix
announcement_count
withdrawal_count
average_as_path_length
maximum_as_path_length
unique_as_count
origin_change_count
path_change_count
update_frequency
inter_update_time

## 8. MACHINE LEARNING STRATEGY

Phase A: Unsupervised Baseline

Primary initial algorithm:
Isolation Forest

Reason:
Reliable labels may not be available for every BGP event. Isolation Forest provides a practical unsupervised anomaly detection baseline.

Pipeline:
Historical BGP Data
        |
        v
Feature Engineering
        |
        v
ML Feature Dataset
        |
        v
Preprocessing / Scaling if required
        |
        v
Isolation Forest
        |
        v
Anomaly Score
        |
        v
Normal / Potential Anomaly

Phase B: Supervised Comparison

If reliable labeled data exists, compare:
- Random Forest
- XGBoost

Possible future research extensions:
- One-Class SVM
- Autoencoders
- Sequential/deep learning models

The final algorithm must be selected using actual experimental results, not assumptions.

## 9. MODEL EVALUATION

When reliable labels are available:
- Precision
- Recall
- F1-score
- Confusion Matrix
- False Positive Rate
- Detection Rate

When labels are limited:
Do not fabricate accuracy.

Instead investigate:
- Anomaly score distribution
- Number and rate of anomalies
- Temporal clustering
- Correlation with known routing incidents
- Manual inspection of suspicious events
- False-positive investigation

## 10. ANOMALY INTERPRETATION

The initial model should classify observations as:
- Normal
- Potential Anomaly

A later interpretation layer may identify patterns such as:
- Potential prefix hijack indicator
- Potential route leak indicator
- Route instability or flapping
- Unusual AS-path behavior
- Announcement burst
- Withdrawal burst

The system must avoid claiming confirmed attacks without supporting evidence.

## 11. REAL-TIME DETECTION

After the model is trained:

RIPE RIS Live
        |
        v
Live BGP Update
        |
        v
Parser
        |
        v
Validation
        |
        v
Feature State and Time-Window Aggregation
        |
        v
Trained ML Model
        |
        v
Anomaly Score
        |
        v
Severity and Interpretation
        |
        v
Database
        |
        v
Alert and Dashboard

Important implementation consideration:
Many useful features require recent history. Therefore, the real-time pipeline must maintain state for prefixes and recent routing updates.

## 12. STORAGE ARCHITECTURE

Raw data:
data/raw/

Processed datasets:
data/processed/

Trained models:
models/trained/

Possible model artifacts:
- trained_model.pkl
- preprocessing_artifacts.pkl
- model_metadata.json

PostgreSQL should primarily store application-facing information:
- Detected anomaly events
- Anomaly scores
- Alert status
- Relevant BGP metadata
- Model metadata
- Dashboard summaries

Large raw BGP archives should generally remain in efficient file storage rather than being unnecessarily inserted into PostgreSQL.

## 13. BACKEND ARCHITECTURE

Backend technology:
FastAPI

Potential API groups:
- /api/anomalies
- /api/statistics
- /api/activity
- /api/prefixes
- /api/as
- /api/models
- /api/realtime

Backend responsibilities:
- Retrieve recent anomalies
- Return anomaly details
- Provide dashboard statistics
- Provide BGP activity information
- Report real-time collector status
- Connect application services with storage and ML inference

## 14. FRONTEND ARCHITECTURE

Frontend technology:
- React
- Vite
- Tailwind CSS

Potential dashboard sections:

Overview:
- Total updates processed
- Total anomalies
- Recent anomalies
- Pipeline status

Activity:
- BGP updates over time
- Announcements versus withdrawals

Anomaly Explorer:
- Prefix
- Timestamp
- Origin AS
- AS path
- Anomaly score
- Severity
- Explanation

Network Context:
- AS-path visualization
- Prefix history
- Routing changes

## 15. PROPOSED TECHNOLOGY STACK

Programming:
Python

BGP Processing:
Appropriate BGP/MRT tooling, such as BGPStream/PyBGPStream where suitable.

Data Processing:
pandas, NumPy

Machine Learning:
scikit-learn
Optional: XGBoost

EDA and Visualization:
Matplotlib and/or Plotly

Backend:
FastAPI

Database:
PostgreSQL

Frontend:
React + Vite + Tailwind CSS

Testing:
pytest

Version Control:
Git

Environment:
Python virtual environment

## 16. PROPOSED PROJECT STRUCTURE

bgp-anomaly-detection/
|
|-- README.md
|-- requirements.txt
|-- .gitignore
|-- .env.example
|-- docker-compose.yml
|
|-- data/
|   |-- raw/
|   |-- processed/
|   `-- samples/
|
|-- notebooks/
|   |-- 01_data_exploration.ipynb
|   |-- 02_feature_analysis.ipynb
|   `-- 03_model_experiments.ipynb
|
|-- src/
|   |-- ingestion/
|   |-- parsing/
|   |-- preprocessing/
|   |-- features/
|   |-- models/
|   |-- evaluation/
|   |-- realtime/
|   `-- config.py
|
|-- backend/
|   |-- main.py
|   |-- routes/
|   |-- services/
|   `-- schemas/
|
|-- frontend/
|
|-- models/
|   `-- trained/
|
|-- tests/
|
`-- docs/
    |-- architecture.md
    |-- dataset.md
    |-- features.md
    `-- research-notes.md

## 17. COMPLETE DEVELOPMENT ROADMAP

### PHASE 1 — PROJECT INITIALIZATION

Goal:
Establish the technical foundation.

Work completed:
- Defined project architecture
- Initialized repository
- Created folder structure
- Set up Python environment
- Installed initial dependencies
- Configured Git
- Created initial documentation

Summary:
Phase 1 established the foundation required for the project.

### PHASE 2 — BGP DATA ACQUISITION AND PROCESSING

Goal:
Convert real BGP data into a clean structured dataset.

Work:
- Investigate/select data source
- Acquire a manageable sample
- Understand the dataset format
- Implement the parser
- Validate records
- Clean data
- Generate processed dataset
- Perform EDA
- Identify candidate features

Summary:
Phase 2 creates the reliable data foundation required before Machine Learning.

### PHASE 3 — FEATURE ENGINEERING AND ML DATASET PREPARATION

Goal:
Create a high-quality ML-ready dataset.

Work:
- Implement route-level features
- Implement temporal aggregation
- Calculate announcement and withdrawal behavior
- Calculate origin changes
- Calculate AS-path changes
- Handle feature preprocessing
- Create reproducible feature datasets
- Validate feature quality

Deliverable:
Clean BGP Records
        |
        v
Feature Engineering
        |
        v
ML-ready Dataset

### PHASE 4 — ML BASELINE AND EVALUATION

Goal:
Build the first anomaly detection system.

Work:
- Train Isolation Forest
- Generate anomaly scores
- Tune parameters carefully
- Investigate anomalies
- Evaluate against available ground truth
- Compare with supervised models if suitable labeled data exists
- Save model and preprocessing artifacts

Deliverable:
Feature Dataset
        |
        v
Trained Model
        |
        v
Anomaly Predictions
        |
        v
Evaluation Results

### PHASE 5 — REAL-TIME BGP DETECTION

Goal:
Apply the trained system to live BGP updates.

Work:
- Connect to live BGP source
- Implement stream ingestion
- Maintain time-window state
- Apply compatible feature logic
- Run real-time inference
- Generate anomaly events

### PHASE 6 — BACKEND, DATABASE AND DASHBOARD

Goal:
Create the complete demonstrable application.

Work:
- Design PostgreSQL schema
- Implement FastAPI services
- Build anomaly APIs
- Build dashboard
- Add charts and anomaly tables
- Add prefix and AS views
- Add pipeline status monitoring

### PHASE 7 — TESTING, DOCUMENTATION AND FINALIZATION

Goal:
Prepare for academic submission and demonstration.

Work:
- Unit tests
- Integration tests
- Reproducibility testing
- Performance testing where practical
- Architecture documentation
- Results documentation
- Limitations
- Future work
- Dissertation material
- Final demonstration

## 18. ACADEMIC RESEARCH METHODOLOGY

The project should follow a reproducible methodology:

## 1. Define the problem.
## 2. Review existing approaches.
## 3. Select data sources.
## 4. Collect and inspect data.
## 5. Clean and preprocess data.
## 6. Engineer features.
## 7. Establish a baseline.
## 8. Train models.
## 9. Evaluate using valid methodology.
## 10. Investigate results.
## 11. Compare approaches where possible.
## 12. Validate against known events when possible.
## 13. Discuss limitations.
## 14. Demonstrate real-time application.

## 19. TESTING STRATEGY

Unit Tests:
- Parsing
- Prefix validation
- AS-path processing
- Origin extraction
- Feature calculations
- Duplicate handling

Integration Tests:
Sample Input
-> Parse
-> Clean
-> Features
-> Model
-> Prediction

Real-Time Tests:
Use controlled or sample streams where possible before relying entirely on continuous live feeds.

## 20. REPRODUCIBILITY REQUIREMENTS

The project should:
- Preserve raw data separately.
- Document dataset sources and time periods.
- Use deterministic seeds where appropriate.
- Save preprocessing artifacts.
- Save model metadata.
- Version code with Git.
- Document dependencies.
- Avoid undocumented manual transformations.

## 21. KEY LIMITATIONS AND CHALLENGES

Potential limitations:
- BGP anomalies are not always attacks.
- Ground-truth labels may be limited.
- Collectors provide only an observed view of routing behavior.
- Legitimate routing changes can look anomalous.
- Real-time temporal features require state management.
- Concept drift can change what is considered normal.
- False positives are an important challenge.

These limitations should be discussed explicitly in the dissertation.

## 22. FUTURE ENHANCEMENTS

Potential extensions:
- Explainable AI for anomaly reasoning
- Correlation with known incidents
- Automated severity scoring
- Additional live collectors
- Graph-based AS relationship analysis
- Graph Neural Networks
- Concept drift detection
- Model retraining workflows
- Alert integrations
- Multi-model ensembles

## 23. FINAL EXPECTED SYSTEM

REAL / HISTORICAL BGP DATA
        |
        v
DATA INGESTION
        |
        v
BGP PARSING
        |
        v
CLEANING AND VALIDATION
        |
        v
FEATURE ENGINEERING
        |
        v
ML DETECTION
        |
        v
ANOMALY SCORING
        |
        v
ALERTING AND STORAGE
        |
        v
API AND DASHBOARD

Final Project Statement:

The system collects BGP routing updates, converts raw routing information into meaningful behavioral features, applies a trained Machine Learning model to identify potentially anomalous routing behavior, and presents detected events through an application interface. Historical data supports model development and evaluation, while a live BGP stream supports future real-time inference.

## 24. CORE DEVELOPMENT PRINCIPLE

Build incrementally:

Reliable Data
        |
        v
Reliable Features
        |
        v
Reliable Baseline Model
        |
        v
Valid Evaluation
        |
        v
Real-Time Integration
        |
        v
Full Application

Do not over-engineer early stages. Every stage should be implemented, tested and understood before moving to the next stage.