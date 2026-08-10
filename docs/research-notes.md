# Research Notes

## BGP Security Background

### Why BGP is Insecure

Border Gateway Protocol (RFC 4271, 1994) was designed in an era where the
Internet's participants were a small community of trusted organizations.
It has no built-in authentication, origin validation, or cryptographic
verification. Any BGP speaker can announce any prefix.

Key vulnerabilities:
1. **No origin validation** — any AS can claim to originate any prefix
2. **No path validation** — intermediate ASes can fabricate or modify paths
3. **Trust model** — routers accept routes from peers without cryptographic proof
4. **Global impact** — a single misconfigured/malicious router can affect the entire Internet

### BGP Security Extensions (Not Implemented Yet)

| Mechanism | Description | Status |
|-----------|-------------|--------|
| RPKI (RFC 6480) | Cryptographic origin validation using Route Origin Authorizations (ROAs) | Deployed but incomplete coverage |
| BGPsec (RFC 8205) | Path validation via cryptographic signatures | Almost no deployment |
| MANRS | Community-driven routing security practices | Voluntary |

**RPKI coverage**: As of 2024, ~50% of global prefixes have ROAs. Our system
can optionally cross-reference announcements against RPKI ROAs in Phase 3.

---

## Algorithm Review

### Isolation Forest (Liu et al., 2008)

**Why selected as Phase 1 model**:

The Isolation Forest explicitly exploits the characteristic that anomalies
are "few and different." The algorithm:

1. Randomly selects a feature
2. Randomly selects a split value between min and max of that feature
3. Recursively partitions the data
4. Anomalies require fewer partitions to isolate → shorter path lengths

**Key advantages for BGP anomaly detection**:
- **No labels required**: Critical because BGP labelled datasets are scarce
- **Efficient**: O(n) memory, O(n log n) time — works on large BGP feeds
- **Contamination parameter**: Can be tuned based on domain knowledge
- **Interpretable**: Anomaly score reflects how isolated a data point is

**Limitations**:
- Assumes anomalies are globally rare (not valid for persistent attacks)
- Does not model temporal dependencies (BGP is time-series data)
- Contamination parameter requires tuning without ground truth

**Paper**: Liu, F. T., Ting, K. M., & Zhou, Z. H. (2008). Isolation Forest. In *Proceedings of ICDM 2008*.

---

### Random Forest (Phase 2)

**When to implement**: After obtaining reliable labels  
**Advantages**: Handles class imbalance with class_weight, interpretable feature importances  
**Limitations**: Requires labelled training data  
**Hyperparameters to tune**: n_estimators, max_depth, class_weight, min_samples_leaf

---

### XGBoost (Phase 2)

**When to implement**: Alongside Random Forest for comparison  
**Advantages**: Better performance on imbalanced datasets with scale_pos_weight, gradient boosting captures complex feature interactions  
**Limitations**: More hyperparameters, longer training time  

---

## Related Work

### Academic Literature

| Paper | Key Contribution | Relevance |
|-------|-----------------|-----------|
| Lad et al. (2006) — PHAS | Rule-based prefix hijack alert system | Defines hijack detection criteria |
| Hu & Mao (2007) | Real-time IP prefix hijacking detection using edge AS inference | Feature engineering ideas |
| Sermpezis et al. (2018) — ARTEMIS | Sub-minute BGP hijack detection with RPKI integration | Architecture reference |
| Shi et al. (2012) | Machine learning for BGP anomaly detection | ML precedent for BGP problem |
| Nordström & Dovrolis (2004) | Beware of BGP attacks | Attack taxonomy |
| Labovitz et al. (1998) | BGP route flapping characterisation | Feature justification (inter-update time) |
| Liu et al. (2008) — Isolation Forest | Algorithm paper | ML algorithm |

### Systems for Reference

| System | Approach | Notes |
|--------|----------|-------|
| ARTEMIS | Community-based + RPKI | Production system, rule-based |
| BGPMon | BGP stream analysis | Commercial monitoring |
| RIPE Stat | BGP statistics and visualisation | Data source complement |
| Cloudflare Radar | BGP anomaly tracking | Real-time reference |

---

## Open Research Questions for This Project

1. **Feature importance**: Which features best discriminate anomalous from normal BGP windows?
2. **Window size**: Is 5 minutes optimal, or do different anomaly types require different windows?
3. **Contamination tuning**: How sensitive is Isolation Forest to the contamination parameter in BGP data?
4. **Temporal structure**: Should we model time-series dependencies (LSTM) rather than treating each window independently?
5. **Cross-collector consistency**: Do anomaly scores differ significantly between rrc00 and rrc11?

---

## Experimental Log

| Date | Experiment | Result | Notes |
|------|-----------|--------|-------|
| 2026-08-10 | Environment setup | ✓ | All tools installed |
| TBD | First BGP file parsed | - | Pending |
| TBD | Feature extraction baseline | - | Pending |
| TBD | Isolation Forest first run | - | Pending |

---

## Dissertation Structure (Draft)

1. Introduction — BGP security problem statement
2. Background — BGP protocol, attack taxonomy, related work
3. Dataset — RIPE RIS, data characteristics, preprocessing
4. Feature Engineering — feature design and justification
5. Methodology — Isolation Forest, evaluation approach
6. Results — anomaly score analysis, known event correlation
7. Discussion — limitations, false positives, future work
8. Conclusion

---

## Implementation Decisions Log

| Decision | Alternatives Considered | Rationale |
|----------|------------------------|-----------|
| mrtparse | PyBGPStream, pybgp | No C dependencies; cross-platform; actively maintained |
| Isolation Forest first | One-Class SVM, Autoencoder | No labels; efficient; simple to interpret |
| 5-minute windows | 1-min, 15-min, 1-hour | Aligns with RIPE RIS file boundaries |
| RIPE RIS rrc00 | RouteViews, multiple collectors | Broadest peer coverage; simple URL structure |
| Parquet format | CSV, JSON | Fast column-oriented reads; compressed; schema preserved |
| StandardScaler | MinMaxScaler, RobustScaler | Isolation Forest is not distance-based but scaling helps convergence; StandardScaler is standard |
