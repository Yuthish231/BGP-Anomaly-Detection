# Feature Engineering Documentation

## Overview

This document explains every feature in the ML pipeline, why it was chosen,
and what BGP anomaly behaviour it is intended to capture.

Feature selection is not arbitrary — each feature must have a clear
theoretical or empirical justification. This documentation supports
academic dissertation claims.

---

## Feature Philosophy

BGP anomalies manifest in three dimensions:

1. **Structural** — unusual AS paths, new origin ASes, unexpected prefix specificity
2. **Volume** — abnormal counts of announcements/withdrawals
3. **Temporal** — unusual timing, frequency, and pattern of updates

No single feature reliably detects all attack types. We extract a broad set
and let the unsupervised model identify combinations that separate normal
from anomalous behaviour.

---

## Record-Level Features

These are computed per BGP UPDATE message.

### `as_path_length`
**Type**: integer  
**Source**: AS_PATH attribute  
**Anomaly relevance**: 
- **Hijacking**: An attacker may inject itself close to the origin, resulting in an *abnormally short* path (e.g., AS99999 announces 8.8.8.0/24 with path "99999" when the legitimate path is "1234 5678 15169").
- **Route leaks**: Leaked routes may have *abnormally long* paths as they traverse unexpected ASes.  
**Reference**: Lad et al. (2006); Hu & Mao (2007)

### `unique_as_count`
**Type**: integer  
**Source**: count of distinct AS numbers in AS_PATH  
**Anomaly relevance**: Should equal `as_path_length` minus prepended ASes. A large discrepancy indicates path inflation or loop-like structures.

### `has_as_loop`
**Type**: boolean  
**Source**: Detect non-consecutive repeated ASes in AS_PATH  
**Anomaly relevance**: RFC 4271 mandates loop detection — an AS receiving its own ASN in AS_PATH MUST reject the route. Observed loops indicate BGP speaker misconfiguration or protocol violation.  
**Note**: AS prepending (intentional repetition of own ASN for traffic engineering) is excluded from loop detection.

### `is_host_route`
**Type**: boolean  
**Source**: prefix_length == 32 (IPv4)  
**Anomaly relevance**: /32 host routes are unusual in global BGP tables. They may indicate traffic hijacking via ultra-specific prefix injection.

### `is_very_specific`
**Type**: boolean  
**Source**: prefix_length >= 25 (IPv4)  
**Anomaly relevance**: BGP prefers more-specific routes. An attacker can hijack traffic by announcing a more-specific sub-prefix of a legitimate aggregate (deaggregation attack).

---

## Time-Window Aggregated Features

All computed over a configurable time window W (default: 5 minutes).

### `announcement_count`
**Type**: integer  
**Anomaly relevance**: BGP hijacking events cause sudden spikes in announcement volume as route changes propagate globally. A burst of hundreds of announcements within a 5-minute window for a small AS is suspicious.

### `withdrawal_count`
**Type**: integer  
**Anomaly relevance**: Large withdrawal bursts indicate route instability, link failures, or an attacker withdrawing routes to cause a blackhole.

### `withdrawal_ratio`
**Formula**: withdrawals / (announcements + withdrawals)  
**Anomaly relevance**: In normal operation, announcements far exceed withdrawals. A high withdrawal ratio without a corresponding network event is unusual.

### `unique_prefix_count`
**Type**: integer  
**Anomaly relevance**: A sudden spike in unique prefixes from a single peer AS can indicate a route leak (the peer is propagating routes it shouldn't).

### `unique_origin_as_count`
**Type**: integer  
**Anomaly relevance**: In normal operation, origin ASes change slowly. A rapid increase in distinct origin ASes within a window may indicate:
- Multiple simultaneous hijack attempts
- A route leak from a transit AS propagating many customer routes

### `avg_as_path_length` / `max_as_path_length` / `min_as_path_length` / `std_as_path_length`
**Anomaly relevance**: Distribution statistics of path lengths reveal:
- Abnormally short paths → possible origin spoofing
- Abnormally long paths → possible route leak or path inflation
- High std deviation → inconsistent path behaviour across peers

### `origin_change_count` ⭐ (PRIMARY HIJACKING SIGNAL)
**Formula**: Count of prefixes where ≥2 distinct origin ASes appear in the window  
**Anomaly relevance**: This is the most direct computational signal for prefix hijacking.  
If prefix X was consistently originated by AS100 and suddenly AS999 announces the same prefix, `origin_change_count` increases.  
**Reference**: ARTEMIS system (Sermpezis et al., 2018); Lad et al. (2006)

### `path_change_count`
**Formula**: Count of prefixes with ≥2 distinct AS_PATHs in the window  
**Anomaly relevance**: Frequent path changes for the same prefix may indicate:
- Route flapping
- Path manipulation by an intermediate AS
- Legitimate re-routing (lower priority signal)

### `avg_inter_update_s` ⭐ (PRIMARY ROUTE FLAPPING SIGNAL)
**Formula**: Mean time in seconds between consecutive updates within the window  
**Anomaly relevance**: Route flapping = repeated announcement + withdrawal cycles.
A very small inter-update time (< 1 second) within a 5-minute window is a strong flapping signal.  
**Reference**: Labovitz et al. (1998) — original characterisation of BGP route flapping

### `as_loop_count`
**Type**: integer  
**Anomaly relevance**: Count of update records with AS path loops in the window. Any non-zero value is suspicious. Multiple AS loops in one window strongly suggests a BGP misconfiguration or protocol attack.

---

## Feature Importance (to be determined experimentally)

The relative importance of each feature will be quantified after training.

For the unsupervised Isolation Forest:
- Feature importance cannot be directly extracted (no labels)
- We will examine which features have the lowest anomaly scores in confirmed-anomalous windows

For Phase 2 supervised models (Random Forest / XGBoost):
- `feature_importances_` will be used to rank features
- Features with < 0.01 importance may be dropped to reduce overfitting

---

## Features Considered but NOT Included

| Feature | Reason for Exclusion |
|---------|---------------------|
| AS relationship (provider/customer/peer) | Requires CAIDA AS relationships dataset; complex to integrate in Phase 1 |
| Prefix ownership validation (RPKI) | Requires ROA database integration; planned for Phase 3 |
| Geographic peer distribution | Requires GeoIP database; Phase 3 extension |
| BGP community values | Highly AS-specific; hard to generalise |

---

## References

- Lad, M., Massey, D., Pei, D., Wu, Y., Zhang, B., & Zhang, L. (2006). PHAS: A Prefix Hijack Alert System. *USENIX Security*.
- Labovitz, C., Malan, G. R., & Jahanian, F. (1998). Internet routing instability. *IEEE/ACM ToN*.
- Sermpezis, P., Kotronis, V., Gigis, P., Dimitropoulos, X., Cicalese, D., King, A., & Dainotti, A. (2018). ARTEMIS: Neutralizing BGP Hijacking Within a Minute. *IEEE/ACM ToN*.
- Hu, X., & Mao, Z. M. (2007). Accurate real-time identification of IP prefix hijacking. *IEEE S&P*.
- Liu, F. T., Ting, K. M., & Zhou, Z. H. (2008). Isolation Forest. *IEEE ICDM*.
