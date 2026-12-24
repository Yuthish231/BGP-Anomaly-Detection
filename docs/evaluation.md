# Evaluation: injected events

First formal evaluation, 25 December 2026. Data: collector rrc00, 3 August
2026. Full results: `runs/injection_eval_20261224T190504Z.json`.

```powershell
python -m src.evaluation.injection_eval      # about 35 minutes
```

## Main findings

1. **The system raises some alert for most events, but usually a low one.**
   Without the private-ASN rule, 60 of 103 events (58%) raised an alert, and
   19 (18%) raised one of medium severity or higher.
2. **Low alerts are buried.** The background produces about 5,900 low-or-higher
   alerts per hour, so a low alert is unlikely to be read. Medium-or-higher
   alerts run at about 980 per hour, and high ones at about 30.
3. **Hijacks are the strongest case.** 18 of 20 raised an alert and 13 of 20
   reached medium or higher.
4. **Sub-prefix hijacks are the clearest gap.** 6 of 15 raised an alert, and
   none passed low severity.
5. **Machine learning adds little so far.** On its own, Isolation Forest is
   about as good as a simple threshold, and the rules alone rank events
   slightly better than rules and machine learning combined.

## Method

- Five periods of 2.5 hours (starting 00, 05, 10, 15 and 20 UTC), each with its
  own random seed. 118 events were injected: 103 aimed at particular prefixes
  and 15 traffic bursts.
- Each period was processed twice, with and without the events. An alert counts
  only if it is absent from the clean run for the same prefix and minute.
- An event that touches many prefixes counts as detected when at least 10% of
  them raise such an alert.
- These rules were fixed before the full run. The severity levels are the
  system's own: low from 0.25, medium from 0.45, high from 0.65.

**Why the private-ASN rule is left out of the headline.** Injected attackers use
reserved network numbers, and that rule flags every one of them. With it, 90 of
103 events raise an alert, but this mostly measures the test's own design.

**Two kinds of leak.** For an *unknown leaker*, the network leaking routes is not
in the CAIDA relationship data, so the leak check cannot judge it. For a *known
leaker*, a real network passes routes between two of its real providers. The
known-leaker result is a best case, because it assumes the relationship data is
right.

## Detection by event type

System without the private-ASN rule:

| Event | Events | Any alert | Medium or higher | High or higher |
|---|---|---|---|---|
| Hijack | 20 | 18 | 13 | 9 |
| Sub-prefix hijack | 15 | 6 | 0 | 0 |
| Leak, known leaker | 18 | 17 | 0 | 0 |
| Leak, unknown leaker | 20 | 0 | 0 | 0 |
| Flapping | 15 | 11 | 3 | 0 |
| Outage | 15 | 8 | 3 | 0 |
| **All** | **103** | **60 (58%)** | **19 (18%)** | **9 (9%)** |

95% confidence intervals for the totals: 49–67%, 12–27% and 5–16%.

### Effect of size

| Event | Size | Any alert | Medium or higher |
|---|---|---|---|
| Hijack | seen by 1 peer | 5 of 5 | 2 of 5 |
| | 3 peers | 4 of 5 | 3 of 5 |
| | 10 peers | 4 of 5 | 3 of 5 |
| | 30 peers | 5 of 5 | 5 of 5 |
| Flapping | 10 flips | 2 of 5 | 0 of 5 |
| | 30 flips | 4 of 5 | 1 of 5 |
| | 80 flips | 5 of 5 | 2 of 5 |

With five events per row, these show a direction and not a precise rate.

### Traffic bursts

Bursts are judged at collector level. None of the 10 bursts of 25,000 or 50,000
updates was detected, and 2 of 5 were at 100,000. The collector-level model also
missed every hijack and leak, which supports the decision to analyse single
prefixes as well.

## Comparison of methods

Each method may flag the same number of prefix-minutes per hour.

| Method | Detected at 100 per hour | Detected at 1,000 per hour | Average precision |
|---|---|---|---|
| Rules only | 10 of 103 | 25 of 103 | 0.029 |
| Rules + machine learning | 9 of 103 | 17 of 103 | 0.025 |
| Isolation Forest | 1 of 103 | 5 of 103 | 0.0055 |
| Threshold (p99) | 0 of 103 | 4 of 103 | 0.0053 |
| EWMA z-score | 0 of 103 | 12 of 103 | 0.0034 |

A random ranking would have an average precision of about 0.0027. Both rule rows
leave out the private-ASN rule. Machine learning did help in one place: six
flapping and outage events reached medium severity only with its contribution.

## Why events were missed

- **Sub-prefix hijacks:** the attacker announces a smaller block that has never
  been seen, so there is no earlier origin to compare with. Only RPKI can catch
  it, and only when the owner has registered the block. That evidence alone is
  worth 0.35, which is a low alert.
- **Known leaks stay low:** most leaked prefixes are seen by one peer, which
  scales the leak weight of 0.60 down to 0.36. The score ignores how many
  prefixes leak at once.
- **Outages:** the rule needs three peers to withdraw a prefix within one
  minute, with almost no announcements in that minute.

## Limits

- Injected events have known, simple shapes. The results do not show how the
  system would perform on real attacks.
- Unlabelled background counts as normal, although some of it may be genuinely
  anomalous, so average precision is a lower bound.
- An event does not count at a level where the prefix already had a background
  alert, even if the event made it more serious. This lowered the "any alert"
  total by 2.
- All data is from one collector on one day.
- The streaming detector, One-Class SVM and Local Outlier Factor were not
  included: the first needs a longer history than one period, and the others do
  not scale to about a million rows.

## What to improve first

1. Add a rule for a new, more specific prefix inside a block that another
   network already announces.
2. Raise the leak score with the number of prefixes that leak together.
3. Let machine learning support rule evidence instead of raising alerts alone.
4. Repeat this evaluation with **new seeds**, so that changes are not tuned to
   these events, and then test on documented incidents.
