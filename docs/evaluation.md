# Evaluation

Two rounds on injected events and four real events, all on 25 December 2026.

**In short:** two improvements doubled the detection of injected events at
medium severity or higher, from 23% to 46%. On its first real event, the 2021
Facebook outage, the system raised only low alerts on a third of the affected
prefixes and did not name Facebook. A new outage detector was built from that
event and tested on two others. It named the right network in both: Rogers 2022
met all conditions, and Optus 2023 narrowly failed one. On the 2018 hijack of
Amazon addresses, the system flagged all five prefixes within a minute and named
the attacker, but rated the attack low.

The injected events use data from collector rrc00, 3 August 2026.

| Round | Purpose | Results |
|---|---|---|
| 1 | Measure the system and find its gaps | `runs/injection_eval_20261224T190504Z.json` |
| 2 | Test two improvements on new events | `runs/injection_eval_20261224T195615Z.json` |

# Real event: the Facebook outage of 4 October 2021

The system was run unchanged on five hours of rrc00 data (12:30 to 17:30 UTC, 60
files, 32.6 million updates), with RPKI records of that day and CAIDA
relationships of that month. Results: `runs/outage_eval_facebook_outage_2021.json`.

## What happened

Taken from the raw records, without the detector: 47 prefixes of AS32934 were
still withdrawn by at least 80% of the peers carrying them 30 minutes after the
documented start. Withdrawals began at 15:40, and a second group followed at
15:50. The 47 include 129.134.30.0/24 and 185.89.218.0/24, in the ranges of
Facebook's DNS servers. The start time agrees with the published accounts.

## What the system reported

| Question, set before the run | Answer |
|---|---|
| Were the lost prefixes flagged? | 16 of 47 (15 as an outage, 1 as an unrelated leak) |
| At medium severity or higher? | **None** |
| Would an analyst understand it? | **No.** The outage alerts were part of one low incident covering 1,216 prefixes of many networks over five hours, ranked 2,094 of 3,764. Facebook was not named |
| How fast? | First outage alert at 15:47, seven minutes after the withdrawals began |

Machine learning raised no alert on any of the 47 prefixes. The collector-level
model flagged 16:02 to 16:07, but few Facebook updates arrived in those minutes,
so this is not counted as a detection.

## Why it failed

1. **The rule expects silence, but outages are noisy.** It fires when at least
   90% of a prefix's updates in a minute are withdrawals. When a route
   disappears, routers first try longer backup paths and announce each one (path
   hunting). At 15:42 the lost prefixes had 3,290 announcements and 190
   withdrawals. In the minute with most withdrawals, none of the 47 met the rule.
2. **The victim is not identified.** A withdrawal carries no origin, and the
   system does not look up who announced the prefix before.
3. **All outages are merged.** Withdrawals somewhere in the world occur every few
   minutes, so grouping by time alone creates one endless incident.
4. **The weight is too low.** Outage evidence is worth 0.30, which is a low alert
   even when it fires for many prefixes of one network.

The injected outages contain no path hunting, so they could not reveal the first
problem. The outage results in the rounds below are therefore too optimistic.

## The new outage detector

`src/detection/outage.py` follows what each peer can still reach instead of
counting messages. A prefix is lost when at least 80% of the peers heard from,
and at least half of all peers with a full table, withdraw it within 10 minutes.
Losses are attributed to the network that announced the prefix, counted together
and compared with that network's own earlier losses.

| Facebook outage | Old rule | New detector |
|---|---|---|
| Lost prefixes with an outage alert | 15 of 47 | 46 of 47 |
| At medium severity or higher | 0 | 44 |
| Facebook named | No | Yes |
| Rank of the incident | 2,094 of 3,764 | 35 of 4,278 |
| First outage alert | 15:47 | 15:46 |

**This table is not a test of the detector.** It was designed from this event. The
test on other outages follows below.

**Cost.** On 3 August 2026 it reports 1,731 outage incidents: 9 critical, 116
high, 261 medium and 1,345 low. These are real losses of reachability, but many
will be planned maintenance.

**Known limit.** Networks that drop and restore routes all day, such as large
hosting providers, need a much larger outage to stand out. In a check with three
injected outages, one of 40 prefixes in AS20473 was missed for this reason.

# Test on two outages the detector had not seen

The detector was committed (`a178da4`) before any data of these events was
downloaded, and was not changed. The ground truth was taken from the raw records
in the same way as for Facebook.

| | Rogers, Canada | Optus, Australia |
|---|---|---|
| Date and range (UTC) | 8 July 2022, 06:00-10:00 | 7 November 2023, 14:30-18:30 |
| Withdrawals begin | 08:44 | 17:04 |
| Prefixes down after 30 minutes | 740 | 149 |

An event counted as passed only if all four conditions, set in advance, were met:

| Condition | Rogers | Optus |
|---|---|---|
| At least half of the lost prefixes get an outage alert | 735 of 740 (99%) | **68 of 149 (46%)** |
| Incident of medium severity or higher | Critical | High |
| Right network named | Yes, AS812 | Yes, AS4804 |
| Alert within 10 minutes of the start | 2 minutes | 8 minutes (first serious alert after 14) |
| **Result** | **Passed** | **Failed** |
| Rank of the incident | 9 of 6,898 | 43 of 7,871 |

The old rule on the same data gave outage alerts to 195 Rogers prefixes and 1
Optus prefix, all low, and named neither network.

The system also reported a critical outage of AS3602 at 08:51 on the Rogers day.
RIPE lists AS3602 as a second Rogers network.

## Why Optus failed

Optus disappeared in two steps. By 17:07 about three quarters of the peers had
lost the 81 missed prefixes, just below the 80% the detector requires. The rest
followed at 17:18. By then most withdrawals were older than 10 minutes, so the
loss no longer counted as sudden. The detector handles sudden outages well and
gradual ones only in part.

A likely fix is to measure the speed over a longer period, or to let a loss
count once it passes a lower level. It has not been made, because a change
designed from Optus would need yet another outage to test it.

## What can be claimed

On two unseen outages, the detector named the right network at high severity or
above in both, and met all conditions in one. Two events are too few for a
detection rate. In the same data it reported other outages too: 20 high or
critical ones in four hours on the Rogers day, one of them AS3602, and 7 on the
Optus day. Whether those were accidents or planned work is not known.

# Reproducing the outage tests

```powershell
$d = "data/events/facebook_outage_2021"
$env:DATA_RAW_DIR = "$d/raw"; $env:DATA_PROCESSED_DIR = "$d/processed"
$env:DATA_FEATURES_DIR = "$d/features"; $env:DATA_RESULTS_DIR = "$d/results"
$env:MODELS_DIR = "$d/models"; $env:RUNS_DIR = "$d/runs"
python -m src.pipeline --start "2021-10-04 12:30" --end "2021-10-04 17:30"
python -m src.evaluation.outage_eval --event facebook_outage_2021
```

The other events work the same way, as `rogers_outage_2022` and
`optus_outage_2023`, with the ranges given above.

Use a new terminal afterwards, so that later runs return to the normal folders.

# Real hijack: Amazon Route 53, 24 April 2018

Attackers announced five /24 blocks of Amazon's DNS service through AS10297 and
sent visitors of a cryptocurrency site to a fake copy. The system was run
unchanged on rrc00 data from 08:00 to 13:30 UTC. Results:
`runs/hijack_eval_amazon_route53_hijack_2018.json`.

**What happened, from the raw records.** The five blocks appeared at 11:05:50,
inside four /23 blocks announced by Amazon (AS16509). Only 2 of the collector's
34 peers ever saw them.

| Condition, set before the run | Result |
|---|---|
| At least half of the hijacked prefixes get a hijack alert | Yes, 5 of 5 |
| Incident of medium severity or higher | **No, low (0.30)** |
| Attacker named | Yes, AS10297, and AS16509 as the holder |
| Alert within 10 minutes | Yes, in the same minute |
| **Result** | **Failed** |

The incident read "Possible sub-prefix hijack: AS10297 began originating 5 new
prefixes (e.g. 205.251.192.0/24) inside address space announced by AS16509". The
description is right, but it ranked 920 of 1,371, so an analyst working from the
top would probably not have reached it.

**The sub-prefix rule made the difference.** Without that rule, which was added
after round 1 of the injected events, the system raises no alert on any of the
five prefixes.

**Why the score was low.** Amazon had no RPKI record for these blocks in 2018, so
the evidence weight was 0.50 and not 0.80. In the first minute one peer had seen
the routes, which reduces it to 0.30. With an RPKI record the same event would
have scored 0.48, which is medium. The score also ignores that five prefixes of
one holder were taken at the same moment.

**Luck helped.** The rule only knows blocks announced since the start of the
data. Two of Amazon's four blocks were first seen between 10:57 and 11:01, when a
peer reset its session, minutes before the attack. Without those updates the
system finds 3 of the 5 prefixes. Loading a full routing table at the start would
remove this dependence.

**Possible change.** Raise the score when one network takes several prefixes of
the same holder at once, as is already done for leaks. This idea comes from
studying this event, so it must be tested on another hijack.

# Round 2: do the improvements work?

Round 1 showed two gaps, and two changes were made:

- **Sub-prefix rule.** A new prefix inside a block that an unrelated network
  already announces is now evidence of a hijack. Owners splitting their own
  blocks, their direct customers, providers and peers, and announcements that
  RPKI authorises are ignored.
- **Leak size.** A leak by a newly appeared network scores higher when many
  prefixes leak together: from 5 prefixes (no change) to 100 or more (full
  weight).

The changes were tried on two round 1 periods and committed before round 2 ran.
Round 2 used new random seeds and five other periods (starting 02:30, 07:30,
12:30, 17:30 and 21:30 UTC, one hour of overlap with round 1). Both versions
were scored on the same 105 prefix events. The previous version was checked
against round 1 on two periods and reproduced its results exactly.

## Results

All figures leave out the private-ASN rule, as explained under round 1.

| | Previous version | Improved version |
|---|---|---|
| Any alert | 63 of 105 (60%) | **69 of 105 (66%)** |
| Medium or higher | 24 of 105 (23%) | **48 of 105 (46%)** |
| High or higher | 6 of 105 (6%) | 9 of 105 (9%) |
| Detected with 1,000 alerts per hour allowed | 23 of 105 | **32 of 105** |
| Average precision | 0.052 | **0.179** |

95% confidence intervals for medium or higher: 16-32% before, 37-55% after.
No event detected by the previous version was lost at any level.

Medium or higher, by event type:

| Event | Previous version | Improved version |
|---|---|---|
| Hijack | 14 of 20 | 14 of 20 |
| Sub-prefix hijack | 1 of 15 | **10 of 15** |
| Leak, known leaker | 0 of 20 | **15 of 20** |
| Leak, unknown leaker | 0 of 20 | 0 of 20 |
| Flapping | 4 of 15 | 4 of 15 |
| Outage | 5 of 15 | 5 of 15 |

The five known leaks that stayed low were the smallest, with 10 prefixes each.

## The cost: more to review

Per hour on normal traffic, averaged over the five periods:

| | Previous version | Improved version |
|---|---|---|
| Alerts, medium or higher | 717 | 921 (+28%) |
| Incidents, medium | 25 | 45 |
| Incidents, high or critical | 4.5 | 5.7 |

The higher detection rate is not only a result of raising more alerts: with the
same number of alerts allowed, the improved version still finds more events and
ranks them better.

### Full day

Running the improved detection on all 288 files takes about 4 minutes for the
correlate stage (`runs/run_20261224T205557Z.json`). It also completes with
DuckDB limited to 600 MB of memory.

| Incidents, 3 August | Previous version | Improved version |
|---|---|---|
| Critical | 49 | 49 |
| High | 184 | 202 |
| Medium | 444 | 618 |
| Low | 18,842 | 21,859 |

The new rule flagged 15,862 prefix-minutes, and 95% of them were seen by a single
peer. In 34%, the surrounding block was announced by AS721. Its pieces were
announced by many other networks that appear to belong to the same organisation
but have no direct link in the CAIDA relationship data. These are probably
normal, and are the clearest source of false alerts to remove.

# Round 1: first measurement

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

# What to do next

1. Test more real hijacks, and a real leak such as Google and MainOne 2018. No
   real leak has been tested yet.
2. Reduce false alerts from the sub-prefix rule: treat networks of the same
   organisation as related (CAIDA publishes such a list), and load a full
   routing table at the start of a run so that quiet prefixes are not mistaken
   for new ones.
3. Let machine learning support rule evidence instead of raising alerts alone.
4. Improve the detection of gradual outages and test it on an outage not used so
   far.
5. For any further change, use **new seeds** again. Round 2 events have now been
   seen and should not be used to claim an improvement.
