# Final Year Project Proposal

## Title
Smart Firewall: Behaviour-Based Detection and Explainable Rule Suggestion
for Small Networks (Offline Simulation Study)

## Abstract
Static firewall rules struggle against scanning and credential-guessing
traffic because they do not learn what normal behaviour looks like for a
given network. This project builds an offline, defensive prototype that
generates labelled synthetic traffic (normal users, a port scanner, a
brute forcer, and a rare-geo/off-hours pattern), learns a behavioural
profile per source IP, and suggests allow, rate-limit, or block actions
with auditable reasons. Suggested rules are exported as commented text
only — the system never modifies a real firewall. Detection is evaluated
against the synthetic ground truth, and limitations are reported honestly.

## Objectives
1. Model representative normal and malicious traffic patterns synthetically.
2. Extract per-IP behavioural features (ports, failures, rate, timing, geo rarity).
3. Produce explainable allow/rate-limit/block suggestions with reasons.
4. Generate administrator-friendly reports and a reviewable rule export.
5. Evaluate against labelled ground truth and document false positives/negatives.

## Scope
**In scope:** offline simulation, synthetic data, per-IP profiling,
rule-based scoring, Markdown/HTML reporting, text rule export, evaluation.
**Out of scope:** live packet capture, real firewall enforcement, encrypted
traffic inspection, production deployment, and any offensive capability.
The project is defensive and educational only.

## Methodology
1. Literature review: port-scan and brute-force detection, behaviour profiling.
2. Synthetic data design with labelled classes and documented assumptions.
3. Feature engineering per IP using Python (standard library + numpy).
4. Transparent scoring rules; geography used only as a weak combined signal.
5. Reporting layer (Markdown/HTML) and commented iptables-style export.
6. Evaluation vs ground truth (TP/FP/FN/TN) and threshold sensitivity checks.
7. Documentation, limitations analysis, and final demonstration.

## 16-Week Timeline
| Weeks | Work |
|---|---|
| 1–2 | Literature review, requirements, threat-pattern selection |
| 3–4 | Synthetic traffic generator and data validation |
| 5–6 | Per-IP behaviour profiling (features, statistics) |
| 7–8 | Scoring rules and explainable decision logic |
| 9–10 | Reports (Markdown/HTML) and rule export |
| 11–12 | Evaluation, threshold tuning, edge-case testing |
| 13–14 | Documentation, proposal/report writing, demo preparation |
| 15 | Supervisor review and corrections |
| 16 | Final submission and viva/defence |

## Expected Outcomes
- A runnable offline prototype demonstrating behaviour-based detection.
- Flagged-IP reports with reasons an administrator can verify.
- A measured evaluation on labelled synthetic data, with honest limits.
- A foundation that could later be validated — with consent — on real logs
  before any consideration of live enforcement.
