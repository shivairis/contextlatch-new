# ContextLatch data and validation plan

## What can be claimed now

The application evaluates real requests made to the local server. The attack
lab and policy evaluators use controlled, hand-authored inputs. These establish
that specific code paths execute; they do not establish attack-detection
accuracy, real user impact, or superiority over prior work. The live IF+LOF
profile is fitted from unlabeled local observations and remains advisory-only.
The LANL benchmark is a separate enterprise-authentication experiment and has
not been run unless a report is explicitly present under `instance/research/`.

## Immediate policy comparison

`research/evaluate_policy_matrix.py` compares the fixed-weight policy with the
evidence-aware policy on a deterministic set of baseline, benign-change,
client-assertion, stale/missing-evidence, and validated-server-change cases.
Its expected outcomes are normative labels in source code, not independent
ground truth. Report per-case decisions, decision differences, and policy
contract mismatches. Do not call those counts accuracy, detection rate,
false-positive rate, or security improvement.

Reproduce it from the repository root:

```bash
./venv/bin/python research/evaluate_policy_matrix.py \
  --output instance/research/policy_matrix.json
```

## Proper live-session study

Before claiming that ContextLatch reduces unsafe grants or unnecessary
verification, obtain a dataset with all of the following:

- documented collection method, consent/legal basis, retention period, and
  signal provenance;
- time-ordered web-session requests from a representative consenting test
  population;
- independently labeled benign network/browser changes and controlled threat
  events, with label adjudication rules;
- a user/session-grouped chronological split so the same session or user does
  not leak across fit, calibration, and holdout partitions;
- pre-registered thresholds and evaluation metrics;
- a locked holdout used once after policy/model selection.

Compare at minimum: fixed-weight drift policy, evidence-aware deterministic
policy, and any ML-assisted policy. Report unsafe grants, unnecessary step-up
rate, restriction/revocation rate, precision/recall for labeled threat events,
calibration, and added request latency. Include confidence intervals and
results by signal quality and action sensitivity. A score-only result is not a
complete user-impact evaluation.

Do not generate synthetic rows and present them as captured users or attacks.
If controlled scenarios are used, mark each as controlled and keep their
results separate from dataset metrics.

## LANL boundary

The LANL enterprise-authentication data may support a separate offline model
comparison after the official files are obtained and the script is run. It
does not contain the browser-session context needed to validate the live web
middleware. LANL's unmarked rows are not confirmed benign. Report its metrics
only as results on that dataset, with the fixed chronological split and
sampling limits documented in `EVALUATION.md`.

## Promotion gate for model enforcement

The live model must remain advisory until a relevant labeled holdout supports
its operating threshold, false-challenge rate, added latency, and incremental
benefit over deterministic policy. A model score must never grant access or
weaken an existing step-up/restrict/revoke decision. Any future enforcement
change requires an explicit policy version, rollback path, and repeatable
evaluation report.
