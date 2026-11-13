# ContextLatch AI/ML research and demonstration guide

## Is the model worth keeping?

Yes, as an **experimental, advisory research component**. It is useful because
it explores whether a user's observed session context and history can help
surface unusual requests for review. The live model is not an attack detector
with established real-world accuracy, and its score does not authorize or deny
requests. ContextLatch's deterministic, evidence-aware policy remains the
authorization control. This separation is intentional: it lets the project
show model outputs without allowing an unvalidated model to lock users out.

The project has two related but distinct model paths:

1. **Live personalized anomaly profile.** Isolation Forest and Local Outlier
   Factor (IF + LOF) are used experimentally with observations associated with
   the signed-in account. The interface reports each detector separately and
   indicates whether there is enough account history to score. The configured
   profile warm-up minimum is 50 observations. A cold or warming profile is
   expected; a missing score is not a clean bill of health.
2. **Offline IAM-UEBA benchmark model.** The benchmark compares candidate
   models, including a HistGradientBoosting classifier, using the dataset's
   17-feature session-mismatch contract. The selected artifact can provide an
   additional advisory score in the live model view. The benchmark's
   `flag_session_mismatch` outcome is a **proxy label**, not a confirmed attack
   label. IAM-UEBA and this portal observe different environments, so model
   transfer to real browser sessions is not established.

These are not a single voting ensemble: report each detector and score by its
actual name rather than describing them as a production fusion model.

## Where to see live outputs

1. Start the ContextLatch console and sign in with its configured
   organization, username, password, and authenticator.
2. Open **Live ML Model** in the console navigation.
3. Use the connected console normally for a while to generate real,
   authenticated request observations. These observations build the
   per-account profile. The profile's configured warm-up minimum is 50.
4. Reopen or refresh **Live ML Model** and note the observation-source counts,
   profile sample count and warm-up state, current detector ranks, calibrated
   relative percentiles, and (when the trained artifact is available) the
   HistGradientBoosting mismatch score and its reference threshold.
5. To observe a controlled context change, use a separate test browser
   profile or an explicitly changed browser User-Agent in a local demo. Record
   the original and changed runs, then return to the dashboard and the model
   page. A changed User-Agent is a test stimulus, not evidence of an attacker.

Record a screenshot or export/response only after confirming the page says
which account, observation source, and model version it describes. Do not copy
cookies, passwords, raw session identifiers, or authenticator data into
research notes.

## What the outputs mean

| Output | Interpretation | Do not claim |
|---|---|---|
| Observation-source counts | Number of observations from each source available to the model/report | Number of attacks |
| Profile sample count / warm-up | How much account history the unsupervised profile has for calibration | A model's accuracy |
| IF and LOF scores/ranks | Relative anomaly signals from each detector for the current feature vector | Attack probability or proof of compromise |
| Calibrated percentile | Position relative to the model's calibration observations | A statistically validated risk probability |
| HistGradientBoosting score | Score against the benchmark's mismatch-proxy target under the saved feature contract | Probability that the current user is malicious |
| Deterministic policy decision | The separate authorization result (`ALLOW`, `STEP_UP`, `RESTRICT`, or `REVOKE`) based on policy and evidence | A decision made by the ML score |

The UI may show a decision and ML indicators next to each other; their
co-location does not mean ML caused the decision. Describe the data source,
feature contract, threshold, and target label whenever quoting a score.

## Reproduce the offline IAM-UEBA evaluation

The evaluation script uses a chronological train/calibration/holdout split.
It selects the threshold on the calibration period, leaving a later holdout
for evaluation. Its documented 95th-percentile calibration threshold targets
a 5% flag rate among unmarked calibration sessions; this is a target, **not a
guaranteed false-positive rate**.

1. Obtain the public IAM-UEBA dataset and follow its license/usage conditions.
   The project's existing dataset instructions describe the expected local
   file. Keep downloaded data private and out of Git.
2. In the repository environment, inspect the exact options:

   ```bash
   python -m research.iam_ueba_benchmark --help
   ```

3. Run with explicit input and output paths:

   ```bash
   python -m research.iam_ueba_benchmark \
     --data /path/to/your/iam-ueba-data.csv \
     --output instance/research/iam_ueba_benchmark.json
   ```

   Supply the dataset file that matches the benchmark's expected schema. The
   script writes the report and the selected estimator artifact to the
   project's local `instance/` research area; inspect the command output for
   the exact artifact location and selected model.
4. Inspect the saved report:

   ```bash
   python -m json.tool instance/research/iam_ueba_benchmark.json
   ```

   The report contains candidate results, the calibration-only selection,
   train/calibration/holdout counts and proxy-label counts, the threshold
   policy, and reproducibility information such as random seed, runtime,
   package versions, feature names, and dataset metadata.
5. If the console is already running, restart it after producing a new model
   artifact so the live scorer loads the newly selected artifact. Then check
   the **Live ML Model** page and confirm its selected-model/artifact details
   before taking screenshots.

The evaluation is reproducible only when you preserve the dataset identity,
script/repository commit, Python and scikit-learn versions, command options,
and report. The generated `instance/` data is local and should not be assumed
to exist on Render or another machine.

## A defensible research-paper experiment

Use one research question at a time; for example:

> How do per-account unsupervised anomaly ranks change under controlled
> browser-context variation, and how do those scores relate to the independent
> evidence-aware authorization decision?

For every run, record:

- run ID, timestamp, repository commit, and environment (local test only or
  hosted demo);
- model name, feature schema/version, profile sample count, warm-up status,
  calibration/reference threshold, and observation-source counts;
- the controlled condition (baseline or changed browser context), number of
  repeated observations, IF/LOF ranks, supervised proxy score when available,
  and independent deterministic policy decision;
- whether the request was actually authorized, stepped up, restricted, or
  revoked, and why the policy reported that outcome.

Use repeated baseline and controlled runs, keep their order/time window, and
report descriptive summaries (median/range and counts) unless the sample size
and evaluation design justify inferential statistics. Never relabel
unmarked IAM-UEBA sessions as confirmed benign, and never describe a model
score as accuracy, precision, recall, or attack probability unless it was
measured against appropriate held-out labels. Do not combine offline
benchmark metrics with local-browser observations as if they were one test
set.

## Current limitation and a sensible next research step

The live profile is per-account and advisory, while the shipped supervised
model is trained on a cloud-IAM mismatch proxy. That makes the system a
promising prototype, not a validated browser-session detector. Its useful
research contribution is the separation of **personalized anomaly signals**,
**evidence provenance/freshness**, and **authorization policy**, plus the
ability to inspect each output independently.

Before making claims of effectiveness, add a versioned, consented browser
session dataset with defined benign and controlled test labels, pre-registered
train/calibration/test partitions, and evaluation of false challenges,
precision/recall, and performance across users and browsers. Until that work
exists, keep ML advisory-only and present results as exploratory.
