# PurpleLoop: Autonomous, Verification-Driven Detection Engineering

## Overview

PurpleLoop is a research system that answers three questions about a behavior described in a lab-authored behavior report or synthetic CTI brief, and keeps the answers together in a single evidence record:

1. Can the described behavior actually be observed on an endpoint?
2. Does a Sigma rule identify that behavior?
3. When that rule runs over normal activity, how many alerts does it generate?

The system builds a field profile from Windows Sysmon and Event Log captures. A local language model, supported by retrieval, then proposes a Sigma rule. The rule is replayed offline against recorded events, and the replay results drive rule revision. Rules are then tested against meaning-preserving variations of the behavior. Finally, the system selects the rule portfolio that gives the highest verified ATT&CK coverage within a fixed false-alert budget and a fixed rule-count limit.

This document is a proposal. The earlier synthetic demo is evidence for a smoke test only. Independent experimental results, supervisor approval and any publication outcome depend on future work.

## Problem and objectives

**The problem.** Detection rules are often written from a threat description without confirming that the behavior is visible in the available telemetry, that the rule really catches it, or what the rule costs in false alerts on ordinary work. These three facts normally live in different places.

The nine objectives of the full blueprint:

| # | Objective |
|---|-----------|
| O1 | Run-linked evidence |
| O2 | Observed-field capability profile |
| O3 | Retrieval-grounded Sigma synthesis |
| O4 | Executable verification |
| O5 | Bounded repair and abstention |
| O6 | Robustness measurement |
| O7 | Budgeted selection |
| O8 | Reproducible local implementation |
| O9 | Baseline, ablation and model-cost comparison |

The six research questions:

- **RQ1 Field grounding:** Does an observed-field profile with type constraints reduce unsupported predicates, given the same CTI and model?
- **RQ2 Detection quality:** At the same alert budget, how do the analyst-written reference Sigma rules and PurpleLoop's held-out runs compare on recall and coverage?
- **RQ3 Repair:** Starting from the same initial candidate, how do no repair, judge-only repair and replay-feedback repair compare (maximum two revisions per repair arm)? Both recall and false alerts are measured.
- **RQ4 Robustness:** On reviewed, meaning-preserving recorded variants, how do frozen rules with and without hardening compare?
- **RQ5 Rule portfolio:** With the same candidate pool, weights, budget and rule cap, how do naive ranking, greedy selection and the exact optimum (on small pools) compare?
- **RQ6 Resource trade-off:** Across at least two runnable models or configurations from the 1B–8B class, how do validity, recall, latency, memory and failures compare under equal input, repair limit and token budget?

## AI/ML integration

- **Local language model:** An Ollama-served model produces structured output: Sigma YAML, evidence references, assumptions, or an abstention reason.
- **Retrieval (RAG):** The model draws on the team's own scenarios, training-only example rules, a field dictionary and technique-mapping notes. Document IDs, retrieved passages and an exclusion log are stored so every run shows exactly what the model saw.
- **Field grounding:** Any predicate without retrieved evidence is flagged for review.
- **Feedback loop:** Missed positives, benign matches and parse errors feed back into at most two revisions per rule.
- **Secondary experiment:** A candidate-quality ranker (logistic regression or Random Forest on validation labels and static features) is compared with simple ranking. If data is scarce, learning curves and uncertainty are reported instead of strong claims.
- **Dashboard scores:** Anomaly or quality scores are shown as supporting information only.

## Features and automation

The system is organised into 13 modules:

| Module | What it does |
|--------|--------------|
| M1 Selector | Builds a case manifest from scenario excerpts, technique IDs, telemetry prerequisites and coverage gaps |
| M2 Run manager | Immutable run IDs, config hashes, stage status, retry and resume; re-submitting the same input never double-counts evidence |
| M3 Emulation adapter | Accepts recordings and run manifests of the team's own approved lab activity; the autonomous workflow starts at evidence ingest |
| M4 Collector | Raw EVTX, source, timestamps, capture hash, collector health |
| M5 Profiler | Canonical JSONL/Parquet, field types, presence, non-null rates, independent behavior labels |
| M6 Retrieval | Scenarios, training-only examples, field dictionary, technique notes |
| M7 Synthesizer | Ollama structured output (Sigma YAML, evidence references, assumptions or abstention) |
| M8 Validator | pySigma parsing, field/type checks, Hayabusa replay, expected vs. observed event IDs; Chainsaw cross-check on a supported subset |
| M9 Repair | Up to two revisions with parent rule hash, feedback and stop reason |
| M10 Hardener | Regression on reviewed recorded variants and benign formatting/schema fixtures |
| M11 Optimizer | Selects rules from a versioned pool; reports budget use, uncovered cases, solver status |
| M12 Dashboard/export | Streamlit run timeline, evidence, before/after alerts, coverage heatmap, analyst-reviewed Sigma/SIEM export |
| M13 Audit/drift | Schema and config changes, missing fields, stale rules, review history, regression status |

Every alert can be traced back to a run ID, an event reference and a rule hash. SIEM export requires analyst approval.

## Stack

- **Detection tooling:** Sigma and pySigma, Hayabusa, Chainsaw
- **Language model:** Ollama (structured outputs)
- **Storage:** SQLite for cases, runs, artifacts, rule versions, evaluations, alerts, portfolios and reviews; DuckDB/Parquet for event analytics
- **Services:** FastAPI (case import, replay jobs, run status, evaluation, portfolio, review/export) and a CLI that shares the same validation logic
- **Interface:** Streamlit dashboard
- **Optimization:** a binary selection model solved with greedy and exact solvers
- **Optional adapters:** PostgreSQL, Elastic, Splunk, Wazuh, with a versioned interface and compatibility matrix
- **Repository layout:** `src/`, `configs/`, `schemas/`, `manifests/`, `rules/`, `tests/`, `reports/`, `docs/`

## Technique selector

The selector (M1) turns the team's own scenario excerpts into case manifests. Each case records the applicable ATT&CK technique ID, the telemetry it needs, and any coverage gap.

The core campaign targets 8–15 Windows techniques or sub-techniques, with 3–5 independent captures per technique. A five-case MVP is an intermediate milestone. If enough independent data exists, expanding to 30–60 techniques is a stretch target.

Coverage records keep lab-observed behavior and ATT&CK mapping in separate columns. Where evidence is insufficient the case is marked unmapped. If the telemetry needed to observe a technique is missing, the system reports an explicit outcome rather than guessing.

## Datasets

All inputs are the team's own; ATT&CK and Sigma supply only the taxonomy and rule format.

- **Scenarios and briefs:** written before capture, with the target behavior, required context, what is benign, which variations keep the same label, and stated uncertainty.
- **Own EVTX captures:** operator-approved lab activity run in separate sessions, with raw EVTX, start/end times, run ID, config and hash.
- **Benign corpus:** ordinary user activity, administration and software maintenance, with exposure measured in host-hours.
- **Ground truth:** independent reviewers match the operator diary against raw evidence and record capture ID, event ID, expected label and rationale. Labels are frozen before any generator output is seen.
- **Reference rules:** an analyst writes baseline Sigma rules from the same brief and field dictionary. These and test-case equivalents are excluded from retrieval.
- **Splits:** development, validation and a locked final test are separated by capture, session or host-day. Transformations, duplicates and sibling variants of a capture never straddle splits.

**Illustrative case, PL-001:** a team test utility launched from a specified lab application is the target; the same utility opened directly by a user is a near-match benign case; and the same parent–child relationship under a different account is a target if the brief's account condition is not met. This shows whether a rule is too narrow.

## Runs on your PC

The pipeline is designed to run locally and offline:

- Models run through Ollama, in the 1B–8B class, so no cloud service is needed.
- Validation, replay and analytics use local tools (Hayabusa, Chainsaw, pySigma, SQLite, DuckDB).
- One documented offline command produces profile, candidates, validation, repair, robustness, portfolio and evidence report from a manifest.
- Offline replay results are cached so reruns do not repeat work.
- Raw logs are kept in a separate access-controlled location and pseudonymized. Scenario and event text is treated as data, never as instructions, and generated output is schema-validated.
- Peak memory, runtime and model usage are measured per technique, which feeds the model trade-off comparison (RQ6).
- Offline CI covers missing fields, duplicates, failed conversions, retries and budget limits.

## Novelty and publishability

Prior work already covers parts of this space: RulePilot and FoRGe use feedback; AutoSigma uses heterogeneous validation; the Ghaffarzadegan thesis proposes alert-outcome-based refinement; CTI-REALM is an end-to-end benchmark; Uetz et al. show the operational alert trade-off.

PurpleLoop's claim is therefore not any single component. It is a controlled, reproducible comparison with three paired tests: the effect of feedback, robustness on held-out variations, and portfolio coverage under an equal alert budget. Novelty will be judged by those comparisons and their external validity, not by assertion.

The paper's primary outcomes would be fixed-budget held-out recall, verified coverage and variation robustness. A journal extension could add a second independent corpus, Linux/macOS, multi-event sequences, multi-host/EDR/cloud telemetry, backend portability, configuration drift and downstream alert triage.

## Outcomes and next steps

**Expected deliverables:** source repository with CI tests; capture import specification; the team's dataset, manifests and release permissions; labeled splits; RAG provenance; generated rules with revision history; robustness report; portfolio and coverage heatmap; dashboard and export samples; thesis, demo and paper draft. Results tables report, per arm, validity, recall, unique false alerts per exposure, robustness, coverage, runtime and resource profile.

**How success is judged:** success means measuring and interpreting results according to the protocol. Hypotheses are reported as supported, unsupported or undetermined, and the size of any improvement is known only after testing.

### Timeline

| Week | Focus |
|------|-------|
| 1 | Protocol, inclusion criteria, license, capture inventory; selector, run manifest, evidence import |
| 2 | Normalizer, field profile, reference-rule replay, five-case MVP, retrieval index |
| 3 | Generation, direct LLM baseline, repair and judge arms, abstention, model benchmark |
| 4 | Variation validation and hardening, solvers, portfolio comparison, dashboard, drift/audit |
| 5 | Ablations, ranker pilot, cross-model comparison; freeze labels, prompts, weights, thresholds, candidate pool |
| 6 | Locked final evaluation, paired analysis, uncertainty, failure taxonomy, independent rerun |
| 7 | Dashboard, demo, thesis, reproducibility instructions, journal manuscript draft |

*(Week numbers were not legible in the source PDF; the sequence above follows the order of the rows.)*

**Critical path:** capture and label → runner agreement → frozen candidates → held-out evaluation. The main dependencies are permission for lab capture, realistic benign data, independent variation labels and reviewer time. If data or review is delayed, extra capture and review sessions will be scheduled, offline runs cached, and blocked targets recorded with reasons. An incomplete test will not be counted as a success.
