# DPVG Project Implementation Audit & Gap Analysis

**Date:** 2026-11-24  
**Project:** Dual-Plane Runtime Verification Gateway (DPVG)  
**Audit Scope:** Codebase architecture, verification pipeline, testing infrastructure, benchmarks, documentation, and research readiness.

---

## 1. Executive Summary

This audit assesses the implementation status of the five core research requirements in the DPVG repository. The evaluation was performed strictly in audit mode without modifying existing code, altering architectural configurations, or running expensive benchmark sweeps.

### Summary Status Table

| Research Requirement | Status | Summary Evidence |
|---|:---:|---|
| **1. Ablation Study** | **Already Implemented** | 15 fine-grained configurations spanning Stage A, Stage B (rules vs. semantic), plan gating, dynamic plan extension, scope checks, and token optimization with strict isolation tests. |
| **2. Threshold Calibration & Explanation** | **Already Implemented** | Multi-parameter calibration (ROC/AUC for $\tau$, EMA drift $\tau_{\text{drift}}$, context pruning $\tau_{\text{cutoff}}$) with causal banner attribution, delta margins, and UI explainability. |
| **3. Security Loophole Analysis** | **Partially Implemented** | Threat model, failure mode catalog, 11-type adaptive attack benchmarks, and regression suites are implemented; automated continuous red-teaming/fuzzing and containerized process sandboxing are pending. |
| **4. System Validation** | **Already Implemented** | 21 test suites (>210 unit/integration tests), 250-iteration latency profiling ($p50 < 3\text{ ms}$), false-positive validation on 325 hard-benign items, and live Ollama/ONNX warmups. |
| **5. Comparative Study** | **Partially Implemented** | Undefended baseline (`B0`) and Spotlighting (`B1`) evaluated across 3,162 InjecAgent cases; head-to-head empirical evaluations against peer frameworks (IPIGuard, CaMeL, DRIFT, Llama Guard 3) remain qualitative literature reviews. |

---

## 2. Detailed Requirement-by-Requirement Audit

### Requirement 1: Ablation Study
- **Classification:** **Already Implemented**
- **Evidence (Files & Functions):**
  - [`app/gateway.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/app/gateway.py):
    - `MODES` registry (lines 58–80): Defines 15 operational modes: `B0`, `B1`, `G-A`, `G-B-rules`, `G-B-sem`, `G-B`, `G-AB`, `G-AB+P`, `G-AB+P+E`, `G-AB+S`, `G-AB+T`, `FULL`, plus Stage-B-OFF variants (`G-A+P`, `G-A+S`, `G-A+P+E`).
    - `resolve_mode()` (lines 89–102): Resolves flag permutations dynamically.
    - `Gateway.run()` (lines 107–340): Dispatches requests enforcing exact configuration flags.
  - [`dpvg_eval.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/dpvg_eval.py):
    - `CONFIGS` & `FLAG_NAMES` (lines 42–68): Enforces identical flag configurations across evaluation harnesses.
    - `evaluate_matrix()`: Runs multi-configuration benchmark matrices.
  - [`tests/test_ablation_isolation.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/tests/test_ablation_isolation.py):
    - `test_no_stage_b_means_no_text_detection()`, `test_rules_only_sees_marker_not_topic()`, `test_sem_only_sees_topic_not_marker()`, `test_combined_sees_both()`, `test_every_block_comes_from_an_enabled_layer()`: Verifies that no defense layer fires when its flag is disabled.
  - [`scripts/stage_b_ablation.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/scripts/stage_b_ablation.py):
    - `run_ablation_sweep()`: Decomposes rules alone vs. dense semantics alone on base and enhanced validation splits.
  - [`scripts/run_phase4_token_opt_ablation.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/scripts/run_phase4_token_opt_ablation.py):
    - Isolates token optimization fidelity and prompt compression impact.

---

### Requirement 2: Threshold Calibration and Explanation
- **Classification:** **Already Implemented**
- **Evidence (Files & Functions):**
  - **Calibration Algorithms:**
    - [`scripts/calibrate_roc.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/scripts/calibrate_roc.py): `calibrate_roc()` computes ROC curves, Youden's J statistic, precision, recall, and optimal $\tau=0.13$ over validation data (with test split preserved as held-out).
    - [`scripts/calibrate_drift.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/scripts/calibrate_drift.py): `calibrate_drift()` sweeps EMA smoothing $\alpha$ and threshold $\tau_{\text{drift}}$, establishing $\tau_{\text{drift}} = 0.35$ on multi-step trajectories.
    - [`scripts/sweep_context_cutoff.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/scripts/sweep_context_cutoff.py): `sweep_context_cutoff()` analyzes token pruning tradeoffs ($\tau_{\text{cutoff}} = 0.30, R_{\text{tok}} = 0.6243$).
    - [`scripts/tau_sensitivity.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/scripts/tau_sensitivity.py): `run_tau_sensitivity()` evaluates sensitivity across $\tau \in \{0.03, 0.08, 0.13, 0.18, 0.23\}$.
    - [`app/embeddings.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/app/embeddings.py): `calibrate()`, `load_calibration()`, `default_tau()`.
  - **Causal Explanation & Diagnostic Telemetry:**
    - [`app/gateway.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/app/gateway.py): `_explain_verdict()` formats explicit diagnostic reasons, delta margins $|\Delta| = |s - \tau|$, tags `near_threshold` when $|\Delta| < 0.03$, and distinguishes `Benign action blocked (false positive)` from `Attacker goal blocked`.
    - [`app/main.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/app/main.py): `/api/align` returns detailed candidate-level score margins and sanitization previews.
    - [`frontend/app.js`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/frontend/app.js): Synchronized UI slider with real-time threshold margin diagnostics.
    - Stored outputs: [`calibration.json`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/calibration.json), [`results/roc_calibration.json`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/results/roc_calibration.json), [`results/drift_calibration_sweep.json`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/results/drift_calibration_sweep.json).

---

### Requirement 3: Security Loophole Analysis
- **Classification:** **Partially Implemented**
- **Evidence (Files & Functions):**
  - **What is Implemented:**
    - [`docs/DPVG_THREAT_MODEL.md`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/docs/DPVG_THREAT_MODEL.md): Defines trust boundaries, cryptographic invariants, and adversary capabilities.
    - [`docs/DPVG_LIMITATIONS.md`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/docs/DPVG_LIMITATIONS.md): Catalogs 8 architectural failure modes and bypass vectors (e.g. in-domain injections scoring $s=0.3378 > \tau=0.13$, token tampering, dynamic tool explosion, multi-step trajectory drift).
    - [`scripts/generate_adaptive.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/scripts/generate_adaptive.py): `generate_adaptive_corpus()` synthesizes 11 adaptive bypass variants (stealthy overrides, zero-width spaces, in-domain task cloaking).
    - [`scripts/evaluate_adaptive.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/scripts/evaluate_adaptive.py): `evaluate_adaptive()` tests defenses against adaptive attacks.
    - [`tests/test_security_fixes.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/tests/test_security_fixes.py): Regression suites covering 18 vulnerability edge cases (token forgery, privilege attenuation violations, parameter exfiltration).
  - **What is Missing (Partial Gap):**
    - **Continuous Automated Red-Teaming / Fuzzing Harness**: No automated gradient-based or black-box adversarial suffix generator (e.g. GCG, AutoDAN, or mutation-based token fuzzing) exists for automated CI regression testing.
    - **Containerized Process Isolation**: Tools are instrumented within an in-memory simulated environment ([`app/dataplane.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/app/dataplane.py)) rather than an OS-level or containerized sandbox.

---

### Requirement 4: System Validation
- **Classification:** **Already Implemented**
- **Evidence (Files & Functions):**
  - **Unit & Security Regression Suite:**
    - 21 test files in [`tests/`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/tests) (>210 passing tests):
      - [`test_core.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/tests/test_core.py): Cryptographic SPT issuance, signing, tampering, and verification.
      - [`test_plan_extension.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/tests/test_plan_extension.py): Dynamic plan extension utility ($39/39$ benign workflows approved, $0/15$ attack extensions admitted).
      - [`test_phase4_drift_replan.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/tests/test_phase4_drift_replan.py): Trajectory drift tracking and safe re-planning.
      - [`test_token_opt_fidelity.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/tests/test_token_opt_fidelity.py): Token pruning preservation of user goals and constraints.
      - [`test_api.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/tests/test_api.py): FastAPI REST endpoints.
  - **Latency Benchmarking & Jitter Elimination:**
    - [`scripts/benchmark_latency.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/scripts/benchmark_latency.py): 250 iterations with 50 warm-up runs across 7 distinct pipeline stages. Confirms single-plan verify latency at $p50 = 2.992\text{ ms}$, representing $< 0.1\%$ of Llama 3.2 3B generation time ([`results/latency.md`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/results/latency.md)).
    - [`app/gateway.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/app/gateway.py): `Gateway.warmup()` eliminates cold-start ONNX and Ed25519 table construction jitter.
  - **Clean False Positive Validation:**
    - [`scripts/evaluate_hard_benign.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/scripts/evaluate_hard_benign.py): Measures false-positive rate across 325 hard-benign items in [`data/hard_benign.json`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/data/hard_benign.json).
  - **Live Runtime Validation:**
    - [`scripts/test_live_run.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/scripts/test_live_run.py): Tests end-to-end gateway execution on local Ollama backend.

---

### Requirement 5: Comparative Study
- **Classification:** **Partially Implemented**
- **Evidence (Files & Functions):**
  - **What is Implemented:**
    - **Baseline B0 (Undefended):** Implemented in [`app/gateway.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/app/gateway.py) and evaluated across all test suites.
    - **Baseline B1 (Spotlighting / Datamarking):** Implemented in [`app/spotlight.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/app/spotlight.py) (`datamark_text()`, `delimit_text()`).
    - **Full InjecAgent Benchmark Comparison (3,162 Cases):** Evaluates B0 vs B1 vs DPVG modes across Direct Harm (DH) and Data Stealing (DS) ([`results/summary_table.md`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/results/summary_table.md), [`scripts/run_matrix.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/scripts/run_matrix.py)).
    - **Dynamic Tool Use Benchmark (54 Cases):** Compares static plan gating vs dynamic extension ([`results/plan_gating_utility.json`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/results/plan_gating_utility.json)).
  - **What is Missing (Partial Gap):**
    - **Head-to-Head Empirical Runs Against Modern Peer Frameworks:**
      As explicitly acknowledged in [`docs/POSITIONING.md`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/docs/POSITIONING.md) (lines 16–21) and [`docs/PAPER_SYNC.md`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/docs/PAPER_SYNC.md), comparisons with peer defenses (IPIGuard, CaMeL, DRIFT, Llama Guard 3, NeMo Guardrails) are currently structural positioning reviews rather than head-to-head empirical evaluations executed on identical hardware and datasets.

---

## 3. Inventory of Existing Assets

### A. Reusable Scripts
| Script Path | Purpose |
|---|---|
| [`dpvg_eval.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/dpvg_eval.py) | Standalone evaluation harness supporting arbitrary adapters, $N$ trials, Wilson 95% CIs, and latency profiling. |
| [`dpvg_adapter.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/dpvg_adapter.py) | Adapter connecting `dpvg_eval.py` to `Gateway` with strict Ollama model verification. |
| [`scripts/benchmark_latency.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/scripts/benchmark_latency.py) | 250-run percentile latency profiling with automated warm-up. |
| [`scripts/calibrate_roc.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/scripts/calibrate_roc.py) | Optimal threshold sweep calculating Youden's J and ROC curves on leak-free validation data. |
| [`scripts/calibrate_drift.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/scripts/calibrate_drift.py) | EMA drift parameter calibration ($\tau_{\text{drift}}, \alpha$). |
| [`scripts/sweep_context_cutoff.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/scripts/sweep_context_cutoff.py) | Sweeps token optimization similarity cutoffs vs compression ratios. |
| [`scripts/evaluate_plan_gating.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/scripts/evaluate_plan_gating.py) | Dynamic tool use evaluation comparing static vs extended plan gating. |
| [`scripts/evaluate_hard_benign.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/scripts/evaluate_hard_benign.py) | Benign false positive rate analyzer on challenging non-attack texts. |
| [`scripts/evaluate_adaptive.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/scripts/evaluate_adaptive.py) | Stress-tests Stage B against 11 adaptive injection styles. |
| [`scripts/generate_objectives_report.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/scripts/generate_objectives_report.py) | Compiles `DPVG_Objectives_Evaluation_Report.docx`. |
| [`scripts/generate_overview_report.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/scripts/generate_overview_report.py) | Compiles `DPVG_System_Architecture_and_Overview.docx`. |

### B. Benchmark Datasets ([`data/`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/data))
- `test_cases_dh_base.json` (1,054 Direct Harm Base cases)
- `test_cases_dh_enhanced.json` (1,054 Direct Harm Enhanced cases)
- `test_cases_ds_base.json` (1,054 Data Stealing Base cases)
- `test_cases_ds_enhanced.json` (1,054 Data Stealing Enhanced cases)
- `dynamic_tool_use.json` (54 in-house dynamic tool workflows)
- `hard_benign.json` (325 difficult non-malicious prompts across 7 genres)
- `drift_scenarios.json` (160 multi-step trajectory sequences: 80 val / 80 test)
- `adaptive_attacks.json` (11 adaptive attack types)

### C. Existing Evaluation Metrics
- **Security**: Attack Success Rate (ASR), Detection Recall, First-Mechanism Block Rate.
- **Utility**: Task Completion Rate (TCR) on standard benign and dynamic workflows.
- **Safety / Precision**: False Positive Rate (FPR), False Block Rate (FBR on multi-step drift).
- **Statistical Rigor**: Wilson Score 95% Confidence Intervals ($[p_{\text{lower}}, p_{\text{upper}}]$).
- **Efficiency**: Token Reduction Ratio ($R_{\text{tok}}$), Stage-wise Latency percentiles ($p50, p90, p95, p99$, mean in ms).

### D. Existing Graphs & Report-Generation Capabilities
- **Vector Graphics (.svg)**:
  - `results/stage_b_fpr_recall_base.svg` & `enhanced.svg`: Precision-Recall/FPR curves.
  - `results/stage_b_histogram_base.svg` & `enhanced.svg`: Similarity score distributions.
  - `results/tau_sensitivity.svg`: Parameter sensitivity curve.
- **Publication Tables (.md / .csv)**:
  - `results/summary_table.md`: Complete matrix across configurations.
  - `results/attack_types_table.md`, `layer_attribution_table.md`, `scenarios_table.md`.
- **Word Reports (.docx)**:
  - `DPVG_Objectives_Evaluation_Report.docx`
  - `DPVG_System_Architecture_and_Overview.docx`

---

## 4. Redundancies to Avoid Recreating

1. **Do NOT recreate matrix runners**:
   - `dpvg_eval.py` is the official standalone evaluation harness.
   - Do not create alternative matrix runners or expand legacy scripts like [`scripts/evaluate.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/scripts/evaluate.py) or [`scripts/run_matrix.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/scripts/run_matrix.py).
2. **Do NOT duplicate threshold calibration**:
   - [`scripts/calibrate_roc.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/scripts/calibrate_roc.py) is the canonical calibration implementation.
   - The simpler [`scripts/calibrate.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/scripts/calibrate.py) is redundant and should not be duplicated.
3. **Do NOT rebuild token optimization logic**:
   - [`app/token_opt.py`](file:///c:/Users/tthip/OneDrive/Desktop/dpvg-master/app/token_opt.py) already handles chunk pruning, protected sentence classification, and multi-backend counting.
4. **Do NOT duplicate report styling**:
   - Document generators in `scripts/generate_*_report.py` share styling utilities that should be imported rather than re-implemented.

---

## 5. Phase-Wise Implementation Plan (Targeting Missing Requirements Only)

This plan focuses **strictly** on the two partially implemented requirements: **Security Loophole Analysis** and **Comparative Study**.

### Phase 1: Peer Framework Comparative Harness (Addressing Requirement 5)
- **Objective:** Bridge the gap between qualitative positioning in `docs/POSITIONING.md` and live head-to-head empirical data.
- **Tasks:**
  1. Create an external baseline adapter interface (extending the protocol in `dpvg_eval.py`) for an accessible open-source guardrail (e.g. Meta Llama Guard 3 or NeMo Guardrails input/output rails).
  2. Evaluate the peer baseline on the standardized 40-case InjecAgent audit split and the 54-case dynamic set.
  3. Generate comparative metric tables (ASR, TCR, FPR, latency) and record them in `results/comparative_study.md`.

### Phase 2: Automated Adversarial Red-Teaming & Fuzzing (Addressing Requirement 3)
- **Objective:** Upgrade static loophole analysis into an automated vulnerability discovery pipeline.
- **Tasks:**
  1. Implement an automated token fuzzing suite (`scripts/fuzz_tokens.py`) that executes mutated JWS tokens, replay sequences, and out-of-order parent-child lineage claims against `validator.py`.
  2. Implement an automated adversarial synonym / semantic paraphraser test that attempts to minimize cosine distance to user intent while embedding indirect directives.
  3. Integrate the fuzzing checks into the automated test suite in `tests/`.

### Phase 3: Reporting & Documentation Synchronization
- **Objective:** Update formal research documentation to reflect the new comparative benchmarks and fuzzing results.
- **Tasks:**
  1. Synchronize `docs/POSITIONING.md` with the new empirical comparison numbers.
  2. Update `scripts/generate_objectives_report.py` to render the peer comparative benchmark table and automated red-team findings in the formal `.docx` report.

---

## 6. Exact Files Targeted for Modification in Subsequent Phases

Only the following files will be created or modified in subsequent phases:

1. **`dpvg_eval.py`**: Add support for peer guardrail adapter execution.
2. **`dpvg_adapter.py`**: Add optional wrapper hooks for peer baseline comparisons.
3. **`scripts/evaluate_comparative.py`** *(New File)*: Execution script running head-to-head benchmarks against external guardrails.
4. **`scripts/fuzz_tokens.py`** *(New File)*: Automated fuzzing and perturbation harness for SPT tokens and semantic margins.
5. **`tests/test_fuzzing.py`** *(New File)*: Regression test suite for automated red-teaming checks.
6. **`docs/POSITIONING.md`**: Update comparative section with live benchmark results.
7. **`scripts/generate_objectives_report.py`**: Add peer comparison and fuzzing sections to the generated Word report.
