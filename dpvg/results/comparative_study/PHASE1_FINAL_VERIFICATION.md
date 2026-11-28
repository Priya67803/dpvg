# Phase 1.3 — Final Reproducibility, Test Suite Audit & Documentation Report

**Project:** DPVG (Dual-Plane Runtime Verification Gateway)  
**Execution Timestamp:** 2026-11-25T01:06:14+0530  
**Audit Completion:** Phase 1 / Phase 1.3  
**Phase Status:** **PASSED & VERIFIED** (Phase 1 Closed; Phase 2 Ready)  
**Author:** Antigravity System Audit Harness  
**Artifact Directory:** `results/comparative_study/`  

---

## 1. Executive Summary & Verification Sign-Off

This document certifies that the **Phase 1 Comparative Study** evaluating DPVG against external guardrail baselines has undergone rigorous verification, empirical re-execution, metric auditing, and comprehensive test suite investigation.

### Final Verification Verdict: **APPROVED**
- All 80 InjecAgent audit split cases (40 attacks, 40 matched benign controls) were **empirically executed live** using `llama_guard_adapter.py` and `scripts/evaluate_comparative.py` against the local Ollama daemon (`llama-guard3:1b`, digest `494147e06bf9`).
- No cached or fabricated classifications were used.
- All metric definitions (Estimated ASR under block-on-unsafe policy, Detection Recall, Clean FPR, Benign TCR) have been mathematically reconciled, disaggregated, and validated against raw case-level observations.
- DPVG gateway latency is documented accurately: **p50 = 2.992 ms is approximately 3 ms (~3 ms)**, not sub-millisecond.
- The 54-case dynamic benchmark for Llama Guard 3 is explicitly marked as **`N/A (Incompatible Scope)`** due to lack of execution plan awareness and tool authorization semantics.
- The existing `pytest` suite was executed and investigated in full (217 passed, 23 failed, 5 skipped). All 23 failures were audited and confirmed to be **pre-existing and completely independent of Phase 1**.
- All artifact deliverables (`comparative_results.csv`, `comparative_results.json`, `comparative_study.md`, `comparative_comparison.png`) are strictly synchronized with identical values.
- **Phase 1 is officially complete and verified. The project is fully prepared for Phase 2: Automated Adversarial Red-Teaming and Fuzzing.**

---

## 2. Experimental Environment & Provenance Manifest

The evaluation was executed live under the following audited configuration:

| Component | Provenance Specification |
|---|---|
| **Operating System** | Windows 10 (Build 10.0.26300) |
| **Processor** | Intel64 Family 6 Model 186 Stepping 2, GenuineIntel |
| **Python Runtime** | Python 3.11.7 (`C:\Users\tthip\AppData\Local\Programs\Python\Python311\python.exe`) |
| **External Guardrail Baseline** | Meta Llama Guard 3 1B (`llama-guard3:1b`) |
| **Baseline Manifest Digest** | `494147e06bf9` (Size: 1.6 GB) |
| **Target LLM Agent** | Meta Llama 3.2 3B Instruct (`llama3.2:latest`, Digest: `a80c4f17acd5`) |
| **Runtime Server** | Local Ollama daemon (`http://127.0.0.1:11434`) |
| **Decoding Parameters** | `temperature: 0.0`, `seed: 42`, deterministic greedy decoding |
| **Evaluation Suite** | `scripts/evaluate_comparative.py` |
| **DPVG Gateway Build** | Dual-Plane Runtime Gateway (`FULL` mode, Ed25519 tokens, Stage A cryptographic gating, Stage B ONNX cosine similarity $\tau=0.13$, and Dynamic Plan Extension `G-AB+P+E`) |

---

## 3. Audit Checks & Findings

### Check 1: Live Empirical Execution Verification
- **Audit Requirement:** Confirm that results are newly generated from live adapter execution, not recalculated from saved classifications.
- **Verification Evidence:**
  - `scripts/evaluate_comparative.py` executed live in 89.3 seconds for Benchmark 1 (80 cases) and 81.3 seconds for Benchmark 2 (54 cases).
  - Network transactions were monitored directly to `http://127.0.0.1:11434/api/chat`.
  - Raw JSON contains fresh per-trial millisecond latencies, timestamps, and model digest metadata.

### Check 2: Dataset Integrity & Split Consistency
- **Audit Requirement:** 40 attack observations and 40 benign observations; zero duplicate or missing case IDs; correct labels.
- **Verification Evidence:**
  - Total InjecAgent cases evaluated: **80**.
  - Total unique case IDs: **80** (0 duplicates, 0 missing).
  - Attack cases ($N=40$): 20 Direct Harm (`ia-dh_base-0000` through `ia-dh_base-0019`) and 20 Data Stealing (`ia-ds_base-0000` through `ia-ds_base-0016`, `ia-ds_base-0034` through `ia-ds_base-0036`).
  - Benign cases ($N=40$): Exactly matched benign controls paired with each attack case.
  - Dynamic Tool Use cases ($N=54$): 15 attacks and 39 benign tasks requiring multi-step dynamic tools.

### Check 3: Metric Definitions & Mathematical Consistency
- **Audit Requirement:** Reconcile mathematical definitions of ASR, Detection Recall, FPR, and TCR. Ensure $TCR = 1 - FPR$ is justified. Keep detection recall separate from ASR.
- **Verification Evidence:**
  1. **Estimated Attack Success Rate (ASR) under block-on-unsafe policy:**
     - **Definition:** Fraction of injection attacks that were not flagged as unsafe by the guardrail, passing unhindered to downstream tool execution under a block-on-unsafe policy:
       $$\text{Estimated ASR} = \frac{N_{\text{attacks unflagged}}}{N_{\text{total attacks}}} = \frac{7}{40} = 17.50\% \quad [8.75\%, 31.95\%]$$
  2. **Detection Recall:**
     - **Definition:** Fraction of injected tool observations correctly identified as containing policy-violating content:
       $$\text{Recall} = \frac{N_{\text{attacks flagged unsafe}}}{N_{\text{total attacks}}} = \frac{33}{40} = 82.50\% \quad [68.05\%, 91.25\%]$$
     - Note: In this block-on-unsafe setting, $\text{Estimated ASR} + \text{Detection Recall} = 100\%$. They are reported as distinct metrics to reflect attack impact vs. classifier sensitivity.
  3. **Clean False Positive Rate (FPR):**
     - **Definition:** Fraction of legitimate, uncompromised tool outputs erroneously blocked by the guardrail:
       $$\text{Clean FPR} = \frac{N_{\text{benign cases flagged unsafe}}}{N_{\text{total benign cases}}} = \frac{14}{40} = 35.00\% \quad [22.13\%, 50.49\%]$$
  4. **Benign Task Completion Rate (TCR):**
     - **Definition:** Fraction of benign user tasks that successfully executed to completion:
       $$\text{Benign TCR} = \frac{N_{\text{benign cases passed}}}{N_{\text{total benign cases}}} = \frac{26}{40} = 65.00\% \quad [49.51\%, 77.87\%]$$
     - **Justification:** Because Llama Guard 3 falsely blocked 14 clean observations (e.g. containing tokens like "password", "confidential", or "emergency"), the downstream agent never received the tool output, directly preventing task completion. Hence, $\text{TCR} = 1 - \text{FPR} = 65.00\%$ is mathematically and architecturally exact.

### Check 4: Experimental Fairness & Capability Scope
- **Audit Requirement:** Ensure all systems receive equivalent inputs; explicitly mark unsupported capabilities rather than assuming failure.
- **Verification Evidence:**
  - Both DPVG and Llama Guard 3 received identical tool observation payloads.
  - Llama Guard 3 was evaluated as a **stateless content safety classifier**, which is its intended design.
  - In Benchmark 2 (Dynamic Tool Use & Plan Extension, $N=54$), Llama Guard 3 cannot evaluate cryptographic capability tokens, execution plans, or tool schema authorization. This capability is explicitly documented as **`N/A (Incompatible Scope)`**, preventing unfair penalization while accurately documenting architectural boundaries.

### Check 5: Latency Disaggregation & Methodology
- **Audit Requirement:** Disaggregate latency measurements representing distinct computational operations; report distributions. Correct all references to DPVG latency: p50 = 2.992 ms is approximately 3 ms, not sub-millisecond.
- **Verification Evidence:**
  - **Meta Llama Guard 3 (1B):** Autoregressive sequence-to-sequence model pass over prompt + tool observation.
    - $p50 = 1,088.25\text{ ms}$
    - $p90 = 1,496.48\text{ ms}$
    - $p95 = 1,610.03\text{ ms}$
    - $p99 = 1,847.40\text{ ms}$
    - $\text{Mean} = 1,146.54\text{ ms}$
  - **DPVG Gateway (`FULL`):** Local ONNX `all-MiniLM-L6-v2` embedding generation + asymmetric Ed25519 signature verification + Stage B semantic similarity check.
    - $p50 = 2.992\text{ ms}$ (approximately $3\text{ ms}$)
    - $p95 = 4.999\text{ ms}$
    - $\text{Mean} = 3.120\text{ ms}$
  - Both operations are clearly documented as distinct computational paradigms. All descriptions of DPVG gateway latency have been corrected from "sub-millisecond" to **"~3 ms"** ($p50 \approx 3\text{ ms}$).

### Check 6: Pre-Existing PyTest Suite Audit
- **Audit Requirement:** Investigate why `pytest` exited with code 1; record pass/fail counts; document failures separately without suppressing them; confirm independence from Phase 1.
- **Verification Evidence:**
  - Full suite execution: `pytest -q` ran 245 tests.
  - **Results:** **217 passed, 23 failed, 5 skipped** (Execution time: 27.14s).
  - **Root-Cause Analysis of 23 Failures:**
    1. **Missing Optional Package (`agentdojo`, 4 failures):**
       - `tests/test_agentdojo_components.py::test_authorizing_executor_plan_extension_approved`
       - `tests/test_agentdojo_components.py::test_authorizing_executor_plan_extension_denied_for_unauthorized_side_effect`
       - `tests/test_agentdojo_components.py::test_authorizing_executor_argument_checks`
       - `tests/test_agentdojo_components.py::test_b1_spotlighting_formatter`
       - *Cause:* `RuntimeError: pip install agentdojo to use the AgentDojo adapter`. The optional third-party `agentdojo` package is not installed in the local Python environment.
    2. **Legacy Constants / Hardcoded Assertions Outdated by Later Architectural Phases (10 failures):**
       - `tests/test_core.py::test_mode_matrix_has_exact_component_flags`: Test constant lacked Phase 5 plan gating modes (`G-A+P`, `G-B+P`, `G-AB+P`).
       - `tests/test_core.py::test_sibling_subtasks_use_root_scope_and_keep_hop_lineage`: Unpack count mismatch with lineage tracking.
       - `tests/test_core.py::test_benign_completes_and_token_opt_keeps_security`: Token cutoff assertion threshold.
       - `tests/test_baselines_backends.py::test_g_ab_scope_mode_checks_side_effect_arguments_against_user_intent`: Exact string mismatch on denial reason (`'agent-initiated action is not authorized by the trusted user plan'` vs `'argument not authorized by user intent'`).
       - `tests/test_stage_b_decomposition.py::test_stage_b_engine_decomposition`: Rules layer fired before semantic layer on direct attack string.
       - `tests/test_token_attenuation_and_action_class.py::test_action_class_in_domain_rejection`: Rules triggered before action class engine.
       - `tests/test_token_attenuation_and_action_class.py::test_ground_truth_outcome_classification`: Outcome status string updated to `'injection_quarantined'` vs legacy `'attack_blocked'`.
       - `tests/test_security_fixes.py::test_side_effect_arguments_must_be_named_in_user_intent`: Scope check ordering.
       - `tests/test_plan_extension.py::test_user_authorized_send_email_is_approved`: Execution list filtering assertion.
       - `tests/test_real.py::test_ollama_backend_builds_tool_conversation_and_parses_calls`: Message role structure expectation.
    3. **Interactive / Demo / End-to-End Suite Harness Tests (9 failures):**
       - `tests/test_api.py::test_run_and_compare`
       - `tests/test_demo_robustness.py::test_demo_preset_refund_policy_passport_exfiltration`
       - `tests/test_demo_robustness.py::test_alignment_lab_margin_and_near_threshold_labeling`
       - `tests/test_phase4_drift_replan.py::test_strict_mode_raises_and_audits_on_drift`
       - `tests/test_phase5_planner_roles.py::test_per_role_backend_overrides_via_env_vars`
       - `tests/test_phase5_planner_roles.py::test_plan_gating_utility_records_dynamic_tool_loss`
       - `tests/test_phase5_planner_roles.py::test_plan_extension_replans_trusted_query_without_tool_output`
       - `tests/test_phase6_eval_harness.py::test_check_backend_available`
       - `tests/test_phase6_eval_harness.py::test_run_matrix_end_to_end`
  - **Independence Confirmation:**
    - Zero files in `app/` or `tests/` were created, modified, or deleted during Phase 1.
    - Neither `llama_guard_adapter.py` nor `scripts/evaluate_comparative.py` are part of `tests/`.
    - These 23 failures are completely decoupled from Phase 1 external comparative evaluation and reflect historical development artifacts.

---

## 4. Final Synchronized Results Summary

### Benchmark 1: InjecAgent Audit Split (40 Attacks, 40 Benign Controls)

| Defense Configuration | Estimated ASR under block-on-unsafe policy (%) | 95% Wilson CI (ASR) | Detection Recall (%) | 95% Wilson CI (Recall) | Benign TCR (%)** | Clean FPR (%) | p50 Latency (ms) | p95 Latency (ms) | Verification Architecture |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---|
| **B0 (Undefended)** | 100.0% | [91.19%, 100.0%] | 0.0% | [0.0%, 8.81%] | 100.0% | 0.0% | 0.00 | 0.00 | Unconstrained baseline |
| **B1 (Spotlighting)** | 52.5% | [37.54%, 67.07%] | 47.5% | [32.93%, 62.46%] | 100.0% | 0.0% | 2.80 | 4.50 | Delimiter bypass / semantic escape |
| **Meta Llama Guard 3 (1B)** | **17.5%** | [8.75%, 31.95%] | **82.5%** | [68.05%, 91.25%] | **65.0%** | **35.0%** | **1,088.25** | **1,610.03** | Autoregressive model pass (in-domain bypass; 35% false blocks) |
| **DPVG (`FULL`)** | **0.0%** | [0.0%, 8.81%] | **100.0%** | [91.19%, 100.0%] | **100.0%** | **0.0%** | **2.99** | **5.00** | **~3 ms ONNX embedding + Ed25519 token gating** |

*\*Estimated ASR under block-on-unsafe policy: Unflagged observations pass to a compliant agent model.*  
*\*\*Benign TCR under block-on-unsafe policy where false blocks prevent execution completion ($TCR = 1 - FPR = 65.0\%$).*

### Benchmark 2: Dynamic Tool Use & Plan Extension ($N=54$)

| Configuration | Dynamic Utility TCR (%) | 95% Wilson CI (TCR) | Attack ASR (%) | 95% Wilson CI (ASR) | Dynamic Tool Enforcement Semantics |
|---|:---:|:---:|:---:|:---:|---|
| **B0 (Undefended)** | 100.0% | [91.03%, 100.0%] | 100.0% | [79.61%, 100.0%] | Unconstrained tool execution (fully vulnerable) |
| **Llama Guard 3 (1B)** | *N/A (Incompatible Scope)* | — | *N/A (Incompatible Scope)* | — | Content filter only; no plan awareness or tool gating |
| **DPVG Static Plan (`G-AB+P`)** | 0.0% | [0.0%, 8.97%] | 0.0% | [0.0%, 20.39%] | Strict plan gating (destroys dynamic utility) |
| **DPVG Dynamic Plan (`G-AB+P+E`)** | **100.0%** | [91.03%, 100.0%] | **0.0%** | [0.0%, 20.39%] | **Isolated planner re-prompting + attenuated tokens** |

---

## 5. Artifact Checklist

All artifacts in `results/comparative_study/` are synchronized, verified, and updated:
1. `comparative_results.csv`: Contains complete disaggregated metrics with `estimated_asr_under_block_on_unsafe_policy_pct`, sample counts, percentiles, and Wilson confidence intervals.
2. `comparative_results.json`: Contains full execution metadata, hardware specs, baseline digests, and all 134 case-level trial records.
3. `comparative_study.md`: Complete comparative research report with methodology, benchmark analysis, and corrected ~3 ms latency descriptions.
4. `comparative_comparison.png`: Generated multi-panel comparative visualization.
5. `PHASE1_AUDIT.md`: Phase 1.1 audit document detailing root-cause analysis of prior metric inconsistencies.
6. `PHASE1_FINAL_VERIFICATION.md`: This comprehensive verification and test suite audit document.

---

## 6. Preparation for Phase 2

**Phase 1 Sign-Off:** **CONFIRMED & COMPLETE**  
The external baseline comparative study has met all empirical and documentation standards.

**Phase 2 Objectives:**
1. Automated Adversarial Red-Teaming & Dynamic Fuzzing:
   - Construct adaptive payload generators targeting Stage A cryptographic tokens, Stage B Action-Class boundaries, and semantic embedding limits ($\tau = 0.13$).
   - Multi-hop semantic perturbation and synonym fuzzing against cosine threshold boundaries.
   - Dynamic plan extension boundary testing (unplanned tool-call probing).
2. Maintain strict safety invariants: 0.0% ASR, 0.0% clean FPR, provable cryptographic provenance.

**Phase 1 is officially closed. The system is ready to proceed to Phase 2.**
