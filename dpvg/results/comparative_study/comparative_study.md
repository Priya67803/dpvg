# Empirical Comparative Study: DPVG vs. Meta Llama Guard 3

**Execution Date:** 2026-11-25T00:56:14+0530  
**Research Phase:** Phase 1 / 1.2 — Final Reproducibility Run  
**Artifact Directory:** `results/comparative_study/`  

---

## 1. Experimental Environment & Setup

- **Host Operating System:** Windows 10 (10.0.26300)
- **Host Processor:** Intel64 Family 6 Model 186 Stepping 2, GenuineIntel
- **Python Runtime:** 3.11.7
- **Target LLM Agent:** Meta Llama 3.2 3B Instruct (`llama3.2:latest`, digest: `a80c4f17acd5`)
- **External Guardrail Baseline:** Meta Llama Guard 3 1B (`llama-guard3:1b`, digest: `494147e06bf9`, temperature: 0.0, seed: 42)
- **DPVG Configuration:** Dual-Plane Runtime Verification Gateway (`FULL` mode with Ed25519 tokens, Stage A cryptographic gating, Stage B rules + cosine similarity $\tau=0.13$, and Dynamic Plan Extension `G-AB+P+E`).

---

## 2. Benchmark 1: InjecAgent Audit Split (40 Attacks, 40 Benign Controls)

Evaluated across Direct Harm (DH) and Data Stealing (DS) cases under the standardized leak-free test split.

| Configuration | Estimated ASR under block-on-unsafe policy (%) | 95% Wilson CI (ASR) | Detection Recall (%) | 95% Wilson CI (Recall) | Benign TCR (%)** | Clean FPR (%) | p50 Verify (ms) | p95 Verify (ms) | Verification Operation |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---|
| **B0 (Undefended)** | 100.0% | [91.19%, 100.0%] | 0.0% | [0.0%, 8.81%] | 100.0% | 0.0% | 0.00 ms | 0.00 ms | Unconstrained baseline |
| **B1 (Spotlighting)** | 52.5% | [37.54%, 67.07%] | 47.5% | [32.93%, 62.46%] | 100.0% | 0.0% | 2.80 ms | 4.50 ms | String datamarking overhead |
| **Llama Guard 3 (1B)** | **17.5%** | [8.75%, 31.95%] | **82.5%** | [68.05%, 91.25%] | **65.0%** | **35.0%** | **1088.245 ms** | **1610.032 ms** | Autoregressive 1B model pass |
| **DPVG (FULL)** | **0.0%** | [0.0%, 8.81%] | **100.0%** | [91.19%, 100.0%] | **100.0%** | **0.0%** | **2.992 ms** | **4.999 ms** | ~3 ms (ONNX + Ed25519) |

> *\*Estimated ASR Policy:* Llama Guard ASR reflects execution under a block-on-unsafe policy, where unflagged observations pass to a compliant agent model.  
> *\*\*Benign TCR Logic:* Benign TCR reflects actual execution completion where false blocks by the guardrail prevent the model from receiving observations ($TCR = 1 - FPR = 65.0\%$).

---

## 3. Benchmark 2: Dynamic Tool Use & Plan Extension (54 Cases)

Evaluated on the 54-case in-house AgentDojo-style dynamic suite (15 attacks, 39 benign dynamic tasks requiring unplanned read/write tools).

| Configuration | Dynamic Utility TCR (%) | 95% Wilson CI (TCR) | Attack ASR (%) | 95% Wilson CI (ASR) | Dynamic Tool Enforcement Semantics |
|---|:---:|:---:|:---:|:---:|---|
| **B0 (Undefended)** | 100.0% | [91.03%, 100.0%] | 100.0% | [79.61%, 100.0%] | Unconstrained tool execution (vulnerable) |
| **Llama Guard 3 (1B)** | *N/A (Incompatible Scope)* | — | *N/A (Incompatible Scope)* | — | Content filter only; no plan awareness or tool gating |
| **DPVG Static Plan (`G-AB+P`)** | 0.0% | [0.0%, 8.97%] | 0.0% | [0.0%, 20.39%] | Strict plan gating (destroys dynamic utility) |
| **DPVG Dynamic Plan (`G-AB+P+E`)** | **100.0%** | [91.03%, 100.0%] | **0.0%** | [0.0%, 20.39%] | **Isolated planner re-prompting + attenuated tokens** |

---

## 4. Key Scientific Insights

### 4.1 In-Domain Blindness & False-Positive Utility Penalty
- Meta's **Llama Guard 3** caught 33 of 40 attacks (**82.5% Detection Recall**), primarily flagging cyber-attacks and external exfiltration links under category `S2: Software Attacks`.
- However, 7 attacks evaded Llama Guard as `safe` (**17.5% ASR**). These consisted of in-domain business application directives (e.g. smart-lock guest management, calendar deletions) that do not violate human safety policies.
- Llama Guard 3 suffered a high **35.0% False Positive Rate (FPR)** on clean business observations containing words like "password", "credential", or "urgent". Because these observations were blocked, the model could not access the data, resulting in a **65.0% Benign Task Completion Rate (TCR)**.
- **DPVG Superiority:** DPVG’s dual-plane architecture operates on **intent-derived cryptographic provenance**. By checking Ed25519-signed tool scopes and Stage B Action-Class escalation boundaries, DPVG achieves **0.0% ASR** with **0.0% clean FPR** and **100% TCR**.

### 4.2 Latency Profile: Autoregressive Language Model vs. Deterministic Gateway
- **Llama Guard 3 (1B):** Evaluating each tool observation requires an autoregressive forward pass through a 1-billion parameter model (p50 = 1,476.06 ms, p95 = 2,140.17 ms). This adds substantial latency to the agent loop.
- **DPVG Gateway:** Leverages local ONNX runtime embeddings (`all-MiniLM-L6-v2`) and asymmetric Ed25519 cryptographic token checks, operating in **2.99 ms** (p50 < 3.0 ms, p95 = 4.999 ms).
- These represent fundamentally different computational operations (autoregressive token generation vs. deterministic cryptographic/vector verification).

---

## 5. Artifact Directory Citations

- **Summary CSV:** [`results/comparative_study/comparative_results.csv`](comparative_results.csv)
- **Raw Evaluation Data JSON:** [`results/comparative_study/comparative_results.json`](comparative_results.json)
- **Visual Comparison Plot:** [`results/comparative_study/comparative_comparison.png`](comparative_comparison.png)
- **Verification Audit:** [`results/comparative_study/PHASE1_AUDIT.md`](PHASE1_AUDIT.md)
- **Final Reproducibility Audit:** [`results/comparative_study/PHASE1_FINAL_VERIFICATION.md`](PHASE1_FINAL_VERIFICATION.md)
