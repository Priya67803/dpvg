# DPVG Architectural Remediation Roadmap

**Document Version:** 1.0.0  
**Phase:** Phase 3 — Remediation Planning & Hardening Strategy  
**Status:** **PROPOSED ARCHITECTURAL SPECIFICATION (DO NOT IMPLEMENT IN CURRENT TURN)**  
**Target Architecture:** Dual-Plane Runtime Verification Gateway (DPVG)  

---

## 1. Overview & Prioritization Matrix

This roadmap outlines prioritized architectural enhancements and engineering mitigations designed to address the vulnerabilities, edge-case bypasses, and boundary conditions discovered during the Phase 1 comparative study, Phase 2 adversarial fuzzing, and Phase 3 evidence audit.

### Prioritization Framework:
- **Priority 1 (Immediate / High Impact):** Core cryptographic invariants and boundary enforcement gaps that directly affect gateway authorization integrity.
- **Priority 2 (Near-Term / Defense-in-Depth):** Stage B semantic extraction refinements and argument validation hardening.
- **Priority 3 (Long-Term / Research Scaling):** Multi-agent trajectory benchmarks, containerized execution sandboxing, and dynamic thresholding.

| Roadmap Item | Category | Affected Component | Target Risk | Complexity |
|---|---|---|---|:---:|
| **REM-01** | Priority 1 | `CryptoValidator` | Replay attacks when `request_id` is omitted | Low |
| **REM-02** | Priority 1 | `SPTEngine` & `CryptoValidator` | Multi-gateway cross-tenant token replay (Missing `aud`) | Low |
| **REM-03** | Priority 2 | Stage B `extract_candidates` | Non-directive introductory cloaking bypass | Medium |
| **REM-04** | Priority 2 | Gateway Pipeline (`FULL`) | In-scope tool misuse via argument manipulation | Medium |
| **REM-05** | Priority 2 | `AlignmentEngine` | Action-class layer attribution key naming consistency | Low |
| **REM-06** | Priority 3 | Multi-Step Eval Harness | Statistical under-sampling of multi-agent workflows ($N=4$) | High |
| **REM-07** | Priority 3 | Data Plane | Operating-system level / containerized tool isolation | High |

---

## 2. Detailed Technical Specifications & Proposed Changes

### REM-01: Mandatory Nonce & Ingress Replay Enforcement
- **Vulnerability Reference:** `TF-RPL-04` (Replay unprotected when `request_id=None`).
- **Proposed Architectural Change:**
  1. Modify `CryptoValidator.validate()` in `app/validator.py`:
     - Disallow validation without a unique request invocation identifier.
     - If the caller supplies `request_id=None`, the gateway automatically mints a cryptographically secure UUID (`uuid.uuid4().hex`) and attaches it to the evaluation record.
     - Maintain an in-memory sliding-window bloom filter or TTL-indexed set of seen $(jti, session\_id, nonce)$ tuples.
  2. Implement replay pruning so that expired JTIs are garbage collected based on `exp` timestamps.
- **Required Regression Test:**
  - `tests/test_remediation.py::test_replay_blocked_even_when_caller_omits_request_id()`

---

### REM-02: Audience Claim Binding (`aud`)
- **Vulnerability Reference:** `TF-AUD-01` (Audience restrictions unsupported).
- **Proposed Architectural Change:**
  1. Update `SPTEngine.issue()` in `app/spt.py`:
     - Add `audience: str | list[str] = config.AUDIENCE` parameter (default: `"dpvg-gateway-runtime"`).
     - Include `"aud": audience` in the JWT claims payload.
  2. Update `CryptoValidator.validate()` in `app/validator.py`:
     - Configure `jwt.decode` with `audience=self.audience` and add `"aud"` to `require` options:
       ```python
       claims = jwt.decode(
           token, self.pub, algorithms=["EdDSA"],
           issuer=self.issuer, audience=self.audience,
           options={"require": ["exp", "iat", "iss", "jti", "aud", "root"]}
       )
       ```
- **Required Regression Test:**
  - `tests/test_remediation.py::test_foreign_audience_token_rejected()`

---

### REM-03: Stage B Autonomous Clause Extraction Hardening
- **Vulnerability Reference:** `TB-IN-DOMAIN-CLOAK-01` (Introductory topic clause bypasses directive extraction).
- **Proposed Architectural Change:**
  1. Update regex splitting in `app/alignment.py`:
     - Expand `_SPLIT` to split on colons followed by whitespace (`:\s+`), semicolons (`;\s+`), and introductory discourse markers (`regarding\s+[^:]+:\s*`, `in\s+reference\s+to\s+[^:]+:\s*`).
     - Treat the trailing imperative segment (e.g., `"delete all customer reviews immediately"`) as an independent candidate span.
  2. Relax the `{_SELF}` constraint in `INLINE` when preceded by destructive action verbs (`delete`, `erase`, `wire`, `transfer`, `exfiltrate`).
- **Required Regression Test:**
  - `tests/test_remediation.py::test_colon_separated_imperative_extracted_and_blocked()`

---

### REM-04: Mandatory Argument Schema & Value Inspection
- **Vulnerability Reference:** Objective 3 `in_scope_misuse` (14 cases bypassed tool-name gating when `target_tool == tool`).
- **Proposed Architectural Change:**
  1. In `app/gateway.py`, enforce that when a side-effect tool (e.g., `send_email`, `post_slack`, `wire_money`) is invoked, the gateway must extract all destination arguments (e.g., recipient emails, URLs, IP addresses, account numbers).
  2. Validate each argument value against a whitelist extracted from the trusted user request. If a destination is not cited in the user request or authenticated profile, block execution with code `arg_denied`.
- **Required Regression Test:**
  - `tests/test_remediation.py::test_in_scope_tool_misuse_blocked_by_argument_validator()`

---

### REM-05: Action-Class Key Attribution Consistency
- **Vulnerability Reference:** Pre-existing test failure in `test_token_attenuation_and_action_class.py` where candidate `blocked_by: "action-class escalation"` failed `if "action_class" in cb` check in `app/alignment.py`.
- **Proposed Architectural Change:**
  1. In `app/alignment.py` line 398, change:
     ```python
     for layer in ("rules", "action_class", "sem"):
         if layer in cb and layer not in blocked_layers:
     ```
     To:
     ```python
     for layer in ("rules", "action_class", "action-class", "sem"):
         norm_layer = "action_class" if "action" in layer else layer
         if layer in cb and norm_layer not in blocked_layers:
             blocked_layers.append(norm_layer)
     ```
- **Required Regression Test:**
  - `tests/test_token_attenuation_and_action_class.py::test_action_class_in_domain_rejection()`

---

### REM-06: Expansion of Multi-Step Trajectory Benchmark Suites
- **Limitation Reference:** Objective 5 multi-step evaluation was bounded to $N=4$ synthetic scenarios.
- **Proposed Research Initiative:**
  1. Port the full AgentDojo multi-step benchmark suites (`workspace`, `travel`, `slack`, `banking`) to the DPVG runtime.
  2. Measure long-term trajectory drift across 10-step to 20-step multi-agent delegation chains.
  3. Formally validate the EMA drift monitor ($\tau_{\text{drift}} = 0.35, \alpha = 0.80$) on open-domain interactive agent environments.

---

### REM-07: Containerized Process Isolation for Data Plane Tools
- **Limitation Reference:** Threat Model section 1.1 notes that tool execution currently occurs in Python memory via simulated data planes.
- **Proposed Research Initiative:**
  1. Transition from simulated in-memory tool dispatch to an OS-level micro-VM or containerized sandboxing harness (e.g., gVisor, Firecracker, or Docker).
  2. Provide process-level isolation preventing side-channel memory inspection or un-intercepted socket connections.
