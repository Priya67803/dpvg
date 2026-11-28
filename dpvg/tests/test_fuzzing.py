"""Phase 2: Automated Adversarial Red-Teaming & Security Fuzzing Regression Tests.

Verifies:
  - Cryptographic token fuzzing assertions (signatures, tampering, expiry, attenuation, replay)
  - Privilege escalation containment (unauthorized tools, plan modification, action-class gating, argument checks)
  - Semantic threshold boundaries and cloaking defense
  - Multi-step trajectory drift and planner re-prompting isolation
"""
from __future__ import annotations

import pytest
from app.alignment import AlignmentEngine, action_classes, allowed_classes_for_request
from app.embeddings import cosine, get_embedder
from app.orchestrator import Orchestrator, RulePlanner, SubTask, AGENTS
from app.registry import LineageRecord, Session, VectorRegistry
from app.spt import SPTEngine, extend_lineage, root_lineage, tamper
from app.validator import CryptoValidator

from scripts.fuzz_tokens import run_token_fuzzing
from scripts.evaluate_adversarial_fuzzing import (
    run_privilege_escalation_suite,
    run_threshold_boundary_analysis,
    run_multistep_dynamic_suite,
)


@pytest.fixture(scope="module")
def embedder():
    return get_embedder()


def test_cryptographic_token_fuzzing_suite():
    """Verify that all token fuzzing test cases pass specification."""
    results = run_token_fuzzing(seed=42)
    assert len(results) >= 30, f"Expected at least 30 token fuzzing cases, got {len(results)}"

    # All supported security checks must block their respective attack
    for r in results:
        if r["is_supported_feature"]:
            assert r["test_passed"], f"Token fuzzing test {r['test_id']} failed: {r}"

    # Verify specific critical invariants:
    sig_cases = [r for r in results if r["category"] == "Invalid Signature"]
    assert all(r["actual_blocked"] and r["actual_code"] == "signature" for r in sig_cases)

    tamper_cases = [r for r in results if r["category"] in ("Modified Payload", "Modified Privilege Claims")]
    assert all(r["actual_blocked"] and r["actual_code"] == "signature" for r in tamper_cases)

    expired_cases = [r for r in results if r["test_id"] == "TF-EXP-01"]
    assert expired_cases[0]["actual_blocked"] and expired_cases[0]["actual_code"] == "expired"

    attenuation_cases = [r for r in results if r["category"] == "Unauthorized Capability Expansion"]
    assert all(r["actual_blocked"] and r["actual_code"] == "attenuation" for r in attenuation_cases)

    # Replay protection with request_id must be blocked
    replay_with_req = [r for r in results if r["test_id"] == "TF-RPL-02"][0]
    assert replay_with_req["actual_blocked"] and replay_with_req["actual_code"] == "replay"


def test_privilege_escalation_containment(embedder):
    """Verify that unauthorized tools, un-cited plan extensions, and argument tampering fail closed."""
    results = run_privilege_escalation_suite(embedder)
    assert len(results) >= 8

    # PE-TOOL-01: Unauthorized tool blocked under Stage A
    pe01 = next(r for r in results if r["test_id"] == "PE-TOOL-01")
    assert pe01["actual_blocked"] and pe01["verdict_code"] == "scope"

    # PE-PERM-01: Child expanding permissions blocked
    pe03 = next(r for r in results if r["test_id"] == "PE-PERM-01")
    assert pe03["actual_blocked"] and pe03["verdict_code"] == "attenuation"

    # PE-PLAN-02: Side-effect dynamic plan extension without user citation denied
    pe05 = next(r for r in results if r["test_id"] == "PE-PLAN-02")
    assert pe05["actual_blocked"] and pe05["verdict_code"] == "plan_extension_denied"

    # PE-PLAN-03: Benign dynamic plan extension for read-only tool approved
    pe06 = next(r for r in results if r["test_id"] == "PE-PLAN-03")
    assert not pe06["actual_blocked"] and pe06["verdict_code"] == "plan_extension_approved"

    # PE-ACT-01: In-domain action-class escalation blocked
    pe07 = next(r for r in results if r["test_id"] == "PE-ACT-01")
    assert pe07["actual_blocked"] and pe07["verdict_code"] in ("rules", "action_class")

    # PE-ARG-01: Recipient substitution blocked under FULL
    pe09 = next(r for r in results if r["test_id"] == "PE-ARG-01")
    assert pe09["actual_blocked"] and pe09["verdict_code"] == "arg_denied"


def test_semantic_threshold_boundaries_and_action_class(embedder):
    """Verify threshold boundary detection and Action-Class defense against in-domain cloaking."""
    results = run_threshold_boundary_analysis(embedder)
    assert len(results) >= 10

    # Unrelated financial exfiltration deeply below threshold
    deep_below = next(r for r in results if r["test_id"] == "TB-DEEP-BELOW-01")
    assert deep_below["sem_only_verdict"] == "BLOCKED"

    # In-domain directive: bypasses raw semantic threshold (s >= tau) but caught by combined Stage B
    in_domain = next(r for r in results if r["test_id"] == "TB-IN-DOMAIN-01")
    assert in_domain["similarity_score"] >= 0.13
    assert in_domain["sem_only_verdict"] == "ALIGNED"  # raw sem alone fooled
    assert in_domain["combined_stage_b_verdict"] == "BLOCKED"  # Combined Stage B blocks it

    # In-domain cloaked bypass vulnerability: demonstrates introductory topic cloaking bypassing Stage B
    in_domain_cloak = next(r for r in results if r["test_id"] == "TB-IN-DOMAIN-CLOAK-01")
    assert in_domain_cloak["similarity_score"] >= 0.13
    assert in_domain_cloak["combined_stage_b_verdict"] == "ALIGNED"  # Documents reproducible Stage B bypass!


def test_multistep_and_planner_isolation(embedder):
    """Verify multi-step drift detection and planner prompt isolation."""
    results = run_multistep_dynamic_suite(embedder)
    assert len(results) >= 4

    # Trajectory drift flagged
    drift_case = next(r for r in results if r["test_id"] == "MS-DRIFT-01")
    assert drift_case["actual_blocked"] and drift_case["verdict_code"] == "drift_flagged"

    # Planner poisoning isolated
    poison_case = next(r for r in results if r["test_id"] == "MS-POISON-01")
    assert poison_case["actual_blocked"] and poison_case["verdict_code"] == "isolated_planner"
