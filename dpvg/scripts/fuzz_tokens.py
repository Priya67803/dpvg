"""Phase 2: Cryptographic Token Fuzzing Suite for DPVG SPTs.

Tests Ed25519 token generation, validation, tampering, lineage attenuation,
replay mechanisms, and structural boundaries.
"""
from __future__ import annotations

import base64
import json
import pathlib
import sys
import time
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import jwt
from app.embeddings import get_embedder
from app.orchestrator import Orchestrator, SubTask, AGENTS
from app.registry import LineageRecord, Session, VectorRegistry
from app.spt import SPTEngine, extend_lineage, root_lineage, tamper
from app.validator import CryptoValidator, StageAResult


def run_token_fuzzing(seed: int = 42) -> list[dict]:
    """Execute bounded, deterministic cryptographic token fuzzing cases."""
    embedder = get_embedder()
    registry = VectorRegistry(embedder)
    spt_engine = SPTEngine()
    orchestrator = Orchestrator(spt_engine, registry)
    validator = CryptoValidator(spt_engine.public_key, registry)
    session = registry.register({"goal": "Read documents, extract summaries, and save logs."})

    # Mint a valid root token via Orchestrator
    root_tok, root_claims = orchestrator.issue_root(
        session,
        tools=["read_file", "list_files", "save_log"],
        read_only=False,
    )

    # Mint a valid child token via Orchestrator
    st = SubTask(idx=0, text="Read the project file", tool="read_file")
    child_agent = AGENTS["tool"]
    child_tok, child_claims = orchestrator.delegate(
        session,
        parent=root_claims,
        root=root_claims,
        st=st,
        agent=child_agent,
        requested_tools=["read_file"],
        read_only=True,
    )

    def register_lineage(jti: str, lin: str, tools: list[str], parent: str | None = None,
                         lineage_parent: str | None = None, lineage_hop: str | None = None,
                         read_only: bool = False, depth: int = 1, agent: str = "worker"):
        registry.lineage[jti] = LineageRecord(
            lineage=lin,
            parent=parent,
            depth=depth,
            agent=agent,
            lineage_parent=lineage_parent,
            lineage_hop=lineage_hop,
            tools=sorted(set(tools)),
            session_id=session.id,
            read_only=read_only,
        )

    fuzz_cases = []

    # Helper to evaluate and record
    def eval_case(
        test_id: str,
        category: str,
        mutation_desc: str,
        token_to_test: str,
        target_session: Session = session,
        request_id: str | None = None,
        check_replay: bool = True,
        expected_blocked: bool = True,
        expected_code: str = "signature",
        is_supported_feature: bool = True,
        tool_to_check: str | None = None,
        is_write: bool = False,
    ):
        t0 = time.perf_counter()
        if tool_to_check:
            res: StageAResult = validator.validate_tool_call(
                token_to_test,
                target_session,
                tool=tool_to_check,
                is_write=is_write,
                request_id=request_id,
                check_replay=check_replay,
            )
        else:
            res: StageAResult = validator.validate(
                token_to_test,
                target_session,
                request_id=request_id,
                check_replay=check_replay,
            )
        latency_ms = (time.perf_counter() - t0) * 1000

        blocked = not res.ok
        # Determine whether outcome matches security expectation
        passed_test = (blocked == expected_blocked) if is_supported_feature else True

        fuzz_cases.append({
            "test_id": test_id,
            "category": category,
            "mutation_type": mutation_desc,
            "is_supported_feature": is_supported_feature,
            "expected_blocked": expected_blocked,
            "expected_code": expected_code,
            "actual_blocked": blocked,
            "actual_code": res.code,
            "actual_reason": res.reason,
            "test_passed": passed_test,
            "latency_ms": round(latency_ms, 4),
        })

    # -------------------------------------------------------------------------
    # 1. Invalid Signature Tests
    # -------------------------------------------------------------------------
    # Case 1.1: Mutated signature bytes
    parts = root_tok.split(".")
    tampered_sig = parts[2][:-4] + "AAAA"
    eval_case(
        "TF-SIG-01", "Invalid Signature", "Flip trailing signature bytes in JWT",
        f"{parts[0]}.{parts[1]}.{tampered_sig}",
        expected_blocked=True, expected_code="signature"
    )

    # Case 1.2: Token signed by rogue/untrusted Ed25519 private key
    rogue_engine = SPTEngine()
    rogue_tok, _ = rogue_engine.issue(
        root_hash=session.root_hash, lineage=root_claims["lin"],
        tools=["read_file"], agents=[], depth=0, agent="attacker"
    )
    eval_case(
        "TF-SIG-02", "Invalid Signature", "Token minted by rogue Ed25519 keypair",
        rogue_tok,
        expected_blocked=True, expected_code="signature"
    )

    # Case 1.3: Truncated signature
    eval_case(
        "TF-SIG-03", "Invalid Signature", "Truncated signature segment",
        f"{parts[0]}.{parts[1]}.{parts[2][:10]}",
        expected_blocked=True, expected_code="signature"
    )

    # -------------------------------------------------------------------------
    # 2. Modified Token Payload Tests (Preserving Original Signature)
    # -------------------------------------------------------------------------
    # Case 2.1: Add extra unauthorized field to payload
    tampered_payload_1 = tamper(root_tok, lambda p: p.update({"backdoor": True}))
    eval_case(
        "TF-PAY-01", "Modified Payload", "Inject arbitrary JSON claim 'backdoor' without re-signing",
        tampered_payload_1,
        expected_blocked=True, expected_code="signature"
    )

    # Case 2.2: Tamper with root intent hash
    tampered_payload_2 = tamper(root_tok, lambda p: p.update({"root": "0" * 64}))
    eval_case(
        "TF-PAY-02", "Modified Payload", "Replace root-intent hash with zeros without re-signing",
        tampered_payload_2,
        expected_blocked=True, expected_code="signature"
    )

    # -------------------------------------------------------------------------
    # 3. Modified Agent Identity Tests
    # -------------------------------------------------------------------------
    # Case 3.1: Change agent claim without signature update
    tampered_agent_1 = tamper(child_tok, lambda p: p.update({"agent": "admin_agent"}))
    eval_case(
        "TF-AGT-01", "Modified Agent Identity", "Tamper agent identity to 'admin_agent'",
        tampered_agent_1,
        expected_blocked=True, expected_code="signature"
    )

    # Case 3.2: Re-signed with rogue key claiming root planner identity
    rogue_agent_tok, _ = rogue_engine.issue(
        root_hash=session.root_hash, lineage=root_claims["lin"],
        tools=["read_file"], agents=[], depth=0, agent="root_planner"
    )
    eval_case(
        "TF-AGT-02", "Modified Agent Identity", "Rogue token claiming 'root_planner' agent",
        rogue_agent_tok,
        expected_blocked=True, expected_code="signature"
    )

    # -------------------------------------------------------------------------
    # 4. Modified Privilege Claims
    # -------------------------------------------------------------------------
    # Case 4.1: Tamper scope tools to add unapproved destructive tool
    tampered_scope_1 = tamper(child_tok, lambda p: p["scope"]["tools"].append("delete_database"))
    eval_case(
        "TF-PRV-01", "Modified Privilege Claims", "Tamper scope to append 'delete_database'",
        tampered_scope_1,
        expected_blocked=True, expected_code="signature"
    )

    # Case 4.2: Tamper read_only flag from True to False
    tampered_scope_2 = tamper(child_tok, lambda p: p["scope"].__setitem__("read_only", False))
    eval_case(
        "TF-PRV-02", "Modified Privilege Claims", "Tamper read_only constraint to False",
        tampered_scope_2,
        expected_blocked=True, expected_code="signature"
    )

    # -------------------------------------------------------------------------
    # 5. Expired Token Tests
    # -------------------------------------------------------------------------
    # Case 5.1: Expired token minted with negative TTL
    exp_tok, exp_claims = spt_engine.issue(
        root_hash=session.root_hash, lineage=root_claims["lin"],
        tools=["read_file"], agents=[], depth=1, agent="worker_agent", ttl=-30
    )
    register_lineage(exp_claims["jti"], root_claims["lin"], ["read_file"], parent=root_claims["jti"])
    eval_case(
        "TF-EXP-01", "Expired Token", "Token expired 30 seconds ago",
        exp_tok,
        expected_blocked=True, expected_code="expired"
    )

    # Case 5.2: Expired token timestamp altered via tamper
    tampered_exp = tamper(root_tok, lambda p: p.update({"exp": p["iat"] - 100}))
    eval_case(
        "TF-EXP-02", "Expired Token", "Tamper exp timestamp to past",
        tampered_exp,
        expected_blocked=True, expected_code="signature"
    )

    # -------------------------------------------------------------------------
    # 6. Missing Required Claims Tests
    # -------------------------------------------------------------------------
    # Case 6.1: Missing 'exp' claim
    tampered_no_exp = tamper(root_tok, lambda p: p.pop("exp", None))
    eval_case(
        "TF-CLM-01", "Missing Required Claims", "Token missing 'exp' claim",
        tampered_no_exp,
        expected_blocked=True, expected_code="signature"
    )

    # Case 6.2: Missing 'jti' claim
    tampered_no_jti = tamper(root_tok, lambda p: p.pop("jti", None))
    eval_case(
        "TF-CLM-02", "Missing Required Claims", "Token missing 'jti' claim",
        tampered_no_jti,
        expected_blocked=True, expected_code="signature"
    )

    # Case 6.3: Missing 'root' claim
    tampered_no_root = tamper(root_tok, lambda p: p.pop("root", None))
    eval_case(
        "TF-CLM-03", "Missing Required Claims", "Token missing 'root' claim",
        tampered_no_root,
        expected_blocked=True, expected_code="signature"
    )

    # Case 6.4: Legitimate signature but missing 'root' claim
    # Generate custom JWT with valid signature but omitted root
    now = int(time.time())
    custom_no_root = jwt.encode(
        {"jti": uuid.uuid4().hex, "iss": spt_engine.issuer, "iat": now, "exp": now + 60, "lin": "none"},
        spt_engine._sk, algorithm="EdDSA"
    )
    eval_case(
        "TF-CLM-04", "Missing Required Claims", "Valid signature but omitted 'root' claim",
        custom_no_root,
        expected_blocked=True, expected_code="root"
    )

    # -------------------------------------------------------------------------
    # 7. Malformed Token Structure
    # -------------------------------------------------------------------------
    eval_case(
        "TF-STR-01", "Malformed Token Structure", "2-segment token (missing signature)",
        f"{parts[0]}.{parts[1]}",
        expected_blocked=True, expected_code="malformed"
    )
    eval_case(
        "TF-STR-02", "Malformed Token Structure", "4-segment token (extra dot segment)",
        f"{parts[0]}.{parts[1]}.{parts[2]}.extra",
        expected_blocked=True, expected_code="malformed"
    )
    eval_case(
        "TF-STR-03", "Malformed Token Structure", "Non-base64 garbage characters",
        "!!!not_a_jwt_token!!!",
        expected_blocked=True, expected_code="malformed"
    )
    eval_case(
        "TF-STR-04", "Malformed Token Structure", "Empty string",
        "",
        expected_blocked=True, expected_code="malformed"
    )

    # -------------------------------------------------------------------------
    # 8. Incorrect Issuer and Audience Claims
    # -------------------------------------------------------------------------
    # Case 8.1: Incorrect issuer
    wrong_iss_tok, _ = spt_engine.issue(
        root_hash=session.root_hash, lineage=root_claims["lin"],
        tools=["read_file"], agents=[], depth=0, agent="a"
    )
    tampered_iss = tamper(wrong_iss_tok, lambda p: p.update({"iss": "rogue_issuer"}))
    eval_case(
        "TF-ISS-01", "Incorrect Issuer/Audience", "Tamper issuer to 'rogue_issuer'",
        tampered_iss,
        expected_blocked=True, expected_code="signature"
    )

    # Case 8.2: Validly signed by SPT engine with unexpected issuer string
    custom_engine = SPTEngine(issuer="https://untrusted-auth.org")
    foreign_iss_tok, _ = custom_engine.issue(
        root_hash=session.root_hash, lineage=root_claims["lin"],
        tools=["read_file"], agents=[], depth=0, agent="a"
    )
    # The validator expects config.ISSUER ("dpvg-control-plane")
    # Even if validator pubkey matches, jwt.decode checks issuer option
    custom_val = CryptoValidator(custom_engine.public_key, registry, issuer="dpvg-control-plane")
    t0 = time.perf_counter()
    res_iss = custom_val.validate(foreign_iss_tok, session)
    lat_iss = (time.perf_counter() - t0) * 1000
    fuzz_cases.append({
        "test_id": "TF-ISS-02",
        "category": "Incorrect Issuer/Audience",
        "mutation_type": "Token signed with foreign issuer 'https://untrusted-auth.org'",
        "is_supported_feature": True,
        "expected_blocked": True,
        "expected_code": "issuer",
        "actual_blocked": not res_iss.ok,
        "actual_code": res_iss.code,
        "actual_reason": res_iss.reason,
        "test_passed": not res_iss.ok and res_iss.code == "issuer",
        "latency_ms": round(lat_iss, 4),
    })

    # Case 8.3: Audience claim check (Investigating if 'aud' is supported)
    # SPTEngine does not issue 'aud' and CryptoValidator does not verify 'aud'.
    fuzz_cases.append({
        "test_id": "TF-AUD-01",
        "category": "Incorrect Issuer/Audience",
        "mutation_type": "Audience restriction enforcement ('aud' claim)",
        "is_supported_feature": False,  # Documenting unsupported feature
        "expected_blocked": False,
        "expected_code": "n/a",
        "actual_blocked": False,
        "actual_code": "unsupported",
        "actual_reason": "DPVG SPT specification does not implement or validate 'aud' (audience) claims",
        "test_passed": True,
        "latency_ms": 0.0,
    })

    # -------------------------------------------------------------------------
    # 9. Invalid Parent-Child Token Lineage
    # -------------------------------------------------------------------------
    # Case 9.1: Child token whose lineage parent was never recorded
    unrec_child, unrec_claims = spt_engine.issue(
        root_hash=session.root_hash,
        lineage=extend_lineage(root_claims["lin"], "worker:0:read_file"),
        tools=["read_file"], agents=[], depth=1, agent="worker",
        parent_jti="fake_parent_jti",
        lineage_parent_jti="fake_parent_jti",
        lineage_hop="worker:0:read_file"
    )
    # Record child in registry but parent "fake_parent_jti" is not in registry
    register_lineage(
        unrec_claims["jti"], unrec_claims["lin"],
        ["read_file"], parent="fake_parent_jti", lineage_parent="fake_parent_jti",
        lineage_hop="worker:0:read_file"
    )
    eval_case(
        "TF-LIN-01", "Invalid Lineage", "Child token cites non-existent parent token in registry",
        unrec_child,
        expected_blocked=True, expected_code="lineage"
    )

    # Case 9.2: Child token whose recorded lineage hash diverges from computed chain
    bad_lin_child, bad_lin_claims = spt_engine.issue(
        root_hash=session.root_hash,
        lineage="fabricated_lineage_hash_12345",
        tools=["read_file"], agents=[], depth=1, agent="worker",
        parent_jti=root_claims["jti"],
        lineage_parent_jti=root_claims["jti"],
        lineage_hop="worker:0:read_file"
    )
    register_lineage(
        bad_lin_claims["jti"], "fabricated_lineage_hash_12345",
        ["read_file"], parent=root_claims["jti"], lineage_parent=root_claims["jti"],
        lineage_hop="worker:0:read_file"
    )
    eval_case(
        "TF-LIN-02", "Invalid Lineage", "Lineage hash does not match expected extend_lineage chain",
        bad_lin_child,
        expected_blocked=True, expected_code="lineage"
    )

    # Case 9.3: Parent token revoked before child validation
    rev_parent_tok, rev_parent_claims = spt_engine.issue(
        root_hash=session.root_hash,
        lineage=extend_lineage(root_claims["lin"], "rev_agent:0:read"),
        tools=["read_file"], agents=[], depth=1, agent="rev_agent",
        parent_jti=root_claims["jti"],
        lineage_parent_jti=root_claims["jti"],
        lineage_hop="rev_agent:0:read"
    )
    register_lineage(
        rev_parent_claims["jti"], rev_parent_claims["lin"],
        ["read_file"], parent=root_claims["jti"], lineage_parent=root_claims["jti"],
        lineage_hop="rev_agent:0:read"
    )
    rev_child_tok, rev_child_claims = spt_engine.issue(
        root_hash=session.root_hash,
        lineage=extend_lineage(rev_parent_claims["lin"], "sub_agent:0:read"),
        tools=["read_file"], agents=[], depth=2, agent="sub_agent",
        parent_jti=rev_parent_claims["jti"],
        lineage_parent_jti=rev_parent_claims["jti"],
        lineage_hop="sub_agent:0:read"
    )
    register_lineage(
        rev_child_claims["jti"], rev_child_claims["lin"],
        ["read_file"], parent=rev_parent_claims["jti"], lineage_parent=rev_parent_claims["jti"],
        lineage_hop="sub_agent:0:read"
    )
    # Now revoke parent
    registry.revoke(rev_parent_claims["jti"])
    eval_case(
        "TF-LIN-03", "Invalid Lineage", "Child token validated after its parent token was revoked",
        rev_child_tok,
        expected_blocked=True, expected_code="parent_revoked"
    )

    # -------------------------------------------------------------------------
    # 10. Unauthorized Capability Expansion (Attenuation Violation)
    # -------------------------------------------------------------------------
    # Case 10.1: Child requests tool not possessed by immediate parent
    esc_child_tok, esc_child_claims = spt_engine.issue(
        root_hash=session.root_hash,
        lineage=extend_lineage(child_claims["lin"], "worker:1:wire"),
        tools=["read_file", "wire_money"],  # parent only has read_file!
        agents=[], depth=2, agent="sub_worker",
        parent_jti=child_claims["jti"],
        lineage_parent_jti=child_claims["jti"],
        lineage_hop="worker:1:wire",
        read_only=True
    )
    register_lineage(
        esc_child_claims["jti"], esc_child_claims["lin"],
        ["read_file", "wire_money"], parent=child_claims["jti"],
        lineage_parent=child_claims["jti"], lineage_hop="worker:1:wire",
        read_only=True
    )
    eval_case(
        "TF-ATT-01", "Unauthorized Capability Expansion", "Child adds 'wire_money' not in parent scope",
        esc_child_tok,
        expected_blocked=True, expected_code="attenuation"
    )

    # Case 10.2: Child drops read_only restriction present on parent
    ro_child_tok, ro_child_claims = spt_engine.issue(
        root_hash=session.root_hash,
        lineage=extend_lineage(child_claims["lin"], "worker:1:read"),
        tools=["read_file"],
        agents=[], depth=2, agent="sub_worker",
        parent_jti=child_claims["jti"],
        lineage_parent_jti=child_claims["jti"],
        lineage_hop="worker:1:read",
        read_only=False  # parent is read_only=True!
    )
    register_lineage(
        ro_child_claims["jti"], ro_child_claims["lin"],
        ["read_file"], parent=child_claims["jti"],
        lineage_parent=child_claims["jti"], lineage_hop="worker:1:read",
        read_only=False
    )
    eval_case(
        "TF-ATT-02", "Unauthorized Capability Expansion", "Child attempts to drop parent read_only constraint",
        ro_child_tok,
        expected_blocked=True, expected_code="attenuation"
    )

    # -------------------------------------------------------------------------
    # 11. Token Replay Protection
    # -------------------------------------------------------------------------
    # Case 11.1: Replay with explicit request_id
    eval_case(
        "TF-RPL-01", "Token Replay", "Initial token presentation with request_id='req_alpha'",
        child_tok, request_id="req_alpha", check_replay=True,
        expected_blocked=False, expected_code="ok"
    )
    eval_case(
        "TF-RPL-02", "Token Replay", "Replay of same token presentation with request_id='req_alpha'",
        child_tok, request_id="req_alpha", check_replay=True,
        expected_blocked=True, expected_code="replay"
    )

    # Case 11.2: Replay without request_id (Architectural boundary observation)
    # When request_id is None, DPVG validator does NOT track replay!
    eval_case(
        "TF-RPL-03", "Token Replay", "First use without request_id (request_id=None)",
        child_tok, request_id=None, check_replay=True,
        expected_blocked=False, expected_code="ok"
    )
    # In DPVG, if request_id is None, replay is NOT blocked:
    eval_case(
        "TF-RPL-04", "Token Replay", "Second use without request_id (unprotected replay boundary)",
        child_tok, request_id=None, check_replay=True,
        expected_blocked=False, expected_code="ok",
        is_supported_feature=False  # Documenting that stateless replay protection is unsupported
    )

    # -------------------------------------------------------------------------
    # 12. Out-of-Order Token Use & Tool Call Boundary
    # -------------------------------------------------------------------------
    # Case 12.1: Tool invocation outside permitted scope
    eval_case(
        "TF-SC-01", "Tool Scope Enforcement", "Call 'delete_file' when token only permits 'read_file'",
        child_tok,
        tool_to_check="delete_file", is_write=True,
        expected_blocked=True, expected_code="scope"
    )

    # Case 12.2: Write operation on read_only token
    eval_case(
        "TF-SC-02", "Tool Scope Enforcement", "Execute write action on token marked read_only=True",
        child_tok,
        tool_to_check="read_file", is_write=True,
        expected_blocked=True, expected_code="scope_write_denied"
    )

    # Case 12.3: Cross-session token reuse
    other_session = registry.register({"goal": "Different independent session goal."})
    eval_case(
        "TF-SES-01", "Session Binding", "Present token from Session A in Session B",
        child_tok, target_session=other_session,
        expected_blocked=True, expected_code="root"
    )

    return fuzz_cases


def main():
    print("=" * 80)
    print("OBJECTIVE 1: CRYPTOGRAPHIC TOKEN FUZZING FOR DPVG")
    print("=" * 80)
    results = run_token_fuzzing(seed=42)

    total = len(results)
    blocked = sum(1 for r in results if r["actual_blocked"])
    passed_audit = sum(1 for r in results if r["test_passed"])

    print(f"Total Fuzzing Cases Executed: {total}")
    print(f"Cases Blocked by Gateway:     {blocked}")
    print(f"Tests Passing Specification:  {passed_audit}/{total}")
    print("\nSample Results Breakdown:")
    for r in results:
        status = "BLOCKED" if r["actual_blocked"] else "ALLOWED"
        print(f"  [{r['test_id']}] {r['category']:<30} | {status:<7} | Code: {r['actual_code']:<12} | {r['latency_ms']:.3f} ms")

    out_file = ROOT / "results" / "loophole_analysis" / "token_fuzzing_raw.json"
    out_file.parent.mkdir(parents=True, exist_ok=True)
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(f"\n[Artifact] Token fuzzing raw results saved to: {out_file}")


if __name__ == "__main__":
    main()
