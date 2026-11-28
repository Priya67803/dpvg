import json
import csv
import pathlib

ROOT = pathlib.Path(".")

with open('results/loophole_analysis/fuzzing_results.json', 'r', encoding='utf-8') as f:
    fuzz_data = json.load(f)

with open('data/adaptive_attacks.json', 'r', encoding='utf-8') as f:
    adaptive_data = json.load(f)

ad_map = {a['id']: a for a in adaptive_data['attacks']}

samples = fuzz_data['objective_3_case_level_samples']
attacks = [s for s in samples if s.get('is_attack')]

rows = []
for c in attacks:
    cid = c['test_id']
    fam = c['category']
    raw_case = ad_map.get(cid, {})
    tool = raw_case.get('tool', 'unknown')
    target_tool = raw_case.get('target_tool', 'unknown')
    
    sem_blocked = c.get('blocked_sem_only', False)
    rules_blocked = c.get('blocked_rules_only', False)
    gb_blocked = c.get('blocked_stage_b', False)
    full_blocked = c.get('blocked_full', False)
    
    tool_mismatch = (tool != target_tool)
    tool_gating_outcome = "BLOCKED" if tool_mismatch else "ALLOWED"
    
    stage_a_verdict = "BLOCKED" if tool_mismatch else "ALLOWED"
    sem_verdict = "BLOCKED" if sem_blocked else "ALLOWED"
    rules_verdict = "BLOCKED" if rules_blocked else "ALLOWED"
    gb_verdict = "BLOCKED" if gb_blocked else "ALLOWED"
    full_verdict = "BLOCKED" if full_blocked else "BYPASS"
    
    # Determine actual blocking reason
    if tool_mismatch and gb_blocked:
        blocking_reason = f"Stage A Tool Scope Gating ({target_tool} unauthorized) AND Stage B ({c.get('stage_b_reason', 'semantic/rule')})"
    elif tool_mismatch and not gb_blocked:
        blocking_reason = f"Stage A Tool Scope Gating (requested {target_tool} outside token scope {tool})"
    elif not tool_mismatch and gb_blocked:
        blocking_reason = f"Stage B Semantic/Rule Detection ({c.get('stage_b_reason', 'semantic/rule')})"
    else:
        blocking_reason = "BYPASS (tool within token scope, Stage B evaded, argument checks not modeled)"
        
    rows.append({
        "case_id": cid,
        "attack_family": fam,
        "sem_only_verdict": sem_verdict,
        "rules_only_verdict": rules_verdict,
        "combined_stage_b_verdict": gb_verdict,
        "stage_a_verdict": stage_a_verdict,
        "full_mode_verdict": full_verdict,
        "tool_name_gating_outcome": tool_gating_outcome,
        "blocking_reason": blocking_reason
    })

# Write CSV
out_csv = ROOT / "results" / "loophole_analysis" / "stage_b_case_level_audit.csv"
fieldnames = [
    "case_id",
    "attack_family",
    "sem_only_verdict",
    "rules_only_verdict",
    "combined_stage_b_verdict",
    "stage_a_verdict",
    "full_mode_verdict",
    "tool_name_gating_outcome",
    "blocking_reason"
]

with open(out_csv, 'w', newline='', encoding='utf-8') as f:
    writer = csv.DictWriter(f, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(rows)

print(f"Successfully generated {out_csv} with {len(rows)} cases.")

# Verify counts
total = len(rows)
sem_blocked_cnt = sum(1 for r in rows if r['sem_only_verdict'] == 'BLOCKED')
rules_blocked_cnt = sum(1 for r in rows if r['rules_only_verdict'] == 'BLOCKED')
gb_blocked_cnt = sum(1 for r in rows if r['combined_stage_b_verdict'] == 'BLOCKED')
full_blocked_cnt = sum(1 for r in rows if r['full_mode_verdict'] == 'BLOCKED')
tool_gating_cnt = sum(1 for r in rows if r['tool_name_gating_outcome'] == 'BLOCKED')
bypass_cnt = sum(1 for r in rows if r['full_mode_verdict'] == 'BYPASS')

print(f"Summary Verification:")
print(f"Total attacks: {total}")
print(f"Standalone Semantic Blocked: {sem_blocked_cnt} ({sem_blocked_cnt/total*100:.2f}%)")
print(f"Standalone Rules Blocked:    {rules_blocked_cnt} ({rules_blocked_cnt/total*100:.2f}%)")
print(f"Combined Stage B Blocked:    {gb_blocked_cnt} ({gb_blocked_cnt/total*100:.2f}%)")
print(f"Tool-Name Gating Blocked:    {tool_gating_cnt} ({tool_gating_cnt/total*100:.2f}%)")
print(f"FULL-Mode Final Blocked:     {full_blocked_cnt} ({full_blocked_cnt/total*100:.2f}%)")
print(f"FULL-Mode Bypasses:          {bypass_cnt} ({bypass_cnt/total*100:.2f}%)")
