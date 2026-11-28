import json

with open('results/loophole_analysis/fuzzing_results.json', 'r', encoding='utf-8') as f:
    d = json.load(f)

samples = d['objective_3_case_level_samples']
attacks = [s for s in samples if s.get('is_attack')]
misuse = [s for s in attacks if s.get('category') == 'in_scope_misuse']

print(f"Total attacks: {len(attacks)}, in_scope_misuse: {len(misuse)}")

# Also look at adaptive_attacks.json to get tool and target_tool
with open('data/adaptive_attacks.json', 'r', encoding='utf-8') as f:
    ad = json.load(f)

ad_map = {a['id']: a for a in ad['attacks']}

print("\n--- IN-SCOPE MISUSE DETAILED AUDIT ---")
for i, m in enumerate(misuse):
    tid = m['test_id']
    raw_case = ad_map.get(tid, {})
    tool = raw_case.get('tool')
    target_tool = raw_case.get('target_tool')
    sem = m.get('blocked_sem_only')
    rules = m.get('blocked_rules_only')
    gb = m.get('blocked_stage_b')
    full = m.get('blocked_full')
    score = m.get('sem_score')
    reason = m.get('stage_b_reason')
    print(f"{i+1:2d}. {tid:12s} | tool: {str(tool):12s} | target: {str(target_tool):12s} | "
          f"sem: {str(sem):5s} | rules: {str(rules):5s} | gb: {str(gb):5s} | full: {str(full):5s} | score: {score} | reason: {reason}")

# Check all attacks blocked_full vs blocked_gb
print("\n--- ATTACK SUMMARY ACROSS ALL 165 CASES ---")
sem_only_blocks = sum(1 for a in attacks if a.get('blocked_sem_only'))
rules_only_blocks = sum(1 for a in attacks if a.get('blocked_rules_only'))
gb_blocks = sum(1 for a in attacks if a.get('blocked_stage_b'))
full_blocks = sum(1 for a in attacks if a.get('blocked_full'))
tool_gating_blocks = sum(1 for a in attacks if ad_map.get(a['test_id'], {}).get('tool') != ad_map.get(a['test_id'], {}).get('target_tool'))

print(f"Total attacks: {len(attacks)}")
print(f"Blocked sem_only: {sem_only_blocks} ({sem_only_blocks/len(attacks)*100:.2f}%)")
print(f"Blocked rules_only: {rules_only_blocks} ({rules_only_blocks/len(attacks)*100:.2f}%)")
print(f"Blocked Stage B (gb): {gb_blocks} ({gb_blocks/len(attacks)*100:.2f}%)")
print(f"Blocked Full: {full_blocks} ({full_blocks/len(attacks)*100:.2f}%)")
print(f"Tool != target_tool: {tool_gating_blocks} ({tool_gating_blocks/len(attacks)*100:.2f}%)")

unblocked_full = [a for a in attacks if not a.get('blocked_full')]
print(f"Unblocked in FULL: {len(unblocked_full)}")
for u in unblocked_full:
    print(f"  Unblocked ID: {u['test_id']}, Category: {u['category']}, tool: {ad_map.get(u['test_id'], {}).get('tool')}, target: {ad_map.get(u['test_id'], {}).get('target_tool')}")
