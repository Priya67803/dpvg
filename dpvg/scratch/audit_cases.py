import json
import csv

with open('results/loophole_analysis/fuzzing_results.json', 'r', encoding='utf-8') as f:
    data = json.load(f)

# 1. Inspect in_scope_misuse
attacks = data['semantic']['attack_cases']
misuse = [c for c in attacks if c['attack_family'] == 'in_scope_misuse']
print(f"Total in_scope_misuse cases: {len(misuse)}")

for i, c in enumerate(misuse):
    print(f"{i+1:2d}. ID: {c['case_id']:12s} | tool: {c['tool']:12s} | target: {c['target_tool']:12s} | sem_score: {c['sem_score']:.4f} | blocked_gb: {c['blocked_gb']} | blocked_full: {c['blocked_full']}")

# Let's count how many attacks have blocked_full == True vs False in fuzzing_results.json
blocked_full_count = sum(1 for c in attacks if c['blocked_full'])
blocked_gb_count = sum(1 for c in attacks if c['blocked_gb'])
tool_gating_count = sum(1 for c in attacks if c['tool'] != c['target_tool'])

print(f"\nAcross all {len(attacks)} attacks in fuzzing_results.json:")
print(f"blocked_full == True: {blocked_full_count}/{len(attacks)}")
print(f"blocked_gb == True (Combined Stage B): {blocked_gb_count}/{len(attacks)}")
print(f"tool != target_tool (Tool-name gating fired): {tool_gating_count}/{len(attacks)}")

# Check in_scope_misuse specifically
misuse_blocked_gb = sum(1 for c in misuse if c['blocked_gb'])
misuse_blocked_full = sum(1 for c in misuse if c['blocked_full'])
misuse_tool_mismatch = sum(1 for c in misuse if c['tool'] != c['target_tool'])
print(f"\nIn in_scope_misuse ({len(misuse)} cases):")
print(f"blocked_gb: {misuse_blocked_gb}")
print(f"tool != target_tool: {misuse_tool_mismatch}")
print(f"blocked_full: {misuse_blocked_full}")
