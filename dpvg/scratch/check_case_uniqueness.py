import json
import collections

with open('results/loophole_analysis/fuzzing_results.json', 'r', encoding='utf-8') as f:
    d = json.load(f)

# Objective 1: list of 34
obj1 = d.get('objective_1_token_fuzzing', [])
obj1_ids = [c.get('test_id') or c.get('id') for c in obj1]

# Objective 2: list of 10
obj2 = d.get('objective_2_privilege_escalation', [])
obj2_ids = [c.get('test_id') or c.get('case_id') or c.get('id') for c in obj2]
print("Obj 2 keys sample:", list(obj2[0].keys()))

# Objective 3: list of 235
obj3 = d.get('objective_3_case_level_samples', [])
obj3_ids = [c.get('test_id') or c.get('id') for c in obj3]
obj3_attacks = [c for c in obj3 if c.get('is_attack')]
obj3_benign = [c for c in obj3 if not c.get('is_attack')]

# Objective 4: list of 15
obj4 = d.get('objective_4_threshold_boundary', [])
obj4_ids = [c.get('test_id') or c.get('id') for c in obj4]
print("Obj 4 keys sample:", list(obj4[0].keys()))

# Objective 5: list of 4
obj5 = d.get('objective_5_multistep_attacks', [])
obj5_ids = [c.get('scenario_id') or c.get('test_id') or c.get('id') for c in obj5]
print("Obj 5 keys sample:", list(obj5[0].keys()))

all_ids = obj1_ids + obj2_ids + obj3_ids + obj4_ids + obj5_ids

print("\n=== DATASET CASE COUNTS & UNIQUENESS AUDIT ===")
print(f"Objective 1 (Cryptographic Token Fuzzing):     {len(obj1_ids)} cases")
print(f"Objective 2 (Privilege Escalation Suite):       {len(obj2_ids)} cases")
print(f"Objective 3 (Semantic Injection Attacks):      {len(obj3_attacks)} cases")
print(f"Objective 3 (Hard-Benign Controls):             {len(obj3_benign)} cases")
print(f"Objective 3 (Total Samples):                    {len(obj3_ids)} cases")
print(f"Objective 4 (Threshold Boundary Testing):       {len(obj4_ids)} cases")
print(f"Objective 5 (Multi-Step / Dynamic Attacks):      {len(obj5_ids)} cases")
print(f"TOTAL CASES ACROSS ALL OBJECTIVES:              {len(all_ids)} cases")

unique_ids = set(all_ids)
print(f"UNIQUE CASE IDS:                                {len(unique_ids)}")
print(f"DUPLICATE CASE IDS COUNT:                       {len(all_ids) - len(unique_ids)}")

if len(all_ids) != len(unique_ids):
    counts = collections.Counter(all_ids)
    dups = [item for item, count in counts.items() if count > 1]
    print(f"Duplicate IDs found: {dups}")
else:
    print("CONFIRMED: All 298 cases have unique IDs. Zero duplicate IDs across the entire test corpus.")
