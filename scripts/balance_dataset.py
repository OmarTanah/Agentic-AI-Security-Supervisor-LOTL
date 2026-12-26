import json
import random
from collections import Counter

# 1. Load the full dataset
with open('tests/fixtures/lotl_test_set.json', 'r') as f:
    data = json.load(f)

# 2. Check the actual distribution (This answers your question!)
labels = [d['ground_truth'] for d in data]
print(f"📊 Total commands in dataset: {len(data)}")
print(f"📊 Distribution: {Counter(labels)}")

# 3. Separate by class
benign = [d for d in data if d['ground_truth'] == 'benign']
malicious = [d for d in data if d['ground_truth'] == 'malicious']

# 4. Shuffle and sample exactly 50 of each
random.seed(42) # Fixed seed for reproducibility in your thesis
random.shuffle(benign)
random.shuffle(malicious)

balanced_subset = benign[:50] + malicious[:50]
random.shuffle(balanced_subset) # Interleave them so they aren't grouped

# 5. Save the balanced subset
output_path = 'tests/fixtures/lotl_test_set_balanced_100.json'
with open(output_path, 'w') as f:
    json.dump(balanced_subset, f, indent=2)

print(f"\n✅ Created balanced dataset: {output_path}")
print(f"   - 50 Benign commands")
print(f"   - 50 Malicious commands")
print(f"   - Total: 100 commands (randomly shuffled)")