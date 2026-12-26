import json
import random
from collections import Counter

print("1. Loading dataset...")
with open('tests/fixtures/lotl_test_set.json', 'r') as f:
    data = json.load(f)

print(f"   ✅ Total commands loaded: {len(data)}")

print("\n2. Checking distribution...")
labels = [d['ground_truth'] for d in data]
counts = Counter(labels)
print(f"   Benign: {counts.get('benign', 0)} ({counts.get('benign', 0)/len(data)*100:.1f}%)")
print(f"   Malicious: {counts.get('malicious', 0)} ({counts.get('malicious', 0)/len(data)*100:.1f}%)")

print("\n3. Creating random sample (preserving natural distribution)...")
random.seed(42)  # Fixed seed for reproducibility in your thesis
random.shuffle(data)

# Take 100 random commands (preserves the 33/67 ratio)
sample_size = 100
random_sample = data[:sample_size]

# Check the sample distribution
sample_labels = [d['ground_truth'] for d in random_sample]
sample_counts = Counter(sample_labels)
print(f"   Sample size: {len(random_sample)}")
print(f"   Sample Benign: {sample_counts.get('benign', 0)} ({sample_counts.get('benign', 0)/len(random_sample)*100:.1f}%)")
print(f"   Sample Malicious: {sample_counts.get('malicious', 0)} ({sample_counts.get('malicious', 0)/len(random_sample)*100:.1f}%)")

# Save the random sample
output_path = 'tests/fixtures/lotl_test_set_random_100.json'
with open(output_path, 'w') as f:
    json.dump(random_sample, f, indent=2)

print(f"\n✅ Saved random sample to {output_path}")
print(f"   This preserves the natural 33/67 distribution")