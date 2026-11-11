#!/usr/bin/env python3
"""
STABLE BASELINE: Single MinIO instance, sequential uploads
This avoids storage contention and shows what hardware can actually do
"""
import time
from minio import Minio

# Load ONLY cloud 0 config
config = {}
with open('config/cloud_0.conf') as f:
    for line in f:
        if '=' in line:
            k, v = line.strip().split('=', 1)
            config[k] = v

# Create MinIO client for Cloud 0 only
client = Minio(config['endpoint'], 
               access_key=config['access_key'],
               secret_key=config['secret_key'], 
               secure=False)

print("="*70)
print("STABLE BASELINE TEST - Single Cloud Sequential Upload")
print("="*70)
print(f"Target: {config['endpoint']} ({config['bucket']})")
print("File: 500MB")
print("Iterations: 20 (for statistical stability)")
print("="*70)

test_file = 'test_500mb.dat'
file_size_mb = 500
results = []
failures = 0

for iteration in range(1, 21):
    try:
        start = time.time()
        client.fput_object(config['bucket'], f'baseline_{iteration}.dat', test_file)
        elapsed = time.time() - start
        speed = file_size_mb / elapsed
        results.append(speed)
        print(f"  Iteration {iteration:2d}: {elapsed:5.1f}s ({speed:6.2f} MB/s) ✓")
    except Exception as e:
        failures += 1
        print(f"  Iteration {iteration:2d}: FAILED - {str(e)[:60]}")

print("="*70)
print("BASELINE RESULTS:")
print("="*70)
if results:
    avg = sum(results) / len(results)
    min_speed = min(results)
    max_speed = max(results)
    
    # Calculate coefficient of variation
    import statistics
    stdev = statistics.stdev(results) if len(results) > 1 else 0
    cv = (stdev / avg * 100) if avg > 0 else 0
    
    print(f"Average Speed: {avg:.2f} MB/s")
    print(f"Min Speed:     {min_speed:.2f} MB/s")
    print(f"Max Speed:     {max_speed:.2f} MB/s")
    print(f"Std Dev:       {stdev:.2f} MB/s")
    print(f"CV (variance): {cv:.1f}%")
    print(f"Failures:      {failures}/{20} ({failures*5}%)")
    print()
    print(f"Speed range:   {min_speed:.2f} - {max_speed:.2f} MB/s")
    print(f"Variance ratio: {max_speed/min_speed:.1f}x")
    print()
    if cv < 10:
        print("✓ STABLE: CV < 10% indicates consistent performance")
    elif cv < 20:
        print("⚠ MODERATE: CV 10-20% indicates some variability")
    else:
        print("❌ UNSTABLE: CV > 20% indicates high variability")
print("="*70)
