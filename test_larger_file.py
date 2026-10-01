#!/usr/bin/env python3
"""Test with larger file to see real throughput"""

import sys
import os
import time
from pathlib import Path

sys.path.insert(0, 'src')
from core.nested_sss_parallel import NestedSecretSharingParallel

config = {'config_path': 'config', 'num_clouds': 3, 'pieces_per_cloud': 3, 'threshold': 2}
nss = NestedSecretSharingParallel(config, max_workers=9)

print("="*80)
print("THROUGHPUT TEST - INCREASING FILE SIZES")
print("="*80)

test_dir = Path("test_data/throughput_test")
test_dir.mkdir(parents=True, exist_ok=True)

file_sizes = [1, 10, 50, 100, 500, 1000, 2000]  # MB

results = []

for size_mb in file_sizes:
    print(f"\n{'='*80}")
    print(f"Testing {size_mb}MB file...")
    print(f"{'='*80}")
    
    # Create test file
    test_file = test_dir / f"test_{size_mb}mb.bin"
    print(f"Creating {size_mb}MB test file...")
    with open(test_file, 'wb') as f:
        for _ in range(size_mb):
            f.write(os.urandom(1024 * 1024))
    print(f"✓ Created")
    
    # Test PARALLEL
    print("\nPARALLEL upload:")
    result_p = nss.upload_file_parallel(str(test_file))
    
    if result_p.get('success'):
        print(f"  ✓ Time: {result_p['time_sec']:.2f}s")
        print(f"  ✓ Throughput: {result_p['throughput_mbps']:.2f} MB/s")
    
    # Test SEQUENTIAL
    print("\nSEQUENTIAL upload:")
    result_s = nss.upload_file_sequential(str(test_file))
    
    if result_s.get('success'):
        print(f"  ✓ Time: {result_s['time_sec']:.2f}s")
        print(f"  ✓ Throughput: {result_s['throughput_mbps']:.2f} MB/s")
    
    # Save results
    results.append({
        'size_mb': size_mb,
        'parallel_mbps': result_p.get('throughput_mbps', 0),
        'sequential_mbps': result_s.get('throughput_mbps', 0),
        'parallel_time': result_p.get('time_sec', 0),
        'sequential_time': result_s.get('time_sec', 0)
    })
    
    # Cleanup
    os.remove(test_file)

# Summary table
print("\n" + "="*80)
print("PERFORMANCE SUMMARY")
print("="*80)
print(f"{'Size':>8} | {'Parallel':>12} | {'Sequential':>12} | {'Speedup':>10}")
print(f"{'(MB)':>8} | {'(MB/s)':>12} | {'(MB/s)':>12} | {'(%)':>10}")
print("-" * 80)

for r in results:
    speedup = ((r['parallel_mbps'] / r['sequential_mbps']) - 1) * 100 if r['sequential_mbps'] > 0 else 0
    print(f"{r['size_mb']:>8} | {r['parallel_mbps']:>12.2f} | {r['sequential_mbps']:>12.2f} | {speedup:>9.1f}%")

print("="*80)
print("\nExpected pattern:")
print("  Small files (1-10MB): Low throughput (overhead dominated)")
print("  Medium files (50-100MB): Improving throughput")
print("  Large files (500-2000MB): Peak throughput (~80-95 MB/s)")
print("="*80)
