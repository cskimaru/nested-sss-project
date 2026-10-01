#!/usr/bin/env python3
"""
Test with larger files to find optimal throughput
"""

import sys
import os
import time
from pathlib import Path

sys.path.insert(0, 'src')

from core.nested_sss_parallel import NestedSecretSharingParallel

def test_size(size_mb: int, runs: int = 3):
    """Test a specific file size multiple times"""
    
    print(f"\n{'='*80}")
    print(f"TESTING {size_mb}MB FILE ({runs} runs)")
    print(f"{'='*80}")
    
    config = {'config_path': 'config', 'num_clouds': 3, 'pieces_per_cloud': 3, 'threshold': 2}
    nss = NestedSecretSharingParallel(config, max_workers=18)
    
    test_dir = Path("test_data/large_file_test")
    test_dir.mkdir(parents=True, exist_ok=True)
    test_file = test_dir / f"test_{size_mb}mb.bin"
    
    print(f"\nCreating {size_mb}MB test file...")
    with open(test_file, 'wb') as f:
        for _ in range(size_mb):
            f.write(os.urandom(1024 * 1024))
    
    results = []
    
    for i in range(runs):
        print(f"\n{'-'*80}")
        print(f"Run {i+1}/{runs}")
        print(f"{'-'*80}")
        
        result = nss.upload_file_parallel(str(test_file))
        
        if result.get('success'):
            throughput = result.get('throughput_mbps', 0)
            upload_time = result.get('upload_time', 0)
            results.append({
                'throughput': throughput,
                'time': upload_time,
                'success': True
            })
            print(f"✓ {throughput:.2f} MB/s ({upload_time:.2f}s)")
        else:
            results.append({'success': False})
            print("✗ Failed")
        
        time.sleep(2)
    
    os.remove(test_file)
    
    # Calculate stats
    successful = [r for r in results if r['success']]
    
    if successful:
        throughputs = [r['throughput'] for r in successful]
        times = [r['time'] for r in successful]
        
        print(f"\n{'='*80}")
        print(f"{size_mb}MB RESULTS")
        print(f"{'='*80}")
        print(f"Successful runs: {len(successful)}/{runs}")
        print(f"Average:         {sum(throughputs)/len(throughputs):.2f} MB/s")
        print(f"Minimum:         {min(throughputs):.2f} MB/s")
        print(f"Maximum:         {max(throughputs):.2f} MB/s")
        print(f"Avg time:        {sum(times)/len(times):.2f}s")
        print(f"{'='*80}")
        
        return {
            'size_mb': size_mb,
            'avg': sum(throughputs)/len(throughputs),
            'min': min(throughputs),
            'max': max(throughputs),
            'success_rate': len(successful)/runs
        }
    else:
        print("\n✗ All runs failed")
        return None


# Test suite
print("\n" + "="*80)
print("LARGE FILE THROUGHPUT TESTING")
print("="*80)
print("\nTesting: 500MB, 1000MB, 2000MB")
print("Goal: Find optimal file size for peak throughput")

all_results = []

# Test 500MB (baseline)
result = test_size(500, runs=3)
if result:
    all_results.append(result)

# Test 1000MB
result = test_size(1000, runs=3)
if result:
    all_results.append(result)

# Test 2000MB
result = test_size(2000, runs=3)
if result:
    all_results.append(result)

# Summary
print("\n" + "="*80)
print("COMPREHENSIVE SUMMARY")
print("="*80)
print(f"{'Size':>8} | {'Avg':>10} | {'Min':>10} | {'Max':>10} | {'Success':>10}")
print(f"{'(MB)':>8} | {'(MB/s)':>10} | {'(MB/s)':>10} | {'(MB/s)':>10} | {'Rate':>10}")
print("-" * 80)

for r in all_results:
    print(f"{r['size_mb']:>8} | {r['avg']:>10.2f} | {r['min']:>10.2f} | {r['max']:>10.2f} | {r['success_rate']*100:>9.0f}%")

print("="*80)

# Find best
if all_results:
    best = max(all_results, key=lambda x: x['max'])
    print(f"\n🏆 BEST PERFORMANCE: {best['size_mb']}MB at {best['max']:.2f} MB/s")
    
    if best['max'] >= 110:
        print("✅ TARGET ACHIEVED: 110+ MB/s!")
    elif best['max'] >= 100:
        print("✅ EXCELLENT: 100+ MB/s!")
    elif best['max'] >= 90:
        print("✓ VERY GOOD: 90+ MB/s")
    elif best['max'] >= 80:
        print("✓ GOOD: 80+ MB/s")

print("="*80)
