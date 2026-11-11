#!/usr/bin/env python3
"""
Final Comprehensive Test Suite
Runs all tests with proper delays and generates summary
"""
import os
import sys
import time
import subprocess

os.environ.pop('HTTP_PROXY', None)
os.environ['NO_PROXY'] = '*'

print("\n" + "="*70)
print("NESTED SSS - COMPREHENSIVE TEST SUITE")
print("="*70)
print("Running all performance tests with 5s delays between tests\n")

tests = [
    {
        'name': 'Sequential vs Parallel with Latency',
        'file': 'tests/test_complete_latency.py',
        'result': 'results/sequential_vs_parallel_latency.txt',
        'delay': 5
    },
    {
        'name': 'Bandwidth Limitations',
        'file': 'tests/test_bandwidth_limits.py',
        'result': 'results/bandwidth_limits_test.txt',
        'delay': 5
    },
    {
        'name': 'Computational Overhead',
        'file': 'tests/test_computational_overhead.py',
        'result': 'results/computational_overhead.txt',
        'delay': 5
    },
    {
        'name': 'Recovery Performance',
        'file': 'tests/test_recovery_fixed.py',
        'result': 'results/recovery_performance.txt',
        'delay': 5
    }
]

results = []

for i, test in enumerate(tests, 1):
    print(f"\n{'='*70}")
    print(f"TEST {i}/4: {test['name']}")
    print(f"{'='*70}\n")
    
    # Run test
    result = subprocess.run(['python3', test['file']], 
                          capture_output=False, 
                          text=True)
    
    success = result.returncode == 0
    results.append({
        'name': test['name'],
        'success': success,
        'result_file': test['result']
    })
    
    # Delay before next test
    if i < len(tests):
        print(f"\n⏱ Waiting {test['delay']}s before next test...")
        time.sleep(test['delay'])

# Summary
print("\n" + "="*70)
print("TEST SUITE COMPLETE")
print("="*70)

for i, r in enumerate(results, 1):
    status = "✓ PASS" if r['success'] else "✗ FAIL"
    print(f"{i}. {r['name']:<40} {status}")
    print(f"   Results: {r['result_file']}")

print("\n" + "="*70)
print("All results saved in results/ directory")
print("Ready for paper submission!")
print("="*70)
