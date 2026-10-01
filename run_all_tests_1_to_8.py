#!/usr/bin/env python3
"""
Master Test Runner for Tests 1-8
Runs all baseline tests sequentially
"""

import sys
import os
import subprocess
import time
from pathlib import Path
from datetime import datetime

print("="*80)
print("MASTER TEST RUNNER - Tests 1-8")
print("="*80)
print(f"Start time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
print("="*80)
print()

# List of test files
tests = [
    'test_1_sequential_vs_parallel.py',
    'test_2_bandwidth_impact.py',
    'test_3_computational_overhead.py',
    'test_4_recovery_performance.py',
    'test_5_confidentiality_comprehensive.py',
    'test_6_integrity.py',
    'test_7_availability.py',
    'test_8_key_distribution.py'
]

# Check which tests exist
print("Checking for test files...")
existing_tests = []
for test in tests:
    if Path(test).exists():
        print(f"  ✓ {test}")
        existing_tests.append(test)
    else:
        print(f"  ✗ {test} - NOT FOUND")

print()

if not existing_tests:
    print("ERROR: No test files found!")
    print("Please ensure test files are in the current directory.")
    sys.exit(1)

print(f"Found {len(existing_tests)}/{len(tests)} test files")
print()
print("="*80)
print()

# Run each test
for i, test in enumerate(existing_tests, 1):
    print(f"[{i}/{len(existing_tests)}] Running {test}...")
    print("-"*80)
    
    start_time = time.time()
    
    try:
        result = subprocess.run(
            ['python3', test],
            capture_output=False,
            text=True
        )
        
        elapsed = time.time() - start_time
        
        if result.returncode == 0:
            print(f"✓ {test} COMPLETE ({elapsed/60:.1f} minutes)")
        else:
            print(f"✗ {test} FAILED (exit code: {result.returncode})")
        
    except Exception as e:
        print(f"✗ {test} ERROR: {e}")
    
    print("-"*80)
    print()

print("="*80)
print("ALL TESTS COMPLETE")
print(f"End time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
print("="*80)
print()
print("Results saved to: results_comprehensive/")
print()
