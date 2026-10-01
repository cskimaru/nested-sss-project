#!/usr/bin/env python3
import sys
import os
import time
import json
import subprocess
from datetime import datetime
sys.path.insert(0, '/home/truenas/nested-sss-project/src/core')
from nested_sss_production_final import NestedSSS

def set_latency(latency_ms):
    """Add network latency using tc (traffic control)"""
    try:
        # Clear any existing rules
        subprocess.run(['sudo', 'tc', 'qdisc', 'del', 'dev', 'ens18', 'root'], 
                      stderr=subprocess.DEVNULL)
        
        if latency_ms > 0:
            # Add latency
            subprocess.run(['sudo', 'tc', 'qdisc', 'add', 'dev', 'ens18', 'root', 
                          'netem', 'delay', f'{latency_ms}ms'], check=True)
            print(f"✓ Latency set to {latency_ms}ms")
        else:
            print(f"✓ Latency removed (0ms)")
        return True
    except Exception as e:
        print(f"✗ Failed to set latency: {e}")
        return False

def run_latency_test():
    """Run comprehensive latency impact test"""
    
    print("="*80)
    print("PHASE 2: LATENCY IMPACT TESTING")
    print("="*80)
    print(f"Start time: {datetime.now()}")
    print()
    
    # Test parameters
    latencies = [0, 5, 10, 25, 50, 75, 100, 150, 200, 250]  # milliseconds
    sizes = [100, 200, 300, 400, 500, 600, 700, 800, 900, 1000]  # MB
    runs_per_combo = 10
    
    total_tests = len(latencies) * len(sizes) * runs_per_combo
    print(f"Configuration:")
    print(f"  Latencies: {latencies} ms")
    print(f"  File sizes: {sizes} MB")
    print(f"  Runs per combination: {runs_per_combo}")
    print(f"  Total measurements: {total_tests}")
    print()
    
    # Initialize
    sss = NestedSSS()
    results = []
    completed = 0
    
    # Create test file directory
    os.makedirs("test_files", exist_ok=True)
    
    for latency in latencies:
        print(f"\n{'='*80}")
        print(f"Testing with {latency}ms latency")
        print(f"{'='*80}")
        
        # Set network latency
        if not set_latency(latency):
            print(f"Skipping latency {latency}ms - failed to set")
            continue
        
        # Wait for network to stabilize
        time.sleep(2)
        
        for size in sizes:
            print(f"\n  File size: {size}MB")
            
            # Generate test file once per size
            test_file = f"test_files/test_{size}mb.dat"
            if not os.path.exists(test_file):
                print(f"    Generating {size}MB test file...")
                with open(test_file, 'wb') as f:
                    f.write(os.urandom(size * 1024 * 1024))
            
            for run in range(1, runs_per_combo + 1):
                try:
                    start_time = time.time()
                    
                    # Upload
                    sss.upload_file(test_file)
                    
                    upload_time = time.time() - start_time
                    throughput = size / upload_time
                    
                    result = {
                        'latency_ms': latency,
                        'size_mb': size,
                        'run': run,
                        'upload_time': upload_time,
                        'throughput_mbps': throughput,
                        'success': True
                    }
                    
                    results.append(result)
                    completed += 1
                    
                    progress = (completed / total_tests) * 100
                    print(f"    Run {run}/10: {throughput:.2f} MB/s [{progress:.1f}% complete]")
                    
                    # Save intermediate results every 10 runs
                    if completed % 10 == 0:
                        os.makedirs("results_comprehensive/test_phase2_latency", exist_ok=True)
                        with open("results_comprehensive/test_phase2_latency/results.json", 'w') as f:
                            json.dump(results, f, indent=2)
                    
                except Exception as e:
                    print(f"    Run {run}/10: FAILED - {e}")
                    results.append({
                        'latency_ms': latency,
                        'size_mb': size,
                        'run': run,
                        'success': False,
                        'error': str(e)
                    })
                    completed += 1
    
    # Clear latency settings
    set_latency(0)
    
    # Save final results
    os.makedirs("results_comprehensive/test_phase2_latency", exist_ok=True)
    with open("results_comprehensive/test_phase2_latency/results.json", 'w') as f:
        json.dump(results, f, indent=2)
    
    print()
    print("="*80)
    print("LATENCY TEST COMPLETE!")
    print("="*80)
    print(f"End time: {datetime.now()}")
    print(f"Total measurements: {len(results)}")
    print(f"Results saved to: results_comprehensive/test_phase2_latency/results.json")

if __name__ == '__main__':
    run_latency_test()
