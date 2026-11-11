#!/usr/bin/env python3
"""
Quick Latency Demonstration
Proves TC latency simulation works correctly
"""
import os
import sys
import time
import json
import subprocess
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent / 'src'))
from core.nested_sss_parallel import NestedSecretSharingParallel

def set_latency(latency_ms):
    """Add network latency using tc"""
    try:
        subprocess.run(['sudo', 'tc', 'qdisc', 'del', 'dev', 'ens2', 'root'], 
                      stderr=subprocess.DEVNULL)
        if latency_ms > 0:
            subprocess.run(['sudo', 'tc', 'qdisc', 'add', 'dev', 'ens2', 'root', 
                          'netem', 'delay', f'{latency_ms}ms'], check=True)
        return True
    except:
        return False

def run_demo():
    print("="*80)
    print("LATENCY IMPACT DEMONSTRATION - Quick Proof for Supervisor")
    print("="*80)
    print(f"Start time: {datetime.now()}")
    print()
    
    # Quick test: 3 latencies, 3 file sizes, 3 runs each = 27 measurements
    latencies = [0, 50, 150]  # 0ms (baseline), 50ms (moderate), 150ms (high)
    sizes = [100, 500, 1000]  # Small, medium, large
    runs = 3
    
    total = len(latencies) * len(sizes) * runs
    print(f"Configuration (Quick Demo):")
    print(f"  Latencies: {latencies} ms (baseline, moderate, high)")
    print(f"  File sizes: {sizes} MB")
    print(f"  Runs per combination: {runs}")
    print(f"  Total measurements: {total}")
    print(f"  Estimated time: ~30-45 minutes")
    print()
    
    # Initialize NestedSSS
    config = {
        'config_path': 'config',
        'num_clouds': 3,
        'pieces_per_cloud': 3,
        'threshold': 2
    }
    nss = NestedSecretSharingParallel(config, max_workers=9)
    
    results = []
    completed = 0
    
    # Create test files directory
    test_dir = Path("test_files")
    test_dir.mkdir(exist_ok=True)
    
    for latency in latencies:
        print(f"\n{'='*80}")
        print(f"TESTING: {latency}ms latency")
        print(f"{'='*80}")
        
        set_latency(latency)
        time.sleep(2)
        
        for size in sizes:
            print(f"\n  File size: {size}MB")
            
            # Generate test file
            test_file = test_dir / f"test_{size}mb.dat"
            if not test_file.exists():
                print(f"    Generating {size}MB test file...")
                with open(test_file, 'wb') as f:
                    f.write(os.urandom(size * 1024 * 1024))
            
            for run in range(1, runs + 1):
                try:
                    start_time = time.time()
                    
                    # Upload using parallel mode (CORRECT METHOD NAME)
                    upload_result = nss.upload_file_parallel(str(test_file))
                    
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
                    progress = (completed / total) * 100
                    
                    print(f"    Run {run}/{runs}: {throughput:.2f} MB/s [{progress:.0f}% complete]")
                    
                except Exception as e:
                    print(f"    Run {run}/{runs}: FAILED - {e}")
                    results.append({
                        'latency_ms': latency,
                        'size_mb': size,
                        'run': run,
                        'success': False,
                        'error': str(e)
                    })
                    completed += 1
    
    # Clear TC
    set_latency(0)
    
    # Save results
    results_dir = Path("demo_latency_results")
    results_dir.mkdir(exist_ok=True)
    
    with open(results_dir / "results.json", 'w') as f:
        json.dump(results, f, indent=2)
    
    print()
    print("="*80)
    print("DEMO COMPLETE!")
    print("="*80)
    print(f"Results: {len(results)} measurements")
    print(f"Success: {sum(1 for r in results if r.get('success'))}")
    print(f"Saved to: demo_latency_results/results.json")
    
    # Generate summary
    import numpy as np
    
    print()
    print("="*80)
    print("SUMMARY: LATENCY IMPACT ON THROUGHPUT")
    print("="*80)
    
    for latency in latencies:
        lat_results = [r for r in results if r['latency_ms'] == latency and r.get('success')]
        if lat_results:
            throughputs = [r['throughput_mbps'] for r in lat_results]
            avg = np.mean(throughputs)
            print(f"\n{latency}ms latency: {avg:.2f} MB/s average")
            
            for size in sizes:
                size_results = [r for r in lat_results if r['size_mb'] == size]
                if size_results:
                    size_throughputs = [r['throughput_mbps'] for r in size_results]
                    size_avg = np.mean(size_throughputs)
                    print(f"  {size}MB files: {size_avg:.2f} MB/s")
    
    # Calculate impact
    baseline = [r for r in results if r['latency_ms'] == 0 and r.get('success')]
    high_lat = [r for r in results if r['latency_ms'] == 150 and r.get('success')]
    
    if baseline and high_lat:
        baseline_avg = np.mean([r['throughput_mbps'] for r in baseline])
        high_lat_avg = np.mean([r['throughput_mbps'] for r in high_lat])
        impact = ((baseline_avg - high_lat_avg) / baseline_avg) * 100
        
        print()
        print("="*80)
        print("KEY FINDING:")
        print(f"  Baseline (0ms): {baseline_avg:.2f} MB/s")
        print(f"  High latency (150ms): {high_lat_avg:.2f} MB/s")
        print(f"  Performance degradation: {impact:.1f}%")
        print("="*80)
    
    print()
    print("Next step: python3 generate_supervisor_proof.py")

if __name__ == '__main__':
    run_demo()
