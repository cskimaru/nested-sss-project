#!/usr/bin/env python3
"""
Comprehensive Test Runner
Runs all tests with increased repetitions for better statistical validity
"""
import os
import sys
import time
import json
import subprocess
from pathlib import Path
from datetime import datetime

# Unset proxy
os.environ.pop('http_proxy', None)
os.environ.pop('https_proxy', None)
os.environ.pop('HTTP_PROXY', None)
os.environ.pop('HTTPS_PROXY', None)

sys.path.insert(0, str(Path.cwd() / 'src'))
from core.nested_sss_parallel import NestedSecretSharingParallel

def set_tc(latency_ms=0, bandwidth_mbps=0, loss_pct=0):
    """Configure network with TC"""
    try:
        subprocess.run(['sudo', 'tc', 'qdisc', 'del', 'dev', 'ens2', 'root'], 
                      stderr=subprocess.DEVNULL)
        
        if latency_ms > 0 or loss_pct > 0:
            cmd = ['sudo', 'tc', 'qdisc', 'add', 'dev', 'ens2', 'root', 'netem']
            if latency_ms > 0:
                cmd.extend(['delay', f'{latency_ms}ms'])
            if loss_pct > 0:
                cmd.extend(['loss', f'{loss_pct}%'])
            subprocess.run(cmd, check=True)
        
        if bandwidth_mbps > 0:
            subprocess.run(['sudo', 'tc', 'qdisc', 'add', 'dev', 'ens2', 'root', 
                          'tbf', 'rate', f'{bandwidth_mbps}mbit', 'burst', '32kbit', 
                          'latency', '400ms'], check=True)
        
        return True
    except:
        return False

def run_test_suite():
    """Run complete test suite"""
    
    print("="*80)
    print("COMPREHENSIVE TEST SUITE - ALL TESTS")
    print("="*80)
    print(f"Start: {datetime.now()}")
    print()
    
    # Initialize
    config = {
        'config_path': 'config',
        'num_clouds': 3,
        'pieces_per_cloud': 3,
        'threshold': 2
    }
    nss = NestedSecretSharingParallel(config, max_workers=9)
    
    # Test parameters
    sizes = [100, 200, 300, 400, 500, 600, 700, 800, 900, 1000]  # MB
    runs_per_test = 20  # INCREASED from 10 to 20 for better statistics
    
    # Create test files
    test_dir = Path("test_files")
    test_dir.mkdir(exist_ok=True)
    
    for size in sizes:
        test_file = test_dir / f"test_{size}mb.dat"
        if not test_file.exists():
            print(f"Generating {size}MB test file...")
            with open(test_file, 'wb') as f:
                f.write(os.urandom(size * 1024 * 1024))
    
    results_base = Path("results_comprehensive_v2")
    results_base.mkdir(exist_ok=True)
    
    total_tests = 0
    completed = 0
    
    # ========================================================================
    # BASELINE TESTS (RE-RUN with 20 repetitions)
    # ========================================================================
    
    print("\n" + "="*80)
    print("PHASE 1: BASELINE TESTS (20 runs each)")
    print("="*80)
    
    # Test 1: Sequential vs Parallel
    print("\nTest 1: Sequential vs Parallel Upload")
    test1_results = []
    total_tests += len(sizes) * 2 * runs_per_test
    
    for mode in ['sequential', 'parallel']:
        for size in sizes:
            test_file = test_dir / f"test_{size}mb.dat"
            for run in range(1, runs_per_test + 1):
                try:
                    start = time.time()
                    if mode == 'sequential':
                        nss.upload_file_sequential(str(test_file))
                    else:
                        nss.upload_file_parallel(str(test_file))
                    
                    upload_time = time.time() - start
                    throughput = size / upload_time
                    
                    test1_results.append({
                        'mode': mode,
                        'size_mb': size,
                        'run': run,
                        'upload_time': upload_time,
                        'throughput_mbps': throughput,
                        'success': True
                    })
                    
                    completed += 1
                    progress = (completed / total_tests) * 100
                    print(f"  {mode} {size}MB run {run}/20: {throughput:.2f} MB/s [{progress:.1f}%]")
                    
                except Exception as e:
                    test1_results.append({
                        'mode': mode, 'size_mb': size, 'run': run,
                        'success': False, 'error': str(e)
                    })
                    completed += 1
    
    # Save Test 1
    test1_dir = results_base / "test_1_sequential_vs_parallel"
    test1_dir.mkdir(exist_ok=True)
    with open(test1_dir / "results.json", 'w') as f:
        json.dump(test1_results, f, indent=2)
    
    # ========================================================================
    # LATENCY TESTS
    # ========================================================================
    
    print("\n" + "="*80)
    print("PHASE 2: LATENCY IMPACT TESTS")
    print("="*80)
    
    latencies = [0, 5, 10, 25, 50, 75, 100, 150, 200, 250]  # ms
    latency_results = []
    total_tests += len(latencies) * len(sizes) * runs_per_test
    
    for latency in latencies:
        print(f"\nLatency: {latency}ms")
        set_tc(latency_ms=latency)
        time.sleep(2)
        
        for size in sizes:
            test_file = test_dir / f"test_{size}mb.dat"
            for run in range(1, runs_per_test + 1):
                try:
                    start = time.time()
                    nss.upload_file_parallel(str(test_file))
                    upload_time = time.time() - start
                    throughput = size / upload_time
                    
                    latency_results.append({
                        'latency_ms': latency,
                        'size_mb': size,
                        'run': run,
                        'upload_time': upload_time,
                        'throughput_mbps': throughput,
                        'success': True
                    })
                    
                    completed += 1
                    progress = (completed / total_tests) * 100
                    print(f"  {latency}ms {size}MB run {run}/20: {throughput:.2f} MB/s [{progress:.1f}%]")
                    
                except Exception as e:
                    latency_results.append({
                        'latency_ms': latency, 'size_mb': size, 'run': run,
                        'success': False, 'error': str(e)
                    })
                    completed += 1
    
    # Save latency results
    latency_dir = results_base / "test_latency_comprehensive"
    latency_dir.mkdir(exist_ok=True)
    with open(latency_dir / "results.json", 'w') as f:
        json.dump(latency_results, f, indent=2)
    
    # Clear TC
    set_tc()
    
    # ========================================================================
    # PACKET LOSS TESTS
    # ========================================================================
    
    print("\n" + "="*80)
    print("PHASE 3: PACKET LOSS TESTS")
    print("="*80)
    
    loss_rates = [0, 0.1, 0.5, 1, 2, 5]  # percent
    loss_results = []
    total_tests += len(loss_rates) * len(sizes) * runs_per_test
    
    for loss in loss_rates:
        print(f"\nPacket Loss: {loss}%")
        set_tc(loss_pct=loss)
        time.sleep(2)
        
        for size in sizes:
            test_file = test_dir / f"test_{size}mb.dat"
            for run in range(1, runs_per_test + 1):
                try:
                    start = time.time()
                    nss.upload_file_parallel(str(test_file))
                    upload_time = time.time() - start
                    throughput = size / upload_time
                    
                    loss_results.append({
                        'loss_pct': loss,
                        'size_mb': size,
                        'run': run,
                        'upload_time': upload_time,
                        'throughput_mbps': throughput,
                        'success': True
                    })
                    
                    completed += 1
                    progress = (completed / total_tests) * 100
                    print(f"  {loss}% {size}MB run {run}/20: {throughput:.2f} MB/s [{progress:.1f}%]")
                    
                except Exception as e:
                    loss_results.append({
                        'loss_pct': loss, 'size_mb': size, 'run': run,
                        'success': False, 'error': str(e)
                    })
                    completed += 1
    
    # Save packet loss results
    loss_dir = results_base / "test_packet_loss"
    loss_dir.mkdir(exist_ok=True)
    with open(loss_dir / "results.json", 'w') as f:
        json.dump(loss_results, f, indent=2)
    
    # Clear TC
    set_tc()
    
    print("\n" + "="*80)
    print("ALL TESTS COMPLETE!")
    print("="*80)
    print(f"End: {datetime.now()}")
    print(f"Total measurements: {completed}")
    print(f"Results saved to: results_comprehensive_v2/")

if __name__ == '__main__':
    run_test_suite()
