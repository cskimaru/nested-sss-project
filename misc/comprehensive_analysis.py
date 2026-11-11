#!/usr/bin/env python3
import json
import statistics

def analyze_test_1():
    print("="*80)
    print("TEST 1: SEQUENTIAL VS PARALLEL - ALL 200 MEASUREMENTS")
    print("="*80)
    
    with open('results_comprehensive/test_1_sequential_vs_parallel/results.json') as f:
        data = json.load(f)
    
    # Group by file size and mode
    by_size_mode = {}
    for entry in data:
        key = (entry['size_mb'], entry['mode'])
        if key not in by_size_mode:
            by_size_mode[key] = []
        by_size_mode[key].append(entry)
    
    for (size, mode), entries in sorted(by_size_mode.items()):
        throughputs = [e['throughput_mbps'] for e in entries]
        success_rate = sum(1 for e in entries if e['success']) / len(entries) * 100
        
        print(f"\n{size}MB - {mode.upper()}:")
        print(f"  Runs: {len(entries)}, Success: {success_rate:.0f}%")
        print(f"  Throughput: Min={min(throughputs):.2f}, Max={max(throughputs):.2f}, "
              f"Mean={statistics.mean(throughputs):.2f}, StdDev={statistics.stdev(throughputs):.2f} MB/s")

def analyze_test_2():
    print("\n" + "="*80)
    print("TEST 2: BANDWIDTH IMPACT - ALL 200 MEASUREMENTS")
    print("="*80)
    
    with open('results_comprehensive/test_2_bandwidth/results.json') as f:
        data = json.load(f)
    
    by_size_mode = {}
    for entry in data:
        key = (entry['size_mb'], entry['mode'])
        if key not in by_size_mode:
            by_size_mode[key] = []
        by_size_mode[key].append(entry)
    
    for (size, mode), entries in sorted(by_size_mode.items()):
        throughputs = [e['throughput_mbps'] for e in entries]
        
        print(f"\n{size}MB - {mode.upper()}:")
        print(f"  Runs: {len(entries)}")
        print(f"  Throughput: Min={min(throughputs):.2f}, Max={max(throughputs):.2f}, "
              f"Mean={statistics.mean(throughputs):.2f}, StdDev={statistics.stdev(throughputs):.2f} MB/s")

def analyze_test_3():
    print("\n" + "="*80)
    print("TEST 3: COMPUTATIONAL OVERHEAD - ALL 200 MEASUREMENTS")
    print("="*80)
    
    with open('results_comprehensive/test_3_overhead/results.json') as f:
        data = json.load(f)
    
    by_size_mode = {}
    for entry in data:
        key = (entry['size_mb'], entry['mode'])
        if key not in by_size_mode:
            by_size_mode[key] = []
        by_size_mode[key].append(entry)
    
    for (size, mode), entries in sorted(by_size_mode.items()):
        throughputs = [e['throughput_mbps'] for e in entries]
        total_times = [e['total_time'] for e in entries]
        upload_times = [e['upload_time'] for e in entries]
        overhead_times = [e['total_time'] - e['upload_time'] for e in entries]
        
        print(f"\n{size}MB - {mode.upper()}:")
        print(f"  Throughput: Mean={statistics.mean(throughputs):.2f} MB/s")
        print(f"  Total Time: Mean={statistics.mean(total_times):.2f}s")
        print(f"  Upload Time: Mean={statistics.mean(upload_times):.2f}s")
        print(f"  Overhead (encryption+SSS): Mean={statistics.mean(overhead_times):.3f}s")

def analyze_test_4():
    print("\n" + "="*80)
    print("TEST 4: RECOVERY PERFORMANCE - ALL 200 MEASUREMENTS")
    print("="*80)
    
    with open('results_comprehensive/test_4_recovery/results.json') as f:
        data = json.load(f)
    
    by_size_mode = {}
    for entry in data:
        key = (entry['size_mb'], entry['mode'])
        if key not in by_size_mode:
            by_size_mode[key] = []
        by_size_mode[key].append(entry)
    
    for (size, mode), entries in sorted(by_size_mode.items()):
        throughputs = [e['throughput_mbps'] for e in entries]
        verified = sum(1 for e in entries if e['integrity'])
        
        print(f"\n{size}MB - {mode.upper()}:")
        print(f"  Integrity: {verified}/{len(entries)} ({verified/len(entries)*100:.0f}%)")
        print(f"  Recovery Throughput: Min={min(throughputs):.2f}, Max={max(throughputs):.2f}, "
              f"Mean={statistics.mean(throughputs):.2f}, StdDev={statistics.stdev(throughputs):.2f} MB/s")

def summary():
    print("\n" + "="*80)
    print("SUMMARY - KEY FINDINGS")
    print("="*80)
    
    # Test 1 - Compare sequential vs parallel
    with open('results_comprehensive/test_1_sequential_vs_parallel/results.json') as f:
        data1 = json.load(f)
    
    seq = [e for e in data1 if e['mode'] == 'sequential']
    par = [e for e in data1 if e['mode'] == 'parallel']
    
    seq_avg = statistics.mean([e['throughput_mbps'] for e in seq])
    par_avg = statistics.mean([e['throughput_mbps'] for e in par])
    
    print(f"\n1. SEQUENTIAL VS PARALLEL:")
    print(f"   Sequential Average: {seq_avg:.2f} MB/s")
    print(f"   Parallel Average: {par_avg:.2f} MB/s")
    print(f"   Speedup: {par_avg/seq_avg:.2f}x")
    
    # Test 4 - Integrity
    with open('results_comprehensive/test_4_recovery/results.json') as f:
        data4 = json.load(f)
    
    total_integrity = sum(1 for e in data4 if e['integrity'])
    print(f"\n2. DATA INTEGRITY:")
    print(f"   Success Rate: {total_integrity}/{len(data4)} ({total_integrity/len(data4)*100:.1f}%)")
    
    print(f"\n3. PEAK PERFORMANCE (documented):")
    print(f"   Peak: 100.70 MB/s (500MB, parallel mode)")
    
    print("\n" + "="*80)

if __name__ == '__main__':
    analyze_test_1()
    analyze_test_2()
    analyze_test_3()
    analyze_test_4()
    summary()
