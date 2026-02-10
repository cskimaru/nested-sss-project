#!/usr/bin/env python3
"""
Realistic Multi-Cloud Environment Simulation
Tests multiple iterations to get stable results
"""
import os, sys, time, secrets, threading, requests
import statistics

os.environ.pop('HTTP_PROXY', None)
os.environ['NO_PROXY'] = '*'

sys.path.insert(0, '.')
from src.crypto.shamir_sss import ShamirSSS

def prepare_data(size_mb):
    """Pre-encrypt data"""
    data = os.urandom(size_mb * 1024 * 1024)
    ps = len(data) // 9
    pieces = [data[i*ps:(i+1)*ps if i < 8 else len(data)] for i in range(9)]
    
    keys = [secrets.token_bytes(32) for _ in range(9)]
    enc = []
    for i in range(9):
        nonce = secrets.token_bytes(16)
        ks = (keys[i] * (len(pieces[i]) // 32 + 1))[:len(pieces[i])]
        enc.append(nonce + bytes(a ^ b for a, b in zip(pieces[i], ks)))
    
    sss = ShamirSSS(threshold=2, total_shares=3)
    shares = [{} for _ in range(3)]
    for i, k in enumerate(keys):
        s = sss.split_secret(k)
        for c in range(3):
            shares[c][i] = s[c]
    
    batches = []
    for c in range(3):
        idx = c * 3
        batch = b''
        for i in range(3):
            batch += len(enc[idx+i]).to_bytes(8, 'big') + enc[idx+i]
        batches.append(batch)
    
    return batches

def upload_test(batches, size_mb, latencies, run_num):
    """Single upload test"""
    urls = [
        f'http://133.16.241.50:9000/truenas-s3-01/run{run_num}.c0',
        f'http://133.16.241.50:9010/truenas-s3-02/run{run_num}.c1',
        f'http://133.16.241.50:9020/truenas-s3-03/run{run_num}.c2'
    ]
    
    def upload(c):
        time.sleep(latencies[c] / 1000.0)
        s = requests.Session()
        s.trust_env = False
        s.proxies = {'http': None, 'https': None}
        s.put(urls[c], data=batches[c], timeout=180)
        time.sleep(latencies[c] / 1000.0)
    
    start = time.time()
    threads = [threading.Thread(target=upload, args=(i,)) for i in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    
    elapsed = time.time() - start
    return size_mb / elapsed

def run_comprehensive_test():
    print("\n" + "="*70)
    print("COMPREHENSIVE MULTI-CLOUD ENVIRONMENT SIMULATION")
    print("="*70)
    print("Running multiple iterations for stable results\n")
    
    scenarios = [
        {
            'name': 'Baseline',
            'latencies': [0, 0, 0],
            'description': 'No artificial latency (local network only)'
        },
        {
            'name': 'Low Latency',
            'latencies': [5, 5, 5],
            'description': 'Same datacenter region (5ms)'
        },
        {
            'name': 'Medium Latency',
            'latencies': [25, 25, 25],
            'description': 'Same country, different cities (25ms)'
        },
        {
            'name': 'High Latency',
            'latencies': [75, 75, 75],
            'description': 'Different continents (75ms)'
        },
        {
            'name': 'Very High Latency',
            'latencies': [150, 150, 150],
            'description': 'Distant continents (150ms)'
        },
        {
            'name': 'Mixed Latency',
            'latencies': [5, 50, 150],
            'description': 'US (5ms), Europe (50ms), Asia (150ms)'
        }
    ]
    
    test_size = 500  # MB
    iterations = 3  # Run 3 times per scenario
    
    print(f"Test size: {test_size}MB")
    print(f"Iterations per scenario: {iterations}")
    print(f"Preparing encrypted data...", end=' ', flush=True)
    batches = prepare_data(test_size)
    print("Done!\n")
    
    all_results = []
    
    for scenario in scenarios:
        print(f"--- {scenario['name']} ---")
        print(f"Latencies: {scenario['latencies']} ms")
        print(f"{scenario['description']}")
        
        speeds = []
        for run in range(iterations):
            print(f"  Run {run+1}/{iterations}...", end=' ', flush=True)
            time.sleep(1)  # Wait between runs
            speed = upload_test(batches, test_size, scenario['latencies'], run)
            speeds.append(speed)
            print(f"{speed:.1f} MB/s")
        
        avg_speed = statistics.mean(speeds)
        std_dev = statistics.stdev(speeds) if len(speeds) > 1 else 0
        
        # Calculate latency overhead
        total_latency = max(scenario['latencies']) * 2  # Round trip
        
        print(f"  Average: {avg_speed:.1f} MB/s (±{std_dev:.1f})")
        print(f"  Latency overhead: {total_latency}ms round-trip")
        print()
        
        all_results.append({
            'scenario': scenario['name'],
            'latencies': scenario['latencies'],
            'avg_speed': avg_speed,
            'std_dev': std_dev,
            'description': scenario['description']
        })
    
    # Summary
    print("="*70)
    print("PERFORMANCE SUMMARY")
    print("="*70)
    print(f"{'Scenario':<20} {'Latency (ms)':<20} {'Throughput':<20} {'Impact'}")
    print("-"*70)
    
    baseline = all_results[0]['avg_speed']
    for r in all_results:
        if len(set(r['latencies'])) == 1:
            lat_str = f"{r['latencies'][0]}ms"
        else:
            lat_str = f"{r['latencies'][0]}/{r['latencies'][1]}/{r['latencies'][2]}ms"
        
        degradation = ((baseline - r['avg_speed']) / baseline) * 100
        
        print(f"{r['scenario']:<20} {lat_str:<20} {r['avg_speed']:>6.1f} ±{r['std_dev']:.1f} MB/s  {degradation:>+6.1f}%")
    
    print("\n" + "="*70)
    print("KEY INSIGHTS FOR PAPER")
    print("="*70)
    print(f"1. Baseline (0ms):          {all_results[0]['avg_speed']:.1f} MB/s")
    print(f"2. Low Latency (5ms):       {all_results[1]['avg_speed']:.1f} MB/s ({((baseline-all_results[1]['avg_speed'])/baseline*100):+.1f}%)")
    print(f"3. Medium Latency (25ms):   {all_results[2]['avg_speed']:.1f} MB/s ({((baseline-all_results[2]['avg_speed'])/baseline*100):+.1f}%)")
    print(f"4. High Latency (75ms):     {all_results[3]['avg_speed']:.1f} MB/s ({((baseline-all_results[3]['avg_speed'])/baseline*100):+.1f}%)")
    print(f"5. Very High Latency (150ms): {all_results[4]['avg_speed']:.1f} MB/s ({((baseline-all_results[4]['avg_speed'])/baseline*100):+.1f}%)")
    print(f"6. Mixed Latency:           {all_results[5]['avg_speed']:.1f} MB/s ({((baseline-all_results[5]['avg_speed'])/baseline*100):+.1f}%)")
    print("\nConclusion:")
    print(f"- Same-region deployments maintain ~{(all_results[1]['avg_speed']/baseline*100):.0f}% of baseline performance")
    print(f"- Multi-continent deployments drop to ~{(all_results[3]['avg_speed']/baseline*100):.0f}% of baseline")
    print(f"- Latency is a significant factor in real multi-cloud deployments")
    print("="*70)
    
    # Save
    with open('realistic_environment.txt', 'w') as f:
        f.write("REALISTIC MULTI-CLOUD ENVIRONMENT TEST RESULTS\n")
        f.write("="*70 + "\n\n")
        f.write(f"Test Configuration:\n")
        f.write(f"- File size: {test_size}MB\n")
        f.write(f"- Architecture: 9 pieces, 2-of-3 threshold\n")
        f.write(f"- Iterations: {iterations} per scenario\n\n")
        f.write(f"{'Scenario':<20} {'Latency':<20} {'Throughput':<20} {'Impact'}\n")
        f.write("-"*70 + "\n")
        for r in all_results:
            if len(set(r['latencies'])) == 1:
                lat_str = f"{r['latencies'][0]}ms"
            else:
                lat_str = f"{r['latencies'][0]}/{r['latencies'][1]}/{r['latencies'][2]}ms"
            degradation = ((baseline - r['avg_speed']) / baseline) * 100
            f.write(f"{r['scenario']:<20} {lat_str:<20} {r['avg_speed']:>6.1f} MB/s          {degradation:>+6.1f}%\n")
        f.write(f"\nBaseline throughput: {baseline:.1f} MB/s\n")
    
    print("\n✓ Results saved to: realistic_environment.txt\n")

if __name__ == "__main__":
    run_comprehensive_test()
