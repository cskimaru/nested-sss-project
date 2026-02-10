#!/usr/bin/env python3
"""
Latency Impact Test - Fixed Version
Pre-encrypt data, then test different latencies
"""
import os, sys, time, secrets, threading, requests

os.environ.pop('HTTP_PROXY', None)
os.environ['NO_PROXY'] = '*'

sys.path.insert(0, '.')
from src.crypto.shamir_sss import ShamirSSS

def prepare_data(size_mb):
    """Pre-encrypt data once (don't time this)"""
    print(f"Preparing {size_mb}MB test data...", end=' ', flush=True)
    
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
    
    # Batch
    batches = []
    for c in range(3):
        idx = c * 3
        batch = b''
        for i in range(3):
            batch += len(enc[idx+i]).to_bytes(8, 'big') + enc[idx+i]
        batches.append(batch)
    
    print("Done!")
    return batches

def upload_with_latency(batches, size_mb, latencies, scenario_name):
    """Upload pre-encrypted data with latency simulation"""
    
    urls = [
        f'http://133.16.241.50:9000/truenas-s3-01/{scenario_name}_{size_mb}.c0',
        f'http://133.16.241.50:9010/truenas-s3-02/{scenario_name}_{size_mb}.c1',
        f'http://133.16.241.50:9020/truenas-s3-03/{scenario_name}_{size_mb}.c2'
    ]
    
    net_times = [0] * 3
    
    def upload(c):
        # Simulate connection setup latency
        time.sleep(latencies[c] / 1000.0)
        
        s = requests.Session()
        s.trust_env = False
        s.proxies = {'http': None, 'https': None}
        
        # Actual upload
        net_start = time.time()
        r = s.put(urls[c], data=batches[c], timeout=180)
        net_times[c] = time.time() - net_start
        
        # Response latency
        time.sleep(latencies[c] / 1000.0)
    
    upload_start = time.time()
    threads = [threading.Thread(target=upload, args=(i,)) for i in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    upload_time = time.time() - upload_start
    
    # Calculate effective throughput (including latency overhead)
    effective_speed = size_mb / upload_time
    
    # Calculate raw transfer speed (excluding latency)
    max_transfer_time = max(net_times)
    raw_speed = size_mb / max_transfer_time
    
    return {
        'upload_time': upload_time,
        'net_times': net_times,
        'effective_speed': effective_speed,
        'raw_speed': raw_speed,
        'latency_overhead': upload_time - max_transfer_time
    }

def run_latency_tests():
    print("\n" + "="*70)
    print("LATENCY IMPACT ANALYSIS - Network Only")
    print("="*70)
    print("Testing pure network latency impact (encryption pre-computed)\n")
    
    scenarios = [
        {
            'name': 'baseline',
            'display': 'Baseline (No Added Latency)',
            'latencies': [0, 0, 0],
            'description': 'Pure network speed - no artificial delay'
        },
        {
            'name': 'same_region',
            'display': 'Same Region',
            'latencies': [5, 8, 10],
            'description': 'All clouds in same datacenter region (5-10ms)'
        },
        {
            'name': 'same_country',
            'display': 'Same Country',
            'latencies': [10, 30, 45],
            'description': 'Different cities, same country (10-45ms)'
        },
        {
            'name': 'same_continent',
            'display': 'Same Continent',
            'latencies': [20, 60, 100],
            'description': 'Different countries, same continent (20-100ms)'
        },
        {
            'name': 'multi_continent',
            'display': 'Multi-Continent',
            'latencies': [30, 120, 220],
            'description': 'US, Europe, Asia (30-220ms)'
        },
        {
            'name': 'high_latency',
            'display': 'High Latency',
            'latencies': [80, 180, 350],
            'description': 'Distant/congested networks (80-350ms)'
        }
    ]
    
    test_size = 500  # MB
    
    # Pre-encrypt data ONCE
    batches = prepare_data(test_size)
    
    results = []
    
    for scenario in scenarios:
        print(f"\n--- {scenario['display']} ---")
        print(f"Latencies: {scenario['latencies']} ms")
        print(f"Description: {scenario['description']}")
        
        result = upload_with_latency(batches, test_size, scenario['latencies'], scenario['name'])
        
        print(f"  Upload time: {result['upload_time']:.2f}s")
        print(f"    Cloud 0 transfer: {result['net_times'][0]:.2f}s")
        print(f"    Cloud 1 transfer: {result['net_times'][1]:.2f}s")
        print(f"    Cloud 2 transfer: {result['net_times'][2]:.2f}s")
        print(f"  Latency overhead: {result['latency_overhead']:.2f}s")
        print(f"  Effective throughput: {result['effective_speed']:.1f} MB/s (with latency)")
        print(f"  Raw transfer speed: {result['raw_speed']:.1f} MB/s (without latency)")
        
        results.append({
            'scenario': scenario['display'],
            'latencies': scenario['latencies'],
            'effective_speed': result['effective_speed'],
            'raw_speed': result['raw_speed'],
            'latency_overhead': result['latency_overhead']
        })
    
    # Summary
    print("\n" + "="*70)
    print("LATENCY IMPACT SUMMARY")
    print("="*70)
    print(f"{'Scenario':<25} {'Latency':<20} {'Effective':<15} {'Raw Transfer':<15} {'Impact'}")
    print("-"*70)
    
    baseline_speed = results[0]['effective_speed']
    for r in results:
        lat_str = f"{r['latencies'][0]}/{r['latencies'][1]}/{r['latencies'][2]}ms"
        degradation = ((baseline_speed - r['effective_speed']) / baseline_speed) * 100
        print(f"{r['scenario']:<25} {lat_str:<20} {r['effective_speed']:>6.1f} MB/s    "
              f"{r['raw_speed']:>6.1f} MB/s    {degradation:>+5.1f}%")
    
    print("\n" + "="*70)
    print("KEY FINDINGS")
    print("="*70)
    print(f"Baseline (0ms):        {results[0]['effective_speed']:.1f} MB/s")
    print(f"Same Region (5-10ms):  {results[1]['effective_speed']:.1f} MB/s ({((results[0]['effective_speed']-results[1]['effective_speed'])/results[0]['effective_speed']*100):+.1f}%)")
    print(f"Multi-Continent:       {results[4]['effective_speed']:.1f} MB/s ({((results[0]['effective_speed']-results[4]['effective_speed'])/results[0]['effective_speed']*100):+.1f}%)")
    print(f"High Latency:          {results[5]['effective_speed']:.1f} MB/s ({((results[0]['effective_speed']-results[5]['effective_speed'])/results[0]['effective_speed']*100):+.1f}%)")
    print("="*70)
    
    # Save
    with open('latency_impact_clean.txt', 'w') as f:
        f.write("NETWORK LATENCY IMPACT ON NESTED SSS\n")
        f.write("="*70 + "\n\n")
        f.write(f"{'Scenario':<25} {'Latency':<20} {'Speed':<15} {'Impact'}\n")
        f.write("-"*70 + "\n")
        for r in results:
            lat_str = f"{r['latencies'][0]}/{r['latencies'][1]}/{r['latencies'][2]}ms"
            degradation = ((baseline_speed - r['effective_speed']) / baseline_speed) * 100
            f.write(f"{r['scenario']:<25} {lat_str:<20} {r['effective_speed']:>6.1f} MB/s    {degradation:>+5.1f}%\n")
    
    print("\n✓ Results saved to: latency_impact_clean.txt\n")

if __name__ == "__main__":
    run_latency_tests()
