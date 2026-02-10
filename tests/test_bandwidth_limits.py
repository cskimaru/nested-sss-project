#!/usr/bin/env python3
"""
Test 3: Bandwidth Limitations
Simulate clouds with different upload speeds
Real scenario: AWS (fast), Azure (medium), cheap provider (slow)
"""
import os, sys, time, secrets, threading
import numpy as np

os.environ.pop('HTTP_PROXY', None)
os.environ['NO_PROXY'] = '*'

sys.path.insert(0, '.')
from src.crypto.shamir_sss import ShamirSSS
import requests

def fast_encrypt(data, key):
    nonce = secrets.token_bytes(16)
    key_extended = (key * (len(data) // 32 + 1))[:len(data)]
    data_array = np.frombuffer(data, dtype=np.uint8)
    key_array = np.frombuffer(key_extended, dtype=np.uint8)
    cipher_array = np.bitwise_xor(data_array, key_array)
    return nonce + cipher_array.tobytes()

def simulate_bandwidth_limit(data, limit_mbps):
    """
    Simulate bandwidth limit by adding delay
    limit_mbps: maximum speed in MB/s
    """
    data_size_mb = len(data) / (1024 * 1024)
    min_time = data_size_mb / limit_mbps
    time.sleep(min_time)

def upload_with_bandwidth(batches, size_mb, bandwidth_limits, scenario_name):
    """
    Upload with different bandwidth limits per cloud
    bandwidth_limits = [cloud1_mbps, cloud2_mbps, cloud3_mbps]
    """
    
    # Prepare data
    data = os.urandom(size_mb * 1024 * 1024)
    ps = len(data) // 9
    pieces = [data[i*ps:(i+1)*ps if i < 8 else len(data)] for i in range(9)]
    
    keys = [secrets.token_bytes(32) for _ in range(9)]
    enc = [fast_encrypt(pieces[i], keys[i]) for i in range(9)]
    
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
    
    # Upload with bandwidth simulation
    urls = [
        f'http://133.16.241.50:9000/truenas-s3-01/bw_{scenario_name}.c0',
        f'http://133.16.241.50:9010/truenas-s3-02/bw_{scenario_name}.c1',
        f'http://133.16.241.50:9020/truenas-s3-03/bw_{scenario_name}.c2'
    ]
    
    upload_times = [0] * 3
    
    def upload(c):
        # Simulate bandwidth limit BEFORE upload
        simulate_bandwidth_limit(batches[c], bandwidth_limits[c])
        
        s = requests.Session()
        s.trust_env = False
        s.proxies = {'http': None, 'https': None}
        
        upload_start = time.time()
        s.put(urls[c], data=batches[c], timeout=180)
        upload_times[c] = time.time() - upload_start
    
    start = time.time()
    threads = [threading.Thread(target=upload, args=(i,)) for i in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    
    elapsed = time.time() - start
    speed = size_mb / elapsed
    
    return {
        'elapsed': elapsed,
        'speed': speed,
        'upload_times': upload_times
    }

def run_bandwidth_tests():
    print("\n" + "="*70)
    print("BANDWIDTH LIMITATIONS TEST")
    print("="*70)
    print("Simulating clouds with different upload speeds\n")
    
    scenarios = [
        {
            'name': 'Unlimited',
            'limits': [1000, 1000, 1000],  # No limit
            'description': 'All clouds have unlimited bandwidth'
        },
        {
            'name': 'Balanced',
            'limits': [100, 100, 100],  # 100 MB/s each
            'description': 'All clouds: 100 MB/s'
        },
        {
            'name': 'Mixed Speed',
            'limits': [100, 50, 25],  # Fast, medium, slow
            'description': 'Fast (100), Medium (50), Slow (25) MB/s'
        },
        {
            'name': 'One Slow Cloud',
            'limits': [100, 100, 10],  # Two fast, one very slow
            'description': 'Two fast (100), One slow (10) MB/s'
        },
        {
            'name': 'Budget Providers',
            'limits': [50, 30, 20],  # All relatively slow
            'description': 'Cheaper providers: 50/30/20 MB/s'
        },
        {
            'name': 'Extreme Disparity',
            'limits': [100, 50, 5],  # One very slow
            'description': 'Premium (100), Standard (50), Budget (5) MB/s'
        }
    ]
    
    test_size = 300  # MB
    results = []
    
    for scenario in scenarios:
        print(f"--- {scenario['name']} ---")
        print(f"Bandwidth limits: {scenario['limits']} MB/s")
        print(f"{scenario['description']}")
        
        result = upload_with_bandwidth(None, test_size, scenario['limits'], scenario['name'])
        
        print(f"  Upload time: {result['elapsed']:.2f}s")
        print(f"  Throughput: {result['speed']:.1f} MB/s")
        print(f"  Bottleneck: Cloud with {min(scenario['limits'])} MB/s limit")
        print()
        
        results.append({
            'scenario': scenario['name'],
            'limits': scenario['limits'],
            'speed': result['speed'],
            'elapsed': result['elapsed']
        })
    
    # Summary
    print("="*70)
    print("BANDWIDTH IMPACT SUMMARY")
    print("="*70)
    print(f"{'Scenario':<25} {'Limits (MB/s)':<25} {'Throughput':<15} {'Impact'}")
    print("-"*70)
    
    baseline = results[0]['speed']
    for r in results:
        limits_str = f"{r['limits'][0]}/{r['limits'][1]}/{r['limits'][2]}"
        degradation = ((baseline - r['speed']) / baseline) * 100
        print(f"{r['scenario']:<25} {limits_str:<25} {r['speed']:>6.1f} MB/s    {degradation:>+6.1f}%")
    
    print("\n" + "="*70)
    print("KEY FINDINGS")
    print("="*70)
    print(f"1. Unlimited bandwidth: {results[0]['speed']:.1f} MB/s")
    print(f"2. Balanced (100 MB/s): {results[1]['speed']:.1f} MB/s")
    print(f"3. Mixed speeds: {results[2]['speed']:.1f} MB/s")
    print(f"4. One slow cloud (10 MB/s): {results[3]['speed']:.1f} MB/s")
    print(f"5. Budget providers: {results[4]['speed']:.1f} MB/s")
    print(f"6. Extreme disparity: {results[5]['speed']:.1f} MB/s")
    print()
    print("INSIGHT: System performance limited by SLOWEST cloud")
    print("Parallel upload means you wait for the slowest to finish")
    print("="*70)
    
    # Save
    with open('bandwidth_limits_test.txt', 'w') as f:
        f.write("BANDWIDTH LIMITATIONS TEST RESULTS\n")
        f.write("="*70 + "\n\n")
        for r in results:
            limits_str = f"{r['limits'][0]}/{r['limits'][1]}/{r['limits'][2]}"
            f.write(f"{r['scenario']:<25} {limits_str:<25} {r['speed']:>6.1f} MB/s\n")
    
    print("\n✓ Results saved to: bandwidth_limits_test.txt\n")

if __name__ == "__main__":
    run_bandwidth_tests()
