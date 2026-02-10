#!/usr/bin/env python3
"""
Test Impact of Network Latency on Nested SSS
Simulates real multi-cloud environments with different latencies
"""
import os, sys, time, secrets, threading, requests

os.environ.pop('HTTP_PROXY', None)
os.environ['NO_PROXY'] = '*'

sys.path.insert(0, '.')
from src.crypto.shamir_sss import ShamirSSS

def add_latency(milliseconds):
    """Simulate network latency"""
    time.sleep(milliseconds / 1000.0)

def upload_with_latency(size_mb, latencies):
    """
    Upload with different latencies per cloud
    latencies = [cloud1_ms, cloud2_ms, cloud3_ms]
    
    Real-world examples:
    - Same region: 5-20ms
    - Same country: 20-50ms
    - Same continent: 50-100ms
    - Different continent: 100-300ms
    """
    
    # Create and encrypt data
    data = os.urandom(size_mb * 1024 * 1024)
    ps = len(data) // 9
    pieces = [data[i*ps:(i+1)*ps if i < 8 else len(data)] for i in range(9)]
    
    keys = [secrets.token_bytes(32) for _ in range(9)]
    enc_start = time.time()
    enc = []
    for i in range(9):
        nonce = secrets.token_bytes(16)
        ks = (keys[i] * (len(pieces[i]) // 32 + 1))[:len(pieces[i])]
        enc.append(nonce + bytes(a ^ b for a, b in zip(pieces[i], ks)))
    enc_time = time.time() - enc_start
    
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
    
    # Upload with latency simulation
    urls = [
        f'http://133.16.241.50:9000/truenas-s3-01/lat_{size_mb}.c0',
        f'http://133.16.241.50:9010/truenas-s3-02/lat_{size_mb}.c1',
        f'http://133.16.241.50:9020/truenas-s3-03/lat_{size_mb}.c2'
    ]
    
    results = [None] * 3
    net_times = [0] * 3
    
    def upload(c):
        # Simulate round-trip latency BEFORE upload
        add_latency(latencies[c])
        
        s = requests.Session()
        s.trust_env = False
        s.proxies = {'http': None, 'https': None}
        
        net_start = time.time()
        r = s.put(urls[c], data=batches[c], timeout=180)
        net_times[c] = time.time() - net_start
        
        # Simulate latency AFTER upload
        add_latency(latencies[c])
        
        results[c] = r.status_code
    
    upload_start = time.time()
    threads = [threading.Thread(target=upload, args=(i,)) for i in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    upload_time = time.time() - upload_start
    
    total_time = enc_time + upload_time
    speed = size_mb / total_time
    
    return {
        'enc_time': enc_time,
        'upload_time': upload_time,
        'net_times': net_times,
        'total_time': total_time,
        'speed': speed,
        'latencies': latencies
    }

def run_latency_tests():
    print("\n" + "="*70)
    print("LATENCY IMPACT ANALYSIS")
    print("="*70)
    print("Simulating real multi-cloud environments\n")
    
    # Different scenarios
    scenarios = [
        {
            'name': 'Ideal (All Same Region)',
            'latencies': [10, 10, 10],
            'description': 'All clouds in same region (e.g., US-East)'
        },
        {
            'name': 'Mixed Region (Same Continent)',
            'latencies': [10, 30, 50],
            'description': 'US-East, US-West, US-Central'
        },
        {
            'name': 'Multi-Continent',
            'latencies': [10, 100, 200],
            'description': 'US, Europe, Asia'
        },
        {
            'name': 'High Latency',
            'latencies': [50, 150, 300],
            'description': 'Distant regions with poor connectivity'
        },
        {
            'name': 'Extreme Latency',
            'latencies': [100, 250, 500],
            'description': 'Very distant or congested networks'
        }
    ]
    
    test_size = 500  # MB
    results = []
    
    for scenario in scenarios:
        print(f"\n--- {scenario['name']} ---")
        print(f"Description: {scenario['description']}")
        print(f"Latencies: {scenario['latencies']} ms")
        
        result = upload_with_latency(test_size, scenario['latencies'])
        
        print(f"  Encryption: {result['enc_time']:.2f}s")
        print(f"  Upload: {result['upload_time']:.2f}s")
        print(f"    Cloud 0: {result['net_times'][0]:.2f}s")
        print(f"    Cloud 1: {result['net_times'][1]:.2f}s")
        print(f"    Cloud 2: {result['net_times'][2]:.2f}s")
        print(f"  Total: {result['total_time']:.2f}s")
        print(f"  Throughput: {result['speed']:.1f} MB/s")
        
        results.append({
            'scenario': scenario['name'],
            'latencies': scenario['latencies'],
            'speed': result['speed'],
            'enc_time': result['enc_time'],
            'upload_time': result['upload_time']
        })
    
    # Summary
    print("\n" + "="*70)
    print("LATENCY IMPACT SUMMARY")
    print("="*70)
    print(f"{'Scenario':<30} {'Latencies (ms)':<20} {'Speed'}")
    print("-"*70)
    
    baseline_speed = results[0]['speed']
    for r in results:
        lat_str = f"{r['latencies'][0]}/{r['latencies'][1]}/{r['latencies'][2]}"
        degradation = ((baseline_speed - r['speed']) / baseline_speed) * 100
        print(f"{r['scenario']:<30} {lat_str:<20} {r['speed']:>6.1f} MB/s ({degradation:>+5.1f}%)")
    
    # Save results
    with open('latency_impact.txt', 'w') as f:
        f.write("LATENCY IMPACT ON NESTED SSS THROUGHPUT\n")
        f.write("="*70 + "\n\n")
        f.write(f"{'Scenario':<30} {'Latencies':<20} {'Speed':<15} {'Impact'}\n")
        f.write("-"*70 + "\n")
        for r in results:
            lat_str = f"{r['latencies'][0]}/{r['latencies'][1]}/{r['latencies'][2]}ms"
            degradation = ((baseline_speed - r['speed']) / baseline_speed) * 100
            f.write(f"{r['scenario']:<30} {lat_str:<20} {r['speed']:>6.1f} MB/s    {degradation:>+5.1f}%\n")
    
    print("\n✓ Results saved to: latency_impact.txt\n")

if __name__ == "__main__":
    run_latency_tests()
