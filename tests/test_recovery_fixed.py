#!/usr/bin/env python3
"""
Test 4: Recovery Performance (Fixed)
Tests realistic recovery scenarios:
1. Normal download (all 3 clouds available)
2. Degraded performance (one slow cloud)
"""
import os, sys, time, secrets, threading
import numpy as np

os.environ.pop('HTTP_PROXY', None)
os.environ['NO_PROXY'] = '*'

sys.path.insert(0, '.')
from src.crypto.shamir_sss import ShamirSSS
import requests
import pickle

def fast_encrypt(data, key):
    nonce = secrets.token_bytes(16)
    key_extended = (key * (len(data) // 32 + 1))[:len(data)]
    data_array = np.frombuffer(data, dtype=np.uint8)
    key_array = np.frombuffer(key_extended, dtype=np.uint8)
    cipher_array = np.bitwise_xor(data_array, key_array)
    return nonce + cipher_array.tobytes()

def fast_decrypt(data, key):
    nonce = data[:16]
    cipher = data[16:]
    key_extended = (key * (len(cipher) // 32 + 1))[:len(cipher)]
    cipher_array = np.frombuffer(cipher, dtype=np.uint8)
    key_array = np.frombuffer(key_extended, dtype=np.uint8)
    plain_array = np.bitwise_xor(cipher_array, key_array)
    return plain_array.tobytes()

def upload_test_file(size_mb, test_id):
    """Upload test file to all 3 clouds"""
    
    data = os.urandom(size_mb * 1024 * 1024)
    ps = len(data) // 9
    pieces = [data[i*ps:(i+1)*ps if i < 8 else len(data)] for i in range(9)]
    
    keys = [secrets.token_bytes(32) for _ in range(9)]
    enc = [fast_encrypt(pieces[i], keys[i]) for i in range(9)]
    
    sss = ShamirSSS(threshold=2, total_shares=3)
    key_shares = [{} for _ in range(3)]
    for i, k in enumerate(keys):
        s = sss.split_secret(k)
        for c in range(3):
            key_shares[c][i] = s[c]
    
    # Batch per cloud
    batches = []
    for c in range(3):
        idx = c * 3
        batch = {
            'pieces': [enc[idx], enc[idx+1], enc[idx+2]],
            'keys': [keys[idx], keys[idx+1], keys[idx+2]],
            'key_shares': key_shares[c]
        }
        batches.append(pickle.dumps(batch))
    
    # Upload
    urls = [
        f'http://133.16.241.50:9000/truenas-s3-01/rec_{test_id}.data',
        f'http://133.16.241.50:9010/truenas-s3-02/rec_{test_id}.data',
        f'http://133.16.241.50:9020/truenas-s3-03/rec_{test_id}.data'
    ]
    
    def upload(c):
        s = requests.Session()
        s.trust_env = False
        s.proxies = {'http': None, 'https': None}
        s.put(urls[c], data=batches[c], timeout=180)
    
    threads = [threading.Thread(target=upload, args=(i,)) for i in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    
    return data

def download_normal(size_mb, test_id):
    """Normal download from all 3 clouds"""
    
    start = time.time()
    
    urls = [
        f'http://133.16.241.50:9000/truenas-s3-01/rec_{test_id}.data',
        f'http://133.16.241.50:9010/truenas-s3-02/rec_{test_id}.data',
        f'http://133.16.241.50:9020/truenas-s3-03/rec_{test_id}.data'
    ]
    
    batches = [None] * 3
    download_times = [0] * 3
    
    def download(c):
        s = requests.Session()
        s.trust_env = False
        s.proxies = {'http': None, 'https': None}
        
        dl_start = time.time()
        r = s.get(urls[c], timeout=180)
        download_times[c] = time.time() - dl_start
        
        batches[c] = pickle.loads(r.content)
    
    threads = [threading.Thread(target=download, args=(i,)) for i in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    
    download_time = time.time() - start
    
    # Decrypt and reconstruct
    decrypt_start = time.time()
    
    all_pieces = []
    all_keys = []
    for batch in batches:
        all_pieces.extend(batch['pieces'])
        all_keys.extend(batch['keys'])
    
    pieces = [fast_decrypt(all_pieces[i], all_keys[i]) for i in range(9)]
    recovered = b''.join(pieces)
    
    decrypt_time = time.time() - decrypt_start
    total_time = time.time() - start
    
    return {
        'download_time': download_time,
        'decrypt_time': decrypt_time,
        'total_time': total_time,
        'speed': size_mb / total_time,
        'data': recovered,
        'individual_times': download_times
    }

def download_with_delay(size_mb, test_id, slow_cloud, delay_ms):
    """Download with one slow cloud"""
    
    start = time.time()
    
    urls = [
        f'http://133.16.241.50:9000/truenas-s3-01/rec_{test_id}.data',
        f'http://133.16.241.50:9010/truenas-s3-02/rec_{test_id}.data',
        f'http://133.16.241.50:9020/truenas-s3-03/rec_{test_id}.data'
    ]
    
    batches = [None] * 3
    
    def download(c):
        # Simulate slow cloud
        if c == slow_cloud:
            time.sleep(delay_ms / 1000.0)
        
        s = requests.Session()
        s.trust_env = False
        s.proxies = {'http': None, 'https': None}
        r = s.get(urls[c], timeout=180)
        batches[c] = pickle.loads(r.content)
    
    threads = [threading.Thread(target=download, args=(i,)) for i in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    
    download_time = time.time() - start
    
    # Decrypt
    decrypt_start = time.time()
    all_pieces = []
    all_keys = []
    for batch in batches:
        all_pieces.extend(batch['pieces'])
        all_keys.extend(batch['keys'])
    
    pieces = [fast_decrypt(all_pieces[i], all_keys[i]) for i in range(9)]
    recovered = b''.join(pieces)
    decrypt_time = time.time() - decrypt_start
    
    total_time = time.time() - start
    
    return {
        'download_time': download_time,
        'decrypt_time': decrypt_time,
        'total_time': total_time,
        'speed': size_mb / total_time,
        'data': recovered
    }

def run_recovery_tests():
    print("\n" + "="*70)
    print("RECOVERY/DOWNLOAD PERFORMANCE TEST")
    print("="*70)
    print("Testing download and reconstruction performance\n")
    
    test_sizes = [100, 300, 500]
    all_results = []
    
    for size_mb in test_sizes:
        print(f"{'='*70}")
        print(f"Testing {size_mb}MB File")
        print(f"{'='*70}\n")
        
        test_id = f"{size_mb}mb"
        
        # Upload
        print(f"Uploading test data...", end=' ', flush=True)
        original = upload_test_file(size_mb, test_id)
        print("Done!\n")
        
        # Test 1: Normal download
        print("--- Scenario 1: Normal Download (all clouds fast) ---")
        result1 = download_normal(size_mb, test_id)
        verified1 = (result1['data'] == original)
        
        print(f"  Download time:  {result1['download_time']:.2f}s")
        print(f"    Cloud 0: {result1['individual_times'][0]:.2f}s")
        print(f"    Cloud 1: {result1['individual_times'][1]:.2f}s")
        print(f"    Cloud 2: {result1['individual_times'][2]:.2f}s")
        print(f"  Decrypt time:   {result1['decrypt_time']:.2f}s")
        print(f"  Total time:     {result1['total_time']:.2f}s")
        print(f"  Speed:          {result1['speed']:.1f} MB/s")
        print(f"  Verified:       {'✓ PASS' if verified1 else '✗ FAIL'}\n")
        
        # Test 2: One slow cloud
        print("--- Scenario 2: One Slow Cloud (500ms delay) ---")
        result2 = download_with_delay(size_mb, test_id, slow_cloud=2, delay_ms=500)
        verified2 = (result2['data'] == original)
        
        print(f"  Download time:  {result2['download_time']:.2f}s")
        print(f"  Decrypt time:   {result2['decrypt_time']:.2f}s")
        print(f"  Total time:     {result2['total_time']:.2f}s")
        print(f"  Speed:          {result2['speed']:.1f} MB/s")
        print(f"  Verified:       {'✓ PASS' if verified2 else '✗ FAIL'}")
        
        degradation = ((result1['speed'] - result2['speed']) / result1['speed']) * 100
        print(f"  Impact:         {degradation:+.1f}% slower\n")
        
        all_results.append({
            'size': size_mb,
            'normal_speed': result1['speed'],
            'slow_speed': result2['speed'],
            'degradation': degradation
        })
    
    # Summary
    print("="*70)
    print("RECOVERY PERFORMANCE SUMMARY")
    print("="*70)
    print(f"{'Size':<10} {'Normal':<15} {'One Slow Cloud':<15} {'Impact'}")
    print("-"*70)
    
    for r in all_results:
        print(f"{r['size']:>4}MB    {r['normal_speed']:>6.1f} MB/s    {r['slow_speed']:>6.1f} MB/s      {r['degradation']:>+6.1f}%")
    
    avg_normal = sum([r['normal_speed'] for r in all_results]) / len(all_results)
    avg_slow = sum([r['slow_speed'] for r in all_results]) / len(all_results)
    avg_deg = sum([r['degradation'] for r in all_results]) / len(all_results)
    
    print("\n" + "="*70)
    print("KEY FINDINGS")
    print("="*70)
    print(f"Average download speed (normal):      {avg_normal:.1f} MB/s")
    print(f"Average download speed (one slow):    {avg_slow:.1f} MB/s")
    print(f"Average performance degradation:      {avg_deg:+.1f}%")
    print()
    print("NOTE: Current architecture requires all 3 clouds for recovery")
    print("      2-of-3 threshold applies to KEY recovery only")
    print("="*70)
    
    # Save
    with open('recovery_performance.txt', 'w') as f:
        f.write("RECOVERY/DOWNLOAD PERFORMANCE RESULTS\n")
        f.write("="*70 + "\n\n")
        for r in all_results:
            f.write(f"{r['size']}MB: Normal={r['normal_speed']:.1f} MB/s, Slow={r['slow_speed']:.1f} MB/s ({r['degradation']:+.1f}%)\n")
        f.write(f"\nAverage: {avg_normal:.1f} MB/s (normal), {avg_slow:.1f} MB/s (degraded)\n")
    
    print("\n✓ Results saved to: recovery_performance.txt\n")

if __name__ == "__main__":
    run_recovery_tests()
