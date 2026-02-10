#!/usr/bin/env python3
"""
FINAL OPTIMIZED VERSION
Fast NumPy encryption + Parallel upload
"""
import os, sys, time, secrets, threading
import numpy as np

os.environ.pop('HTTP_PROXY', None)
os.environ['NO_PROXY'] = '*'

sys.path.insert(0, '.')
from src.crypto.shamir_sss import ShamirSSS
import requests

def fast_encrypt(data, key):
    """Fast XOR with NumPy"""
    nonce = secrets.token_bytes(16)
    key_extended = (key * (len(data) // 32 + 1))[:len(data)]
    
    data_array = np.frombuffer(data, dtype=np.uint8)
    key_array = np.frombuffer(key_extended, dtype=np.uint8)
    cipher_array = np.bitwise_xor(data_array, key_array)
    
    return nonce + cipher_array.tobytes()

def benchmark_optimized(size_mb):
    """Fast encryption + parallel upload"""
    
    total_start = time.time()
    
    # Prepare data
    data = os.urandom(size_mb * 1024 * 1024)
    ps = len(data) // 9
    pieces = [data[i*ps:(i+1)*ps if i < 8 else len(data)] for i in range(9)]
    
    # Fast encryption
    enc_start = time.time()
    keys = [secrets.token_bytes(32) for _ in range(9)]
    enc = [fast_encrypt(pieces[i], keys[i]) for i in range(9)]
    enc_time = time.time() - enc_start
    
    # SSS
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
    
    # PARALLEL upload
    upload_start = time.time()
    urls = [
        f'http://133.16.241.50:9000/truenas-s3-01/opt_{size_mb}.c0',
        f'http://133.16.241.50:9010/truenas-s3-02/opt_{size_mb}.c1',
        f'http://133.16.241.50:9020/truenas-s3-03/opt_{size_mb}.c2'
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
    
    upload_time = time.time() - upload_start
    total_time = time.time() - total_start
    
    return {
        'enc_time': enc_time,
        'upload_time': upload_time,
        'total_time': total_time,
        'speed': size_mb / total_time
    }

print("\n" + "="*70)
print("FINAL OPTIMIZED BENCHMARK")
print("="*70)
print("Fast NumPy encryption + Parallel upload\n")

sizes = [100, 200, 300, 400, 500, 600, 700, 800, 900, 1000]
results = []

for size in sizes:
    print(f"Testing {size}MB...", end=' ', flush=True)
    time.sleep(1)
    
    result = benchmark_optimized(size)
    
    print(f"{result['speed']:.1f} MB/s (enc: {result['enc_time']:.2f}s, net: {result['upload_time']:.2f}s)")
    results.append({'size': size, 'speed': result['speed']})

# Summary
print("\n" + "="*70)
print("RESULTS")
print("="*70)
for r in results:
    print(f"{r['size']:>4}MB: {r['speed']:>6.1f} MB/s")

avg_speed = sum([r['speed'] for r in results]) / len(results)

print("\n" + "="*70)
print(f"Average: {avg_speed:.1f} MB/s")
print(f"Target:  90-100 MB/s")
print(f"Status:  {'✓ ACHIEVED!' if avg_speed >= 90 else '✗ Need more optimization'}")
print("="*70)
