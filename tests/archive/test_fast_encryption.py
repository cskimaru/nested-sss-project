#!/usr/bin/env python3
"""
Test with FAST encryption using NumPy
"""
import os, sys, time, secrets, requests
import numpy as np

os.environ.pop('HTTP_PROXY', None)
os.environ['NO_PROXY'] = '*'

sys.path.insert(0, '.')
from src.crypto.shamir_sss import ShamirSSS

def fast_encrypt(data, key):
    """Fast XOR using NumPy"""
    nonce = secrets.token_bytes(16)
    
    # Extend key
    key_extended = (key * (len(data) // 32 + 1))[:len(data)]
    
    # Fast XOR with NumPy
    data_array = np.frombuffer(data, dtype=np.uint8)
    key_array = np.frombuffer(key_extended, dtype=np.uint8)
    cipher_array = np.bitwise_xor(data_array, key_array)
    
    return nonce + cipher_array.tobytes()

def test_fast_encryption(size_mb):
    print(f"\nTesting {size_mb}MB with FAST encryption...")
    print("="*70)
    
    # Data prep
    t1 = time.time()
    data = os.urandom(size_mb * 1024 * 1024)
    ps = len(data) // 9
    pieces = [data[i*ps:(i+1)*ps if i < 8 else len(data)] for i in range(9)]
    prep_time = time.time() - t1
    print(f"1. Data Preparation: {prep_time:.3f}s")
    
    # Keys
    keys = [secrets.token_bytes(32) for _ in range(9)]
    
    # FAST Encryption
    t2 = time.time()
    enc = [fast_encrypt(pieces[i], keys[i]) for i in range(9)]
    enc_time = time.time() - t2
    print(f"2. Fast Encryption:  {enc_time:.3f}s ({size_mb/enc_time:.1f} MB/s) ✓")
    
    # SSS
    t3 = time.time()
    sss = ShamirSSS(threshold=2, total_shares=3)
    shares = [{} for _ in range(3)]
    for i, k in enumerate(keys):
        s = sss.split_secret(k)
        for c in range(3):
            shares[c][i] = s[c]
    sss_time = time.time() - t3
    print(f"3. SSS:              {sss_time:.3f}s")
    
    # Batch
    t4 = time.time()
    batches = []
    for c in range(3):
        idx = c * 3
        batch = b''
        for i in range(3):
            batch += len(enc[idx+i]).to_bytes(8, 'big') + enc[idx+i]
        batches.append(batch)
    batch_time = time.time() - t4
    print(f"4. Batching:         {batch_time:.3f}s")
    
    # Upload
    t5 = time.time()
    urls = [
        f'http://133.16.241.50:9000/truenas-s3-01/fast_{size_mb}.c0',
        f'http://133.16.241.50:9010/truenas-s3-02/fast_{size_mb}.c1',
        f'http://133.16.241.50:9020/truenas-s3-03/fast_{size_mb}.c2'
    ]
    
    s = requests.Session()
    s.trust_env = False
    s.proxies = {'http': None, 'https': None}
    
    for i in range(3):
        s.put(urls[i], data=batches[i], timeout=180)
    
    upload_time = time.time() - t5
    print(f"5. Network Upload:   {upload_time:.3f}s ({size_mb/upload_time:.1f} MB/s)")
    
    total = prep_time + enc_time + sss_time + batch_time + upload_time
    print("="*70)
    print(f"TOTAL: {total:.3f}s → {size_mb/total:.1f} MB/s")
    
    print(f"\nBreakdown:")
    print(f"  Encryption: {(enc_time/total*100):.1f}%")
    print(f"  Network:    {(upload_time/total*100):.1f}%")
    
    return size_mb/total

print("\n" + "="*70)
print("FAST ENCRYPTION TEST (with NumPy)")
print("="*70)

speeds = []
for size in [100, 500, 1000]:
    speed = test_fast_encryption(size)
    speeds.append(speed)

print("\n" + "="*70)
print(f"Average throughput: {sum(speeds)/len(speeds):.1f} MB/s")
print("="*70)
