#!/usr/bin/env python3
"""
COMPLETE Nested SSS Benchmark - Sequential vs Parallel
"""
import os, sys, time, secrets, threading

# Disable proxy
os.environ.pop('HTTP_PROXY', None)
os.environ.pop('http_proxy', None)
os.environ['NO_PROXY'] = '*'

sys.path.insert(0, '.')
from src.crypto.shamir_sss import ShamirSSS
import requests

def upload_sequential(size_mb):
    """Sequential upload - one cloud at a time"""
    
    # Create and encrypt data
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
    
    # Batch per cloud
    batches = []
    for c in range(3):
        idx = c * 3
        batch = b''
        for i in range(3):
            batch += len(enc[idx+i]).to_bytes(8, 'big') + enc[idx+i]
        batches.append(batch)
    
    # Sequential upload
    urls = [
        f'http://133.16.241.50:9000/truenas-s3-01/seq_{size_mb}.c0',
        f'http://133.16.241.50:9010/truenas-s3-02/seq_{size_mb}.c1',
        f'http://133.16.241.50:9020/truenas-s3-03/seq_{size_mb}.c2'
    ]
    
    s = requests.Session()
    s.trust_env = False
    s.proxies = {'http': None, 'https': None}
    
    start = time.time()
    for i in range(3):
        s.put(urls[i], data=batches[i], timeout=180)
    
    elapsed = time.time() - start
    return size_mb / elapsed

def upload_parallel(size_mb):
    """Parallel upload - all clouds at once"""
    
    # Create and encrypt data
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
    
    # Batch per cloud
    batches = []
    for c in range(3):
        idx = c * 3
        batch = b''
        for i in range(3):
            batch += len(enc[idx+i]).to_bytes(8, 'big') + enc[idx+i]
        batches.append(batch)
    
    # Parallel upload
    urls = [
        f'http://133.16.241.50:9000/truenas-s3-01/par_{size_mb}.c0',
        f'http://133.16.241.50:9010/truenas-s3-02/par_{size_mb}.c1',
        f'http://133.16.241.50:9020/truenas-s3-03/par_{size_mb}.c2'
    ]
    
    def upload(c):
        s = requests.Session()
        s.trust_env = False
        s.proxies = {'http': None, 'https': None}
        s.put(urls[c], data=batches[c], timeout=180)
    
    start = time.time()
    threads = [threading.Thread(target=upload, args=(i,)) for i in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    
    elapsed = time.time() - start
    return size_mb / elapsed

def run_benchmark():
    print("\n" + "="*70)
    print("NESTED SSS COMPLETE BENCHMARK")
    print("="*70)
    print("Architecture: 9 pieces, 2-of-3 threshold, XOR encryption")
    print("Testing: Sequential vs Parallel")
    print("="*70)
    
    sizes = [100, 200, 300, 400, 500, 600, 700, 800, 900, 1000]
    results = []
    
    for size_mb in sizes:
        print(f"\n--- {size_mb}MB ---")
        
        # Sequential
        print("  Sequential...", end=' ', flush=True)
        time.sleep(2)  # Wait 2 seconds between tests
        seq_speed = upload_sequential(size_mb)
        print(f"{seq_speed:.1f} MB/s")
        
        # Parallel
        print("  Parallel...", end=' ', flush=True)
        time.sleep(2)  # Wait 2 seconds between tests
        par_speed = upload_parallel(size_mb)
        print(f"{par_speed:.1f} MB/s")
        
        improvement = ((par_speed - seq_speed) / seq_speed) * 100
        print(f"  Improvement: {improvement:+.1f}%")
        
        results.append({
            'size': size_mb,
            'seq': seq_speed,
            'par': par_speed,
            'improvement': improvement
        })
    
    # Summary
    print("\n" + "="*70)
    print("RESULTS SUMMARY")
    print("="*70)
    print(f"{'Size':<10} {'Sequential':<15} {'Parallel':<15} {'Improvement'}")
    print("-"*70)
    
    for r in results:
        print(f"{r['size']:>4}MB    "
              f"{r['seq']:>6.1f} MB/s     "
              f"{r['par']:>6.1f} MB/s     "
              f"{r['improvement']:>+6.1f}%")
    
    avg_seq = sum([r['seq'] for r in results]) / len(results)
    avg_par = sum([r['par'] for r in results]) / len(results)
    avg_imp = sum([r['improvement'] for r in results]) / len(results)
    
    print("\n" + "="*70)
    print("AVERAGE PERFORMANCE")
    print("="*70)
    print(f"Sequential: {avg_seq:.1f} MB/s")
    print(f"Parallel:   {avg_par:.1f} MB/s")
    print(f"Improvement: {avg_imp:+.1f}%")
    print(f"\nRaw MinIO: 114 MB/s")
    print(f"Parallel Efficiency: {(avg_par/114)*100:.1f}%")
    print("="*70)
    
    # Save
    with open('complete_results.txt', 'w') as f:
        f.write("NESTED SSS BENCHMARK - Sequential vs Parallel\n")
        f.write("="*70 + "\n\n")
        f.write(f"{'Size':<10} {'Sequential':<15} {'Parallel':<15} {'Improvement'}\n")
        f.write("-"*70 + "\n")
        for r in results:
            f.write(f"{r['size']:>4}MB    {r['seq']:>6.1f} MB/s     "
                   f"{r['par']:>6.1f} MB/s     {r['improvement']:>+6.1f}%\n")
        f.write(f"\nAverage Sequential: {avg_seq:.1f} MB/s\n")
        f.write(f"Average Parallel: {avg_par:.1f} MB/s\n")
        f.write(f"Average Improvement: {avg_imp:+.1f}%\n")
        f.write(f"Parallel Efficiency: {(avg_par/114)*100:.1f}%\n")
    
    print("\n✓ Results saved to: complete_results.txt\n")

if __name__ == "__main__":
    run_benchmark()
