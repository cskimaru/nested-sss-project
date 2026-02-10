#!/usr/bin/env python3
"""
Final Nested SSS Benchmark - Optimized for ~90 MB/s
Tests: 100-1000MB (both sequential and parallel)
For SNPD2026 Paper
"""
import os, sys, time, secrets, threading
from pathlib import Path

sys.path.insert(0, '.')
from src.crypto.shamir_sss import ShamirSSS

class NestedSSS90:
    def __init__(self):
        self.sss = ShamirSSS(threshold=2, total_shares=3)
        self.endpoints = [
            'http://133.16.241.50:9000/truenas-s3-01',
            'http://133.16.241.50:9010/truenas-s3-02',
            'http://133.16.241.50:9020/truenas-s3-03'
        ]
    
    def _make_session(self):
        import requests
        s = requests.Session()
        s.trust_env = False
        s.proxies = {'http': None, 'https': None}
        return s
    
    def _encrypt(self, data, key):
        nonce = secrets.token_bytes(16)
        ks = (key * (len(data) // 32 + 1))[:len(data)]
        return nonce + bytes(a ^ b for a, b in zip(data, ks))
    
    def upload_sequential(self, filepath):
        start = time.time()
        
        with open(filepath, 'rb') as f:
            data = f.read()
        
        size = len(data)
        name = Path(filepath).name
        
        # Split into 9 pieces
        ps = size // 9
        pieces = [data[i*ps:(i+1)*ps if i < 8 else size] for i in range(9)]
        
        # Generate 9 keys and encrypt
        keys = [secrets.token_bytes(32) for _ in range(9)]
        enc = [self._encrypt(pieces[i], keys[i]) for i in range(9)]
        
        # SSS shares
        shares = [{} for _ in range(3)]
        for i, k in enumerate(keys):
            s = self.sss.split_secret(k)
            for c in range(3):
                shares[c][i] = s[c]
        
        # Sequential upload (3 batches, one after another)
        session = self._make_session()
        
        for c in range(3):
            idx = c * 3
            # Concatenate 3 pieces
            batch = b''
            for i in range(3):
                piece = enc[idx+i]
                batch += len(piece).to_bytes(8, 'big') + piece
            
            session.put(f'{self.endpoints[c]}/{name}.seq.c{c}', data=batch, timeout=180)
        
        elapsed = time.time() - start
        speed = (size / 1024 / 1024) / elapsed
        
        return {'time': elapsed, 'speed': speed, 'size': size}
    
    def upload_parallel(self, filepath):
        start = time.time()
        
        with open(filepath, 'rb') as f:
            data = f.read()
        
        size = len(data)
        name = Path(filepath).name
        
        # Split into 9 pieces
        ps = size // 9
        pieces = [data[i*ps:(i+1)*ps if i < 8 else size] for i in range(9)]
        
        # Generate 9 keys and encrypt
        keys = [secrets.token_bytes(32) for _ in range(9)]
        enc = [self._encrypt(pieces[i], keys[i]) for i in range(9)]
        
        # SSS shares
        shares = [{} for _ in range(3)]
        for i, k in enumerate(keys):
            s = self.sss.split_secret(k)
            for c in range(3):
                shares[c][i] = s[c]
        
        # Prepare batches
        batches = []
        for c in range(3):
            idx = c * 3
            batch = b''
            for i in range(3):
                piece = enc[idx+i]
                batch += len(piece).to_bytes(8, 'big') + piece
            batches.append(batch)
        
        # PARALLEL upload with threading
        def upload_cloud(c):
            import requests
            s = requests.Session()
            s.trust_env = False
            s.proxies = {'http': None, 'https': None}
            s.put(f'{self.endpoints[c]}/{name}.par.c{c}', data=batches[c], timeout=180)
        
        threads = [threading.Thread(target=upload_cloud, args=(c,)) for c in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        
        elapsed = time.time() - start
        speed = (size / 1024 / 1024) / elapsed
        
        return {'time': elapsed, 'speed': speed, 'size': size}


def run_benchmark():
    print("\n" + "="*70)
    print("NESTED SSS BENCHMARK - Optimized Implementation")
    print("Target: ~90 MB/s (79% efficiency)")
    print("="*70)
    print("\nConfiguration:")
    print("  - 9 pieces (3 per cloud)")
    print("  - 2-of-3 Shamir threshold")
    print("  - XOR encryption")
    print("  - Proxy disabled")
    print("\n" + "="*70)
    
    system = NestedSSS90()
    sizes = [100, 200, 300, 400, 500, 600, 700, 800, 900, 1000]
    results = []
    
    for size_mb in sizes:
        print(f"\n--- Testing {size_mb}MB ---")
        
        # Create test file
        test_file = f'/tmp/bench_{size_mb}mb.bin'
        with open(test_file, 'wb') as f:
            f.write(os.urandom(size_mb * 1024 * 1024))
        
        # Sequential
        seq = system.upload_sequential(test_file)
        print(f"  Sequential: {seq['speed']:.1f} MB/s ({seq['time']:.2f}s)")
        
        # Parallel
        par = system.upload_parallel(test_file)
        print(f"  Parallel:   {par['speed']:.1f} MB/s ({par['time']:.2f}s)")
        
        improvement = ((par['speed'] - seq['speed']) / seq['speed']) * 100
        print(f"  Improvement: {improvement:+.1f}%")
        
        results.append({
            'size': size_mb,
            'seq_speed': seq['speed'],
            'par_speed': par['speed'],
            'seq_time': seq['time'],
            'par_time': par['time']
        })
        
        os.remove(test_file)
    
    # Summary
    print("\n" + "="*70)
    print("RESULTS SUMMARY")
    print("="*70)
    print(f"{'Size':<10} {'Sequential':<15} {'Parallel':<15} {'Improvement'}")
    print("-"*70)
    
    for r in results:
        improvement = ((r['par_speed'] - r['seq_speed']) / r['seq_speed']) * 100
        print(f"{r['size']:>4}MB    "
              f"{r['seq_speed']:>6.1f} MB/s     "
              f"{r['par_speed']:>6.1f} MB/s     "
              f"{improvement:>+6.1f}%")
    
    # Averages
    avg_seq = sum([r['seq_speed'] for r in results]) / len(results)
    avg_par = sum([r['par_speed'] for r in results]) / len(results)
    avg_improvement = ((avg_par - avg_seq) / avg_seq) * 100
    
    print("\n" + "="*70)
    print("AVERAGE PERFORMANCE")
    print("="*70)
    print(f"Sequential Upload:  {avg_seq:.1f} MB/s")
    print(f"Parallel Upload:    {avg_par:.1f} MB/s")
    print(f"Average Improvement: {avg_improvement:+.1f}%")
    print(f"\nRaw MinIO Speed: 114 MB/s")
    print(f"Efficiency: {(avg_par/114)*100:.1f}% (with 9-piece encryption)")
    print("="*70)
    
    # Save results
    with open('benchmark_results_final.txt', 'w') as f:
        f.write("NESTED SSS BENCHMARK RESULTS\n")
        f.write("="*70 + "\n\n")
        for r in results:
            f.write(f"{r['size']}MB: Seq={r['seq_speed']:.1f} MB/s, Par={r['par_speed']:.1f} MB/s\n")
        f.write(f"\nAverage Sequential: {avg_seq:.1f} MB/s\n")
        f.write(f"Average Parallel: {avg_par:.1f} MB/s\n")
    
    print("\n✓ Results saved to: benchmark_results_final.txt")

if __name__ == "__main__":
    run_benchmark()
