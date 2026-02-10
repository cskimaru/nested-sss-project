#!/usr/bin/env python3
"""
Computational Overhead Analysis
Break down where time is spent in Nested SSS
"""
import os, sys, time, secrets, requests

os.environ.pop('HTTP_PROXY', None)
os.environ['NO_PROXY'] = '*'

sys.path.insert(0, '.')
from src.crypto.shamir_sss import ShamirSSS

def analyze_overhead(size_mb):
    """Detailed breakdown of computational overhead"""
    
    print(f"\nAnalyzing {size_mb}MB file...")
    print("="*70)
    
    # PHASE 1: File Reading
    t1 = time.time()
    data = os.urandom(size_mb * 1024 * 1024)
    file_read_time = time.time() - t1
    print(f"1. Data Generation:     {file_read_time:.3f}s ({size_mb/file_read_time:.1f} MB/s)")
    
    # PHASE 2: Data Splitting
    t2 = time.time()
    ps = len(data) // 9
    pieces = [data[i*ps:(i+1)*ps if i < 8 else len(data)] for i in range(9)]
    split_time = time.time() - t2
    print(f"2. Data Splitting:      {split_time:.3f}s")
    
    # PHASE 3: Key Generation
    t3 = time.time()
    keys = [secrets.token_bytes(32) for _ in range(9)]
    keygen_time = time.time() - t3
    print(f"3. Key Generation:      {keygen_time:.3f}s (9 keys)")
    
    # PHASE 4: Encryption
    t4 = time.time()
    enc = []
    for i in range(9):
        nonce = secrets.token_bytes(16)
        ks = (keys[i] * (len(pieces[i]) // 32 + 1))[:len(pieces[i])]
        enc.append(nonce + bytes(a ^ b for a, b in zip(pieces[i], ks)))
    encryption_time = time.time() - t4
    print(f"4. Encryption (XOR):    {encryption_time:.3f}s ({size_mb/encryption_time:.1f} MB/s)")
    
    # PHASE 5: SSS Key Splitting
    t5 = time.time()
    sss = ShamirSSS(threshold=2, total_shares=3)
    shares = [{} for _ in range(3)]
    for i, k in enumerate(keys):
        s = sss.split_secret(k)
        for c in range(3):
            shares[c][i] = s[c]
    sss_time = time.time() - t5
    print(f"5. SSS Key Splitting:   {sss_time:.3f}s (9 keys, 2-of-3)")
    
    # PHASE 6: Batching
    t6 = time.time()
    batches = []
    for c in range(3):
        idx = c * 3
        batch = b''
        for i in range(3):
            batch += len(enc[idx+i]).to_bytes(8, 'big') + enc[idx+i]
        batches.append(batch)
    batch_time = time.time() - t6
    print(f"6. Batching:            {batch_time:.3f}s")
    
    # PHASE 7: Network Upload
    t7 = time.time()
    urls = [
        f'http://133.16.241.50:9000/truenas-s3-01/overhead_{size_mb}.c0',
        f'http://133.16.241.50:9010/truenas-s3-02/overhead_{size_mb}.c1',
        f'http://133.16.241.50:9020/truenas-s3-03/overhead_{size_mb}.c2'
    ]
    
    s = requests.Session()
    s.trust_env = False
    s.proxies = {'http': None, 'https': None}
    
    for i in range(3):
        s.put(urls[i], data=batches[i], timeout=180)
    
    upload_time = time.time() - t7
    print(f"7. Network Upload:      {upload_time:.3f}s ({size_mb/upload_time:.1f} MB/s)")
    
    # TOTAL
    total_time = file_read_time + split_time + keygen_time + encryption_time + sss_time + batch_time + upload_time
    print("="*70)
    print(f"TOTAL TIME:             {total_time:.3f}s")
    print(f"OVERALL THROUGHPUT:     {size_mb/total_time:.1f} MB/s")
    
    # Percentages
    print("\n" + "="*70)
    print("TIME BREAKDOWN (Percentage)")
    print("="*70)
    print(f"Data Generation:    {(file_read_time/total_time*100):>5.1f}%")
    print(f"Data Splitting:     {(split_time/total_time*100):>5.1f}%")
    print(f"Key Generation:     {(keygen_time/total_time*100):>5.1f}%")
    print(f"Encryption:         {(encryption_time/total_time*100):>5.1f}%")
    print(f"SSS Splitting:      {(sss_time/total_time*100):>5.1f}%")
    print(f"Batching:           {(batch_time/total_time*100):>5.1f}%")
    print(f"Network Upload:     {(upload_time/total_time*100):>5.1f}%")
    print("="*70)
    
    # Computation vs Network
    computation_time = split_time + keygen_time + encryption_time + sss_time + batch_time
    print(f"\nCOMPUTATION:  {computation_time:.3f}s ({(computation_time/total_time*100):.1f}%)")
    print(f"NETWORK:      {upload_time:.3f}s ({(upload_time/total_time*100):.1f}%)")
    print(f"OVERHEAD:     {file_read_time:.3f}s ({(file_read_time/total_time*100):.1f}%)")
    
    return {
        'size': size_mb,
        'file_read': file_read_time,
        'split': split_time,
        'keygen': keygen_time,
        'encryption': encryption_time,
        'sss': sss_time,
        'batch': batch_time,
        'upload': upload_time,
        'total': total_time,
        'throughput': size_mb/total_time
    }

def run_overhead_analysis():
    print("\n" + "="*70)
    print("COMPUTATIONAL OVERHEAD ANALYSIS")
    print("="*70)
    print("Breaking down time spent in each phase\n")
    
    sizes = [100, 500, 1000]
    results = []
    
    for size in sizes:
        result = analyze_overhead(size)
        results.append(result)
        print()
    
    # Summary
    print("\n" + "="*70)
    print("SUMMARY ACROSS FILE SIZES")
    print("="*70)
    print(f"{'Size':<10} {'Encryption':<15} {'SSS':<15} {'Network':<15} {'Total'}")
    print("-"*70)
    
    for r in results:
        print(f"{r['size']:>4}MB    "
              f"{r['encryption']:.2f}s ({(r['encryption']/r['total']*100):.0f}%)    "
              f"{r['sss']:.2f}s ({(r['sss']/r['total']*100):.0f}%)    "
              f"{r['upload']:.2f}s ({(r['upload']/r['total']*100):.0f}%)    "
              f"{r['total']:.2f}s")
    
    print("\n" + "="*70)
    print("KEY INSIGHTS")
    print("="*70)
    
    # Calculate averages
    avg_enc_pct = sum([r['encryption']/r['total']*100 for r in results]) / len(results)
    avg_sss_pct = sum([r['sss']/r['total']*100 for r in results]) / len(results)
    avg_net_pct = sum([r['upload']/r['total']*100 for r in results]) / len(results)
    
    print(f"Average time distribution:")
    print(f"  Encryption: {avg_enc_pct:.1f}% of total time")
    print(f"  SSS:        {avg_sss_pct:.1f}% of total time")
    print(f"  Network:    {avg_net_pct:.1f}% of total time")
    print(f"\nBottleneck: {'Network' if avg_net_pct > avg_enc_pct else 'Encryption'}")
    print("="*70)
    
    # Save
    with open('computational_overhead.txt', 'w') as f:
        f.write("COMPUTATIONAL OVERHEAD ANALYSIS\n")
        f.write("="*70 + "\n\n")
        for r in results:
            f.write(f"\n{r['size']}MB File:\n")
            f.write(f"  Encryption:  {r['encryption']:.3f}s ({(r['encryption']/r['total']*100):.1f}%)\n")
            f.write(f"  SSS:         {r['sss']:.3f}s ({(r['sss']/r['total']*100):.1f}%)\n")
            f.write(f"  Network:     {r['upload']:.3f}s ({(r['upload']/r['total']*100):.1f}%)\n")
            f.write(f"  Total:       {r['total']:.3f}s\n")
            f.write(f"  Throughput:  {r['throughput']:.1f} MB/s\n")
    
    print("\n✓ Results saved to: computational_overhead.txt\n")

if __name__ == "__main__":
    run_overhead_analysis()
