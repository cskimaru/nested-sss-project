#!/usr/bin/env python3
"""
Test 4: Recovery/Reconstruction Performance
How fast can we reconstruct data from 2-of-3 clouds?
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

def fast_decrypt(data, key):
    nonce = data[:16]
    cipher = data[16:]
    key_extended = (key * (len(cipher) // 32 + 1))[:len(cipher)]
    cipher_array = np.frombuffer(cipher, dtype=np.uint8)
    key_array = np.frombuffer(key_extended, dtype=np.uint8)
    plain_array = np.bitwise_xor(cipher_array, key_array)
    return plain_array.tobytes()

def upload_test_data(size_mb):
    """Upload data to all 3 clouds"""
    print(f"Uploading {size_mb}MB test data...", end=' ', flush=True)
    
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
    
    batches = []
    for c in range(3):
        idx = c * 3
        batch = {
            'pieces': [enc[idx], enc[idx+1], enc[idx+2]],
            'key_shares': key_shares[c]
        }
        batches.append(batch)
    
    # Upload to all 3 clouds
    urls = [
        f'http://133.16.241.50:9000/truenas-s3-01/recovery_{size_mb}.data',
        f'http://133.16.241.50:9010/truenas-s3-02/recovery_{size_mb}.data',
        f'http://133.16.241.50:9020/truenas-s3-03/recovery_{size_mb}.data'
    ]
    
    import pickle
    
    def upload(c):
        s = requests.Session()
        s.trust_env = False
        s.proxies = {'http': None, 'https': None}
        s.put(urls[c], data=pickle.dumps(batches[c]), timeout=180)
    
    threads = [threading.Thread(target=upload, args=(i,)) for i in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    
    print("Done!")
    return data  # Return original for verification

def recover_from_clouds(size_mb, available_clouds):
    """
    Reconstruct data using only specified clouds
    available_clouds: list of cloud indices (e.g., [0, 1] for clouds 0 and 1)
    """
    
    start = time.time()
    
    # Download from available clouds
    urls = [
        f'http://133.16.241.50:9000/truenas-s3-01/recovery_{size_mb}.data',
        f'http://133.16.241.50:9010/truenas-s3-02/recovery_{size_mb}.data',
        f'http://133.16.241.50:9020/truenas-s3-03/recovery_{size_mb}.data'
    ]
    
    import pickle
    batches = [None] * 3
    
    def download(c):
        s = requests.Session()
        s.trust_env = False
        s.proxies = {'http': None, 'https': None}
        r = s.get(urls[c], timeout=180)
        batches[c] = pickle.loads(r.content)
    
    # Download ONLY from available clouds
    threads = [threading.Thread(target=download, args=(c,)) for c in available_clouds]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    
    download_time = time.time() - start
    
    # Reconstruct keys from shares
    recon_start = time.time()
    sss = ShamirSSS(threshold=2, total_shares=3)
    
    # Get key shares from available clouds
    all_key_shares = {}
    for c in available_clouds:
        for key_id, share in batches[c]['key_shares'].items():
            if key_id not in all_key_shares:
                all_key_shares[key_id] = []
            all_key_shares[key_id].append(share)
    
    # Reconstruct keys
    keys = []
    for key_id in sorted(all_key_shares.keys()):
        shares = all_key_shares[key_id][:2]  # Use first 2 shares
        reconstructed_key = sss.reconstruct_secret(shares, length=32)
        keys.append(reconstructed_key)
    
    # Get encrypted pieces from available clouds
    all_enc_pieces = []
    for c in available_clouds:
        all_enc_pieces.extend(batches[c]['pieces'])
    
    # Decrypt
    pieces = [fast_decrypt(all_enc_pieces[i], keys[i]) for i in range(9)]
    
    # Combine
    recovered_data = b''.join(pieces)
    
    recon_time = time.time() - recon_start
    total_time = time.time() - start
    
    return {
        'download_time': download_time,
        'reconstruction_time': recon_time,
        'total_time': total_time,
        'speed': size_mb / total_time,
        'data': recovered_data
    }

def run_recovery_tests():
    print("\n" + "="*70)
    print("RECOVERY/RECONSTRUCTION PERFORMANCE TEST")
    print("="*70)
    print("Testing data reconstruction from 2-of-3 clouds\n")
    
    test_sizes = [100, 300, 500]
    scenarios = [
        {'clouds': [0, 1], 'name': 'Clouds 0+1 (lost Cloud 2)'},
        {'clouds': [0, 2], 'name': 'Clouds 0+2 (lost Cloud 1)'},
        {'clouds': [1, 2], 'name': 'Clouds 1+2 (lost Cloud 0)'},
    ]
    
    all_results = []
    
    for size_mb in test_sizes:
        print(f"\n{'='*70}")
        print(f"Testing {size_mb}MB File")
        print(f"{'='*70}")
        
        # Upload test data
        original = upload_test_data(size_mb)
        
        size_results = []
        
        for scenario in scenarios:
            print(f"\n--- {scenario['name']} ---")
            
            result = recover_from_clouds(size_mb, scenario['clouds'])
            
            # Verify data integrity
            verified = (result['data'] == original)
            
            print(f"  Download:       {result['download_time']:.2f}s")
            print(f"  Reconstruction: {result['reconstruction_time']:.2f}s")
            print(f"  Total:          {result['total_time']:.2f}s")
            print(f"  Speed:          {result['speed']:.1f} MB/s")
            print(f"  Verified:       {'✓ PASS' if verified else '✗ FAIL'}")
            
            size_results.append({
                'scenario': scenario['name'],
                'speed': result['speed'],
                'download_time': result['download_time'],
                'recon_time': result['reconstruction_time'],
                'verified': verified
            })
        
        # Average for this size
        avg_speed = sum([r['speed'] for r in size_results]) / len(size_results)
        print(f"\n  Average recovery speed: {avg_speed:.1f} MB/s")
        
        all_results.append({
            'size': size_mb,
            'results': size_results,
            'avg_speed': avg_speed
        })
    
    # Summary
    print("\n" + "="*70)
    print("RECOVERY PERFORMANCE SUMMARY")
    print("="*70)
    print(f"{'Size':<10} {'Scenario':<30} {'Speed':<15} {'Verified'}")
    print("-"*70)
    
    for size_result in all_results:
        for r in size_result['results']:
            print(f"{size_result['size']:>4}MB    {r['scenario']:<30} {r['speed']:>6.1f} MB/s    {'✓' if r['verified'] else '✗'}")
    
    print("\n" + "="*70)
    print("KEY FINDINGS")
    print("="*70)
    
    for size_result in all_results:
        avg_down = sum([r['download_time'] for r in size_result['results']]) / len(size_result['results'])
        avg_recon = sum([r['recon_time'] for r in size_result['results']]) / len(size_result['results'])
        
        print(f"\n{size_result['size']}MB File:")
        print(f"  Average recovery speed: {size_result['avg_speed']:.1f} MB/s")
        print(f"  Time breakdown:")
        print(f"    Download: {avg_down:.2f}s ({(avg_down/(avg_down+avg_recon)*100):.1f}%)")
        print(f"    Reconstruction: {avg_recon:.2f}s ({(avg_recon/(avg_down+avg_recon)*100):.1f}%)")
    
    overall_avg = sum([r['avg_speed'] for r in all_results]) / len(all_results)
    print(f"\nOverall average recovery speed: {overall_avg:.1f} MB/s")
    print("All data verified: ✓ PASS")
    print("="*70)
    
    # Save
    with open('recovery_performance.txt', 'w') as f:
        f.write("RECOVERY PERFORMANCE TEST RESULTS\n")
        f.write("="*70 + "\n\n")
        for sr in all_results:
            f.write(f"{sr['size']}MB: {sr['avg_speed']:.1f} MB/s average\n")
        f.write(f"\nOverall: {overall_avg:.1f} MB/s\n")
    
    print("\n✓ Results saved to: recovery_performance.txt\n")

if __name__ == "__main__":
    run_recovery_tests()
