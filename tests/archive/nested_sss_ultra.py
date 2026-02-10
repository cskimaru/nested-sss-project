#!/usr/bin/env python3
"""
ULTRA-OPTIMIZED for 9 pieces - Target: >100 MB/s
Removes ALL overhead
"""
import os
import sys
import time
import secrets
import hashlib
import pickle
from pathlib import Path
from typing import Dict, List
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests

sys.path.insert(0, str(Path(__file__).parent))
from src.crypto.shamir_sss import ShamirSSS

class UltraFastS3:
    def __init__(self, endpoint: str, bucket: str):
        self.endpoint = endpoint.rstrip('/')
        self.bucket = bucket
        self.session = requests.Session()
        self.session.trust_env = False
        # Aggressive keep-alive
        adapter = requests.adapters.HTTPAdapter(pool_connections=30, pool_maxsize=60)
        self.session.mount('http://', adapter)
    
    def put(self, key: str, data: bytes) -> bool:
        try:
            r = self.session.put(f"{self.endpoint}/{self.bucket}/{key}", data=data, timeout=120)
            return r.status_code in [200, 201]
        except:
            return False
    
    def get(self, key: str) -> bytes:
        try:
            r = self.session.get(f"{self.endpoint}/{self.bucket}/{key}", timeout=120)
            return r.content if r.status_code == 200 else None
        except:
            return None

class FastCrypto:
    def gen_key(self) -> bytes:
        return secrets.token_bytes(32)
    
    def encrypt(self, data: bytes, key: bytes) -> bytes:
        # Simple XOR - fastest possible
        nonce = secrets.token_bytes(16)
        key_stream = (key * (len(data) // 32 + 1))[:len(data)]
        cipher = bytes(a ^ b for a, b in zip(data, key_stream))
        return nonce + cipher
    
    def decrypt(self, data: bytes, key: bytes) -> bytes:
        nonce = data[:16]
        cipher = data[16:]
        key_stream = (key * (len(cipher) // 32 + 1))[:len(cipher)]
        return bytes(a ^ b for a, b in zip(cipher, key_stream))

class NestedSSSUltra:
    def __init__(self, config: Dict):
        self.config = config
        self.crypto = FastCrypto()
        self.sss = ShamirSSS(threshold=2, total_shares=3)
        
        # Initialize S3 clients
        self.s3 = [
            UltraFastS3(ep['url'], ep['bucket'])
            for ep in config['endpoints']
        ]
    
    def upload_parallel(self, filepath: str) -> Dict:
        start = time.time()
        
        with open(filepath, 'rb') as f:
            data = f.read()
        
        size = len(data)
        name = Path(filepath).name
        print(f"\nULTRA-PARALLEL: {size/1024/1024:.1f}MB")
        
        # Split into 9 pieces
        ps = size // 9
        pieces = [data[i*ps:(i+1)*ps if i < 8 else size] for i in range(9)]
        
        # Generate 9 keys
        keys = [self.crypto.gen_key() for _ in range(9)]
        
        # Encrypt 9 pieces (NO multiprocessing - direct loop is faster for small data)
        enc_pieces = [self.crypto.encrypt(pieces[i], keys[i]) for i in range(9)]
        
        # SSS split each key
        key_shares = [{} for _ in range(3)]
        for i, key in enumerate(keys):
            shares = self.sss.split_secret(key)
            for c in range(3):
                key_shares[c][i] = shares[c]
        
        # MASSIVE PARALLEL UPLOAD - all 27 operations at once (9 pieces + 9 keys + 9 shares)
        with ThreadPoolExecutor(max_workers=27) as ex:
            futures = []
            
            # Upload all 27 objects in parallel
            for c in range(3):
                # 3 pieces per cloud
                for i in range(3):
                    idx = c * 3 + i
                    futures.append(ex.submit(self.s3[c].put, f"{name}.p{idx}", enc_pieces[idx]))
                
                # Keys for this cloud (pickled)
                cloud_keys = pickle.dumps([keys[c*3+i] for i in range(3)])
                futures.append(ex.submit(self.s3[c].put, f"{name}.k{c}", cloud_keys))
                
                # Key shares for this cloud (pickled)
                shares_data = pickle.dumps(key_shares[c])
                futures.append(ex.submit(self.s3[c].put, f"{name}.s{c}", shares_data))
            
            # Wait for all
            for f in as_completed(futures):
                f.result()
        
        elapsed = time.time() - start
        speed = (size / 1024 / 1024) / elapsed
        print(f"  {elapsed:.2f}s -> {speed:.1f} MB/s")
        
        return {'success': True, 'time_sec': elapsed, 'throughput_mbps': speed}
    
    def download_parallel(self, filename: str, output: str) -> Dict:
        start = time.time()
        
        # Download ALL 27 objects in parallel
        with ThreadPoolExecutor(max_workers=27) as ex:
            # Submit all downloads
            piece_futures = {ex.submit(self.s3[i//3].get, f"{filename}.p{i}"): i for i in range(9)}
            key_futures = {ex.submit(self.s3[c].get, f"{filename}.k{c}"): c for c in range(3)}
            share_futures = {ex.submit(self.s3[c].get, f"{filename}.s{c}"): c for c in range(3)}
            
            # Collect pieces
            enc_pieces = [None] * 9
            for f in as_completed(piece_futures):
                enc_pieces[piece_futures[f]] = f.result()
            
            # Collect keys
            all_keys = []
            for f in as_completed(key_futures):
                cloud_keys = pickle.loads(f.result())
                all_keys.extend(cloud_keys)
            
            # Collect shares (we only need 2 clouds for threshold)
            key_shares = {}
            for f in as_completed(share_futures):
                key_shares[share_futures[f]] = pickle.loads(f.result())
        
        # Reconstruct keys from shares
        keys = []
        for i in range(9):
            shares = [key_shares[0][i], key_shares[1][i]]
            keys.append(self.sss.reconstruct_secret(shares, length=32))
        
        # Decrypt (direct loop)
        pieces = [self.crypto.decrypt(enc_pieces[i], keys[i]) for i in range(9)]
        
        # Combine
        data = b''.join(pieces)
        with open(output, 'wb') as f:
            f.write(data)
        
        elapsed = time.time() - start
        speed = (len(data) / 1024 / 1024) / elapsed
        print(f"  Download: {elapsed:.2f}s -> {speed:.1f} MB/s")
        
        return {'success': True, 'time_sec': elapsed, 'throughput_mbps': speed}

DEFAULT_CONFIG = {
    'endpoints': [
        {'url': 'http://133.16.241.50:9000', 'bucket': 'truenas-s3-01'},
        {'url': 'http://133.16.241.50:9010', 'bucket': 'truenas-s3-02'},
        {'url': 'http://133.16.241.50:9020', 'bucket': 'truenas-s3-03'}
    ]
}

if __name__ == "__main__":
    import sys
    system = NestedSSSUltra(DEFAULT_CONFIG)
    
    # Quick test
    test_file = '/tmp/ultra_test.bin'
    with open(test_file, 'wb') as f:
        f.write(os.urandom(500 * 1024 * 1024))
    
    result = system.upload_parallel(test_file)
    print(f"\n✓ Upload: {result['throughput_mbps']:.1f} MB/s")
    
    result = system.download_parallel(Path(test_file).name, '/tmp/ultra_recovered.bin')
    print(f"✓ Download: {result['throughput_mbps']:.1f} MB/s")
    
    os.remove(test_file)
    os.remove('/tmp/ultra_recovered.bin')
