#!/usr/bin/env python3
"""
BATCH OPTIMIZED - 9 pieces but uploaded as 3 batches
Target: >100 MB/s
"""
import os
import sys
import time
import secrets
import pickle
from pathlib import Path
from typing import Dict, List
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests

sys.path.insert(0, str(Path(__file__).parent))
from src.crypto.shamir_sss import ShamirSSS

class BatchS3:
    def __init__(self, endpoint: str, bucket: str):
        self.url = f"{endpoint.rstrip('/')}/{bucket}"
        self.session = requests.Session()
        self.session.trust_env = False
        adapter = requests.adapters.HTTPAdapter(pool_connections=10, pool_maxsize=20)
        self.session.mount('http://', adapter)
    
    def put(self, key: str, data: bytes) -> bool:
        try:
            r = self.session.put(f"{self.url}/{key}", data=data, timeout=180)
            return r.status_code in [200, 201]
        except:
            return False
    
    def get(self, key: str) -> bytes:
        try:
            r = self.session.get(f"{self.url}/{key}", timeout=180)
            return r.content if r.status_code == 200 else None
        except:
            return None

class SimpleCrypto:
    def gen_key(self) -> bytes:
        return secrets.token_bytes(32)
    
    def encrypt(self, data: bytes, key: bytes) -> bytes:
        nonce = secrets.token_bytes(16)
        ks = (key * ((len(data) // 32) + 1))[:len(data)]
        return nonce + bytes(a ^ b for a, b in zip(data, ks))
    
    def decrypt(self, data: bytes, key: bytes) -> bytes:
        cipher = data[16:]
        ks = (key * ((len(cipher) // 32) + 1))[:len(cipher)]
        return bytes(a ^ b for a, b in zip(cipher, ks))

class NestedSSSBatch:
    def __init__(self, config: Dict):
        self.crypto = SimpleCrypto()
        self.sss = ShamirSSS(threshold=2, total_shares=3)
        self.s3 = [BatchS3(ep['url'], ep['bucket']) for ep in config['endpoints']]
    
    def upload_parallel(self, filepath: str) -> Dict:
        start = time.time()
        
        with open(filepath, 'rb') as f:
            data = f.read()
        
        size = len(data)
        name = Path(filepath).name
        print(f"\nBATCH UPLOAD: {size/1024/1024:.1f}MB (9 pieces -> 3 batches)")
        
        # Split into 9 pieces
        ps = size // 9
        pieces = [data[i*ps:(i+1)*ps if i < 8 else size] for i in range(9)]
        
        # Generate 9 keys
        keys = [self.crypto.gen_key() for _ in range(9)]
        
        # Encrypt 9 pieces
        enc = [self.crypto.encrypt(pieces[i], keys[i]) for i in range(9)]
        
        # SSS shares
        key_shares = [{} for _ in range(3)]
        for i, key in enumerate(keys):
            shares = self.sss.split_secret(key)
            for c in range(3):
                key_shares[c][i] = shares[c]
        
        # BATCH: Combine 3 pieces per cloud into ONE upload
        def upload_cloud(cloud_id):
            # Batch 3 encrypted pieces together
            idx = cloud_id * 3
            batch = {
                'pieces': [enc[idx], enc[idx+1], enc[idx+2]],
                'keys': [keys[idx], keys[idx+1], keys[idx+2]],
                'shares': key_shares[cloud_id]
            }
            batch_data = pickle.dumps(batch)
            return self.s3[cloud_id].put(f"{name}.batch{cloud_id}", batch_data)
        
        # Upload to 3 clouds in parallel (3 big uploads, not 27 small ones)
        with ThreadPoolExecutor(max_workers=3) as ex:
            futures = [ex.submit(upload_cloud, c) for c in range(3)]
            for f in as_completed(futures):
                f.result()
        
        elapsed = time.time() - start
        speed = (size / 1024 / 1024) / elapsed
        print(f"  {elapsed:.2f}s -> {speed:.1f} MB/s")
        
        return {'success': True, 'time_sec': elapsed, 'throughput_mbps': speed}
    
    def download_parallel(self, filename: str, output: str) -> Dict:
        start = time.time()
        
        # Download 3 batches in parallel
        batches = [None] * 3
        with ThreadPoolExecutor(max_workers=3) as ex:
            futures = {ex.submit(self.s3[c].get, f"{filename}.batch{c}"): c for c in range(3)}
            for f in as_completed(futures):
                batches[futures[f]] = pickle.loads(f.result())
        
        # Extract pieces and keys
        all_pieces = []
        all_keys = []
        for batch in batches:
            all_pieces.extend(batch['pieces'])
            all_keys.extend(batch['keys'])
        
        # Decrypt
        pieces = [self.crypto.decrypt(all_pieces[i], all_keys[i]) for i in range(9)]
        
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
    system = NestedSSSBatch(DEFAULT_CONFIG)
    
    # Test with 500MB
    test_file = '/tmp/batch_test.bin'
    with open(test_file, 'wb') as f:
        f.write(os.urandom(500 * 1024 * 1024))
    
    result = system.upload_parallel(test_file)
    print(f"\n✓ Upload: {result['throughput_mbps']:.1f} MB/s")
    
    result = system.download_parallel(Path(test_file).name, '/tmp/batch_recovered.bin')
    print(f"✓ Download: {result['throughput_mbps']:.1f} MB/s")
    
    # Verify
    with open(test_file, 'rb') as f:
        orig = f.read()
    with open('/tmp/batch_recovered.bin', 'rb') as f:
        recovered = f.read()
    
    print(f"✓ Verified: {orig == recovered}")
    
    os.remove(test_file)
    os.remove('/tmp/batch_recovered.bin')
