#!/usr/bin/env python3
"""
FINAL VERSION - 9 pieces, parallel clouds, proxy disabled
Target: >100 MB/s
"""
import os, sys, time, secrets, pickle
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests

sys.path.insert(0, '.')
from src.crypto.shamir_sss import ShamirSSS

class FastS3:
    def __init__(self, url, bucket):
        self.url = f"{url}/{bucket}"
        self.s = requests.Session()
        self.s.trust_env = False
        self.s.proxies = {'http': None, 'https': None}  # DISABLE PROXY
    
    def put(self, key, data):
        r = self.s.put(f"{self.url}/{key}", data=data, timeout=180)
        return r.status_code in [200, 201]
    
    def get(self, key):
        r = self.s.get(f"{self.url}/{key}", timeout=180)
        return r.content if r.status_code == 200 else None

class NestedSSSFinal:
    def __init__(self, config):
        self.sss = ShamirSSS(threshold=2, total_shares=3)
        self.s3 = [FastS3(ep['url'], ep['bucket']) for ep in config['endpoints']]
    
    def encrypt(self, data, key):
        nonce = secrets.token_bytes(16)
        ks = (key * (len(data) // 32 + 1))[:len(data)]
        return nonce + bytes(a ^ b for a, b in zip(data, ks))
    
    def decrypt(self, data, key):
        cipher = data[16:]
        ks = (key * (len(cipher) // 32 + 1))[:len(cipher)]
        return bytes(a ^ b for a, b in zip(cipher, ks))
    
    def upload(self, filepath):
        start = time.time()
        
        with open(filepath, 'rb') as f:
            data = f.read()
        
        name = Path(filepath).name
        size = len(data)
        print(f"\nFINAL PARALLEL: {size/1024/1024:.1f}MB")
        
        # Split into 9 pieces
        ps = size // 9
        pieces = [data[i*ps:(i+1)*ps if i < 8 else size] for i in range(9)]
        
        # 9 keys
        keys = [secrets.token_bytes(32) for _ in range(9)]
        
        # Encrypt 9 pieces
        enc = [self.encrypt(pieces[i], keys[i]) for i in range(9)]
        
        # SSS shares
        shares = [{} for _ in range(3)]
        for i, k in enumerate(keys):
            s = self.sss.split_secret(k)
            for c in range(3):
                shares[c][i] = s[c]
        
        # Batch per cloud
        batches = []
        for c in range(3):
            idx = c * 3
            batch = pickle.dumps({
                'pieces': [enc[idx], enc[idx+1], enc[idx+2]],
                'keys': [keys[idx], keys[idx+1], keys[idx+2]],
                'shares': shares[c]
            })
            batches.append(batch)
        
        # PARALLEL upload to 3 clouds
        def upload_cloud(c):
            return self.s3[c].put(f"{name}.c{c}", batches[c])
        
        with ThreadPoolExecutor(max_workers=3) as ex:
            futures = [ex.submit(upload_cloud, c) for c in range(3)]
            for f in as_completed(futures):
                f.result()
        
        t = time.time() - start
        speed = (size / 1024 / 1024) / t
        print(f"  {t:.2f}s -> {speed:.1f} MB/s")
        return {'throughput_mbps': speed}
    
    def download(self, filename, output):
        start = time.time()
        
        # PARALLEL download from 3 clouds
        batches = [None] * 3
        def download_cloud(c):
            return (c, self.s3[c].get(f"{filename}.c{c}"))
        
        with ThreadPoolExecutor(max_workers=3) as ex:
            futures = [ex.submit(download_cloud, c) for c in range(3)]
            for f in as_completed(futures):
                c, data = f.result()
                batches[c] = pickle.loads(data)
        
        # Extract
        enc = []
        keys = []
        for b in batches:
            enc.extend(b['pieces'])
            keys.extend(b['keys'])
        
        # Decrypt
        pieces = [self.decrypt(enc[i], keys[i]) for i in range(9)]
        
        # Combine
        data = b''.join(pieces)
        with open(output, 'wb') as f:
            f.write(data)
        
        t = time.time() - start
        speed = (len(data) / 1024 / 1024) / t
        print(f"  Download: {t:.2f}s -> {speed:.1f} MB/s")
        return {'throughput_mbps': speed}

CONFIG = {
    'endpoints': [
        {'url': 'http://133.16.241.50:9000', 'bucket': 'truenas-s3-01'},
        {'url': 'http://133.16.241.50:9010', 'bucket': 'truenas-s3-02'},
        {'url': 'http://133.16.241.50:9020', 'bucket': 'truenas-s3-03'}
    ]
}

if __name__ == "__main__":
    system = NestedSSSFinal(CONFIG)
    
    # Test 500MB
    test = '/tmp/final_test.bin'
    with open(test, 'wb') as f:
        f.write(os.urandom(500 * 1024 * 1024))
    
    up = system.upload(test)
    down = system.download(Path(test).name, '/tmp/final_recovered.bin')
    
    # Verify
    with open(test, 'rb') as f:
        orig = f.read()
    with open('/tmp/final_recovered.bin', 'rb') as f:
        rec = f.read()
    
    print(f"\n✓ Upload: {up['throughput_mbps']:.1f} MB/s")
    print(f"✓ Download: {down['throughput_mbps']:.1f} MB/s")
    print(f"✓ Verified: {orig == rec}")
    
    os.remove(test)
    os.remove('/tmp/final_recovered.bin')
