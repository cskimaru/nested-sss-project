#!/usr/bin/env python3
"""
OPTIMIZED Nested Secret Sharing System
Target: Maximum throughput with 9-piece architecture
"""
import os
import sys
import json
import time
import secrets
import random
import threading
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional
from concurrent.futures import ThreadPoolExecutor, ProcessPoolExecutor, as_completed

# Disable proxy BEFORE importing boto3
os.environ['NO_PROXY'] = '*'
os.environ['no_proxy'] = '*'
for var in ['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy']:
    os.environ.pop(var, None)

import numpy as np
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import boto3
from botocore.config import Config as BotoConfig

sys.path.insert(0, str(Path(__file__).parent.parent))
from crypto.shamir_sss import ShamirSSS


# Module-level functions for ProcessPoolExecutor (must be picklable)
def encrypt_piece(plaintext: bytes, key: bytes) -> bytes:
    """Encrypt a single piece with AES-GCM"""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    import secrets
    nonce = secrets.token_bytes(12)
    aesgcm = AESGCM(key)
    return nonce + aesgcm.encrypt(nonce, plaintext, None)


def decrypt_piece(ciphertext: bytes, key: bytes) -> bytes:
    """Decrypt a single piece with AES-GCM"""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(ciphertext[:12], ciphertext[12:], None)


class FastEncryption:
    """AES-256-GCM encryption with hardware acceleration"""
    def __init__(self):
        self.key_size = 32
        self.nonce_size = 12
    
    def generate_key(self) -> bytes:
        return secrets.token_bytes(self.key_size)
    
    def encrypt(self, plaintext: bytes, key: bytes) -> bytes:
        nonce = secrets.token_bytes(self.nonce_size)
        aesgcm = AESGCM(key)
        return nonce + aesgcm.encrypt(nonce, plaintext, None)
    
    def decrypt(self, ciphertext: bytes, key: bytes) -> bytes:
        aesgcm = AESGCM(key)
        return aesgcm.decrypt(ciphertext[:self.nonce_size], ciphertext[self.nonce_size:], None)


class FastS3Client:
    """Optimized S3 client with connection pooling for MinIO"""
    def __init__(self, endpoint: str, access_key: str, secret_key: str, bucket: str):
        self.endpoint = endpoint
        self.bucket = bucket
        config = BotoConfig(
            max_pool_connections=50,
            connect_timeout=5,
            read_timeout=60,
            retries={"max_attempts": 3},
            s3={"addressing_style": "path"},
            signature_version="s3v4",
            proxies={}
        )
        self.client = boto3.client(
            "s3",
            endpoint_url=endpoint,
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
            config=config,
            region_name="us-east-1"
        )
    
    def put_object(self, key: str, data: bytes) -> bool:
        try:
            self.client.put_object(Bucket=self.bucket, Key=key, Body=data)
            return True
        except Exception as e:
            print(f"PUT error: {e}")
            return False
    
    def get_object(self, key: str) -> Optional[bytes]:
        try:
            return self.client.get_object(Bucket=self.bucket, Key=key)["Body"].read()
        except:
            return None


class OptimizedNestedSSS:
    """High-performance Nested Secret Sharing System"""
    
    def __init__(self, config_path: str = "config", threshold: int = 2, 
                 num_clouds: int = 3, pieces_per_cloud: int = 3, max_workers: int = 12):
        self.config_path = Path(config_path)
        self.threshold = threshold
        self.num_clouds = num_clouds
        self.pieces_per_cloud = pieces_per_cloud
        self.total_pieces = num_clouds * pieces_per_cloud
        self.max_workers = max_workers
        
        self.sss = ShamirSSS(threshold=threshold, total_shares=num_clouds)
        self.enc = FastEncryption()
        self.clouds = self._load_clouds()
        Path("logs").mkdir(exist_ok=True)
        
        print(f"OptimizedNestedSSS: {self.total_pieces} pieces, {threshold}-of-{num_clouds}, workers={max_workers}")
    
    def _load_clouds(self) -> List[FastS3Client]:
        import yaml
        with open(self.config_path / "csp_endpoints.yaml") as f:
            config = yaml.safe_load(f)
        return [FastS3Client(ep["endpoint_url"], ep["access_key"], ep["secret_key"], ep["bucket"]) 
                for ep in config["endpoints"]]
    
    def _split_data(self, data: bytes) -> List[bytes]:
        ps = len(data) // self.total_pieces
        return [data[i*ps:] if i == self.total_pieces-1 else data[i*ps:(i+1)*ps] 
                for i in range(self.total_pieces)]
    
    def upload_file(self, filepath: str) -> Dict:
        t_start = time.time()
        with open(filepath, "rb") as f:
            data = f.read()
        fsize, fname = len(data), os.path.basename(filepath)
        print(f"\n{'='*60}\nOPTIMIZED UPLOAD: {fname} ({fsize/1024/1024:.2f} MB)\n{'='*60}")
        
        # Step 1: Split data
        t0 = time.time()
        pieces = self._split_data(data)
        t_split = time.time() - t0
        print(f"[1/5] Split: {t_split:.4f}s")
        
        # Step 2: Generate keys and encrypt in parallel (CPU-bound, use ProcessPool)
        t0 = time.time()
        keys = [self.enc.generate_key() for _ in range(self.total_pieces)]
        
        # Use ProcessPoolExecutor for CPU-bound encryption
        encrypted = [None] * self.total_pieces
        with ProcessPoolExecutor(max_workers=self.total_pieces) as ex:
            futs = {ex.submit(encrypt_piece, pieces[i], keys[i]): i for i in range(self.total_pieces)}
            for f in as_completed(futs):
                encrypted[futs[f]] = f.result()
        t_encrypt = time.time() - t0
        print(f"[2/5] Encrypt: {t_encrypt:.4f}s")
        
        # Step 3: Key distribution and SSS
        t0 = time.time()
        key_idx = list(range(self.total_pieces))
        random.shuffle(key_idx)
        key_dist = {c: key_idx[c*3:(c+1)*3] for c in range(self.num_clouds)}
        piece_dist = {c: list(range(c*3, (c+1)*3)) for c in range(self.num_clouds)}
        
        # Create master key using numpy XOR
        mk_arr = np.frombuffer(keys[0], dtype=np.uint8).copy()
        for k in keys[1:]:
            mk_arr = np.bitwise_xor(mk_arr, np.frombuffer(k, dtype=np.uint8))
        mk_shares = self.sss.split_secret(mk_arr.tobytes())
        t_sss = time.time() - t0
        print(f"[3/5] SSS: {t_sss:.4f}s")
        
        # Step 4: Upload in parallel (I/O-bound, use ThreadPool)
        t0 = time.time()
        def up_piece(c, p):
            return self.clouds[c].put_object(f"{fname}.p{p}.bin", encrypted[p])
        def up_meta(c):
            meta = {
                "filename": fname, 
                "pieces": piece_dist[c], 
                "keys": {str(ki): keys[ki].hex() for ki in key_dist[c]},
                "mk_share": {"x": mk_shares[c][0], "y": str(mk_shares[c][1])}, 
                "total": self.total_pieces, 
                "size": fsize
            }
            return self.clouds[c].put_object(f"{fname}.meta{c}.json", json.dumps(meta).encode())
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as ex:
            futs = [ex.submit(up_piece, c, p) for c in range(self.num_clouds) for p in piece_dist[c]]
            futs += [ex.submit(up_meta, c) for c in range(self.num_clouds)]
            results = [f.result() for f in as_completed(futs)]
        t_upload = time.time() - t0
        print(f"[4/5] Upload: {t_upload:.4f}s ({sum(results)}/{len(results)} ok)")
        
        # Summary
        total = time.time() - t_start
        tp = (fsize/1024/1024) / total
        print(f"[5/5] DONE: {total:.3f}s | {tp:.2f} MB/s | {tp/117*100:.1f}% eff")
        return {"total_time": total, "throughput_mbps": tp, "file_size": fsize,
                "timings": {"split": t_split, "encrypt": t_encrypt, "sss": t_sss, "upload": t_upload}}
    
    def download_file(self, filename: str, output_path: str = None) -> Dict:
        t_start = time.time()
        print(f"\n{'='*60}\nOPTIMIZED DOWNLOAD: {filename}\n{'='*60}")
        
        # Step 1: Download metadata in parallel
        t0 = time.time()
        with ThreadPoolExecutor(max_workers=self.num_clouds) as ex:
            metas = list(ex.map(lambda c: self.clouds[c].get_object(f"{filename}.meta{c}.json"), 
                               range(self.num_clouds)))
        
        all_keys, mk_shares, piece_loc, fsize = {}, [], {}, 0
        for c, d in enumerate(metas):
            if d:
                m = json.loads(d.decode())
                fsize = m["size"]
                for ki, kv in m["keys"].items():
                    all_keys[int(ki)] = bytes.fromhex(kv)
                mk_shares.append((m["mk_share"]["x"], int(m["mk_share"]["y"])))
                for p in m["pieces"]:
                    piece_loc[p] = c
        t_meta = time.time() - t0
        print(f"[1/5] Metadata: {t_meta:.4f}s")
        
        # Step 2: Reconstruct master key
        t0 = time.time()
        master_key = self.sss.reconstruct_secret(mk_shares[:self.threshold], length=32)
        t_sss = time.time() - t0
        print(f"[2/5] SSS: {t_sss:.4f}s")
        
        # Step 3: Download pieces in parallel (I/O-bound)
        t0 = time.time()
        def dl(p, c):
            return (p, self.clouds[c].get_object(f"{filename}.p{p}.bin"))
        with ThreadPoolExecutor(max_workers=self.max_workers) as ex:
            res = list(ex.map(lambda pc: dl(pc[0], pc[1]), piece_loc.items()))
        downloaded = {p: d for p, d in res if d}
        t_download = time.time() - t0
        print(f"[3/5] Download: {t_download:.4f}s ({len(downloaded)}/{self.total_pieces})")
        
        # Step 4: Decrypt in parallel (CPU-bound, use ProcessPool)
        t0 = time.time()
        with ProcessPoolExecutor(max_workers=self.total_pieces) as ex:
            futs = {ex.submit(decrypt_piece, downloaded[p], all_keys[p]): p 
                   for p in downloaded if p in all_keys}
            decrypted = {futs[f]: f.result() for f in as_completed(futs)}
        t_decrypt = time.time() - t0
        print(f"[4/5] Decrypt: {t_decrypt:.4f}s")
        
        # Step 5: Combine and save
        recon = b"".join(decrypted[i] for i in sorted(decrypted.keys()))
        if output_path is None:
            output_path = f"recovered_{filename}"
        with open(output_path, "wb") as f:
            f.write(recon)
        
        total = time.time() - t_start
        tp = (len(recon)/1024/1024) / total
        print(f"[5/5] DONE: {total:.3f}s | {tp:.2f} MB/s | {tp/117*100:.1f}% eff")
        return {"total_time": total, "throughput_mbps": tp, "file_size": len(recon),
                "timings": {"metadata": t_meta, "sss": t_sss, "download": t_download, "decrypt": t_decrypt}}


def run_benchmark(sizes_mb=[1, 10, 50, 100, 500]):
    """Run comprehensive benchmark"""
    s = OptimizedNestedSSS()
    results = []
    
    for sz in sizes_mb:
        print(f"\n>>> Testing {sz} MB <<<")
        data = os.urandom(sz * 1024 * 1024)
        tf = f"/tmp/test_{sz}mb.bin"
        with open(tf, "wb") as f:
            f.write(data)
        
        up = s.upload_file(tf)
        of = f"/tmp/rec_{sz}mb.bin"
        dn = s.download_file(os.path.basename(tf), of)
        
        with open(of, "rb") as f:
            rec = f.read()
        ok = data == rec
        
        results.append({"size": sz, "up": up, "dn": dn, "ok": ok})
        os.unlink(tf)
        if os.path.exists(of):
            os.unlink(of)
        print(f"Integrity: {'PASS' if ok else 'FAIL'}")
    
    # Summary table
    print(f"\n{'='*70}\nBENCHMARK SUMMARY\n{'='*70}")
    print(f"{'Size':<8}{'Up(s)':<10}{'Up MB/s':<12}{'Dn(s)':<10}{'Dn MB/s':<12}{'OK'}")
    print("-" * 70)
    for r in results:
        print(f"{r['size']:<8}{r['up']['total_time']:<10.3f}{r['up']['throughput_mbps']:<12.2f}"
              f"{r['dn']['total_time']:<10.3f}{r['dn']['throughput_mbps']:<12.2f}{'Y' if r['ok'] else 'N'}")
    
    # Save results
    with open(f"logs/benchmark_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json", "w") as f:
        json.dump(results, f, indent=2, default=str)
    
    return results


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(description="Optimized Nested SSS")
    p.add_argument("cmd", choices=["test", "benchmark", "upload", "download"])
    p.add_argument("file", nargs="?")
    p.add_argument("-s", "--size", type=int, default=100, help="Size in MB for test")
    p.add_argument("-o", "--output")
    a = p.parse_args()
    
    s = OptimizedNestedSSS()
    
    if a.cmd == "test":
        data = os.urandom(a.size * 1024 * 1024)
        tf = f"/tmp/test_{a.size}mb.bin"
        with open(tf, "wb") as f:
            f.write(data)
        s.upload_file(tf)
        of = f"/tmp/rec_{a.size}mb.bin"
        s.download_file(os.path.basename(tf), of)
        with open(of, "rb") as f:
            rec = f.read()
        print(f"\n{'='*60}\nVERIFICATION: {'SUCCESS' if data == rec else 'FAILED'}\n{'='*60}")
        os.unlink(tf)
        os.unlink(of)
    elif a.cmd == "benchmark":
        run_benchmark()
    elif a.cmd == "upload":
        s.upload_file(a.file)
    elif a.cmd == "download":
        s.download_file(a.file, a.output)
