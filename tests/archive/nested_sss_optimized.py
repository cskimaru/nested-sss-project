#!/usr/bin/env python3
"""
OPTIMIZED Nested Secret Sharing - Target: >100 MB/s
"""

import os
import sys
import time
import secrets
import hashlib
import pickle
from pathlib import Path
from typing import Dict, List
from multiprocessing import Pool, cpu_count
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

sys.path.insert(0, str(Path(__file__).parent))

from src.crypto.shamir_sss import ShamirSSS

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False


class OptimizedS3Client:
    """S3 client with connection pooling"""
    
    def __init__(self, endpoint: str, access_key: str, secret_key: str, bucket: str):
        self.endpoint = endpoint.rstrip('/')
        self.bucket = bucket
        
        self.session = requests.Session()
        self.session.trust_env = False
        
        retry_strategy = Retry(
            total=3,
            backoff_factor=0.1,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["HEAD", "GET", "PUT", "DELETE", "OPTIONS", "TRACE"]
        )
        
        adapter = HTTPAdapter(
            pool_connections=20,
            pool_maxsize=40,
            max_retries=retry_strategy
        )
        self.session.mount('http://', adapter)
        self.session.mount('https://', adapter)
    
    def put_object(self, key: str, data: bytes) -> bool:
        url = f"{self.endpoint}/{self.bucket}/{key}"
        try:
            response = self.session.put(
                url,
                data=data,
                headers={
                    'Content-Type': 'application/octet-stream',
                    'Content-Length': str(len(data))
                },
                timeout=60
            )
            return response.status_code in [200, 201]
        except:
            return False
    
    def get_object(self, key: str) -> bytes:
        url = f"{self.endpoint}/{self.bucket}/{key}"
        try:
            response = self.session.get(url, timeout=60)
            if response.status_code == 200:
                return response.content
            return None
        except:
            return None


class FastEncryption:
    """Optimized encryption - BINARY output only"""
    
    def __init__(self):
        self.key_size = 32
        self.nonce_size = 12 if HAS_CRYPTO else 16
    
    def generate_key(self) -> bytes:
        return secrets.token_bytes(self.key_size)
    
    def encrypt(self, plaintext: bytes, key: bytes) -> bytes:
        if HAS_CRYPTO:
            nonce = secrets.token_bytes(self.nonce_size)
            aesgcm = AESGCM(key)
            ciphertext = aesgcm.encrypt(nonce, plaintext, None)
            return nonce + ciphertext
        else:
            nonce = secrets.token_bytes(self.nonce_size)
            extended_key = self._extend_key(key, len(plaintext))
            ciphertext = bytes(a ^ b for a, b in zip(plaintext, extended_key))
            return nonce + ciphertext
    
    def decrypt(self, ciphertext: bytes, key: bytes) -> bytes:
        if HAS_CRYPTO:
            nonce = ciphertext[:self.nonce_size]
            actual_ciphertext = ciphertext[self.nonce_size:]
            aesgcm = AESGCM(key)
            return aesgcm.decrypt(nonce, actual_ciphertext, None)
        else:
            nonce = ciphertext[:self.nonce_size]
            actual_ciphertext = ciphertext[self.nonce_size:]
            extended_key = self._extend_key(key, len(actual_ciphertext))
            return bytes(a ^ b for a, b in zip(actual_ciphertext, extended_key))
    
    def _extend_key(self, key: bytes, length: int) -> bytes:
        extended = b''
        current = key
        while len(extended) < length:
            current = hashlib.sha256(current).digest()
            extended += current
        return extended[:length]


def encrypt_piece_worker(args):
    piece_idx, piece_data, key = args
    enc = FastEncryption()
    encrypted = enc.encrypt(piece_data, key)
    return (piece_idx, encrypted)


def decrypt_piece_worker(args):
    piece_idx, enc_data, key = args
    enc = FastEncryption()
    decrypted = enc.decrypt(enc_data, key)
    return (piece_idx, decrypted)


class NestedSSSOptimized:
    """Optimized Nested SSS - Target >100 MB/s"""
    
    def __init__(self, config: Dict, max_workers: int = 15):
        self.config = config
        self.max_workers = max_workers
        self.num_clouds = 3
        self.threshold = 2
        self.pieces_per_cloud = 3
        self.total_pieces = 9
        
        self.sss = ShamirSSS(threshold=self.threshold, total_shares=self.num_clouds)
        self.enc = FastEncryption()
        self.clouds = self._init_clouds()
        
        self.cpu_pool = Pool(processes=min(cpu_count(), 9))
    
    def _init_clouds(self) -> List[OptimizedS3Client]:
        clouds = []
        for ep in self.config['endpoints']:
            client = OptimizedS3Client(
                endpoint=ep['url'],
                access_key=ep['access_key'],
                secret_key=ep['secret_key'],
                bucket=ep['bucket']
            )
            clouds.append(client)
        return clouds
    
    def _split_data(self, data: bytes) -> List[bytes]:
        piece_size = len(data) // self.total_pieces
        pieces = []
        for i in range(self.total_pieces):
            start = i * piece_size
            if i == self.total_pieces - 1:
                pieces.append(data[start:])
            else:
                pieces.append(data[start:start + piece_size])
        return pieces
    
    def upload_file_sequential_optimized(self, filepath: str) -> Dict:
        start_time = time.time()
        
        with open(filepath, 'rb') as f:
            data = f.read()
        
        file_size = len(data)
        filename = Path(filepath).name
        
        print(f"\nOPTIMIZED SEQUENTIAL: {file_size/1024/1024:.1f}MB")
        
        pieces = self._split_data(data)
        keys = [self.enc.generate_key() for _ in range(self.total_pieces)]
        
        encrypt_args = [(i, pieces[i], keys[i]) for i in range(self.total_pieces)]
        encrypted_results = self.cpu_pool.map(encrypt_piece_worker, encrypt_args)
        encrypted_pieces = [None] * self.total_pieces
        for idx, enc_data in encrypted_results:
            encrypted_pieces[idx] = enc_data
        
        cloud_key_shares = self._split_keys_with_sss(keys)
        
        for cloud_id in range(self.num_clouds):
            start_idx = cloud_id * self.pieces_per_cloud
            
            for i in range(self.pieces_per_cloud):
                piece_idx = start_idx + i
                self.clouds[cloud_id].put_object(f"{filename}.p{piece_idx}.bin", encrypted_pieces[piece_idx])
            
            keys_data = pickle.dumps([keys[start_idx + i] for i in range(self.pieces_per_cloud)])
            self.clouds[cloud_id].put_object(f"{filename}.k{cloud_id}.bin", keys_data)
            
            shares_data = pickle.dumps(cloud_key_shares[cloud_id])
            self.clouds[cloud_id].put_object(f"{filename}.s{cloud_id}.bin", shares_data)
        
        total_time = time.time() - start_time
        throughput = (file_size / 1024 / 1024) / total_time
        
        print(f"  {total_time:.2f}s -> {throughput:.1f} MB/s")
        
        return {
            'success': True,
            'method': 'sequential_optimized',
            'time_sec': round(total_time, 4),
            'throughput_mbps': round(throughput, 2)
        }
    
    def upload_file_parallel_optimized(self, filepath: str) -> Dict:
        start_time = time.time()
        
        with open(filepath, 'rb') as f:
            data = f.read()
        
        file_size = len(data)
        filename = Path(filepath).name
        
        print(f"\nOPTIMIZED PARALLEL: {file_size/1024/1024:.1f}MB")
        
        pieces = self._split_data(data)
        keys = [self.enc.generate_key() for _ in range(self.total_pieces)]
        
        encrypt_args = [(i, pieces[i], keys[i]) for i in range(self.total_pieces)]
        encrypted_results = self.cpu_pool.map(encrypt_piece_worker, encrypt_args)
        encrypted_pieces = [None] * self.total_pieces
        for idx, enc_data in encrypted_results:
            encrypted_pieces[idx] = enc_data
        
        cloud_key_shares = self._split_keys_with_sss(keys)
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = []
            
            for cloud_id in range(self.num_clouds):
                start_idx = cloud_id * self.pieces_per_cloud
                
                for i in range(self.pieces_per_cloud):
                    piece_idx = start_idx + i
                    futures.append(
                        executor.submit(self.clouds[cloud_id].put_object,
                                      f"{filename}.p{piece_idx}.bin", encrypted_pieces[piece_idx])
                    )
                
                keys_data = pickle.dumps([keys[start_idx + i] for i in range(self.pieces_per_cloud)])
                futures.append(
                    executor.submit(self.clouds[cloud_id].put_object,
                                  f"{filename}.k{cloud_id}.bin", keys_data)
                )
                
                shares_data = pickle.dumps(cloud_key_shares[cloud_id])
                futures.append(
                    executor.submit(self.clouds[cloud_id].put_object,
                                  f"{filename}.s{cloud_id}.bin", shares_data)
                )
            
            for future in as_completed(futures):
                future.result()
        
        total_time = time.time() - start_time
        throughput = (file_size / 1024 / 1024) / total_time
        
        print(f"  {total_time:.2f}s -> {throughput:.1f} MB/s")
        
        return {
            'success': True,
            'method': 'parallel_optimized',
            'time_sec': round(total_time, 4),
            'throughput_mbps': round(throughput, 2)
        }
    
    def download_file_sequential_optimized(self, filename: str, output_path: str) -> Dict:
        start_time = time.time()
        
        cloud_key_shares = {}
        for cloud_id in range(self.num_clouds):
            data = self.clouds[cloud_id].get_object(f"{filename}.s{cloud_id}.bin")
            if data:
                cloud_key_shares[cloud_id] = pickle.loads(data)
        
        keys = self._reconstruct_keys_from_shares(cloud_key_shares)
        
        encrypted_pieces = []
        for piece_idx in range(self.total_pieces):
            cloud_id = piece_idx // self.pieces_per_cloud
            encrypted_pieces.append(
                self.clouds[cloud_id].get_object(f"{filename}.p{piece_idx}.bin")
            )
        
        decrypt_args = [(i, encrypted_pieces[i], keys[i]) for i in range(self.total_pieces)]
        decrypted_results = self.cpu_pool.map(decrypt_piece_worker, decrypt_args)
        decrypted_pieces = [None] * self.total_pieces
        for idx, dec_data in decrypted_results:
            decrypted_pieces[idx] = dec_data
        
        data = b''.join(decrypted_pieces)
        with open(output_path, 'wb') as f:
            f.write(data)
        
        total_time = time.time() - start_time
        throughput = (len(data) / 1024 / 1024) / total_time
        
        print(f"  Download: {total_time:.2f}s -> {throughput:.1f} MB/s")
        
        return {
            'success': True,
            'method': 'sequential_optimized',
            'time_sec': round(total_time, 4),
            'throughput_mbps': round(throughput, 2)
        }
    
    def download_file_parallel_optimized(self, filename: str, output_path: str) -> Dict:
        start_time = time.time()
        
        cloud_key_shares = {}
        with ThreadPoolExecutor(max_workers=3) as executor:
            futures = {}
            for cloud_id in range(self.num_clouds):
                future = executor.submit(self.clouds[cloud_id].get_object, 
                                       f"{filename}.s{cloud_id}.bin")
                futures[future] = cloud_id
            
            for future in as_completed(futures):
                cloud_id = futures[future]
                data = future.result()
                if data:
                    cloud_key_shares[cloud_id] = pickle.loads(data)
        
        keys = self._reconstruct_keys_from_shares(cloud_key_shares)
        
        encrypted_pieces = [None] * self.total_pieces
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {}
            for piece_idx in range(self.total_pieces):
                cloud_id = piece_idx // self.pieces_per_cloud
                future = executor.submit(self.clouds[cloud_id].get_object, 
                                       f"{filename}.p{piece_idx}.bin")
                futures[future] = piece_idx
            
            for future in as_completed(futures):
                piece_idx = futures[future]
                encrypted_pieces[piece_idx] = future.result()
        
        decrypt_args = [(i, encrypted_pieces[i], keys[i]) for i in range(self.total_pieces)]
        decrypted_results = self.cpu_pool.map(decrypt_piece_worker, decrypt_args)
        decrypted_pieces = [None] * self.total_pieces
        for idx, dec_data in decrypted_results:
            decrypted_pieces[idx] = dec_data
        
        data = b''.join(decrypted_pieces)
        with open(output_path, 'wb') as f:
            f.write(data)
        
        total_time = time.time() - start_time
        throughput = (len(data) / 1024 / 1024) / total_time
        
        print(f"  Download: {total_time:.2f}s -> {throughput:.1f} MB/s")
        
        return {
            'success': True,
            'method': 'parallel_optimized',
            'time_sec': round(total_time, 4),
            'throughput_mbps': round(throughput, 2)
        }
    
    def _split_keys_with_sss(self, keys: List[bytes]) -> Dict[int, List]:
        cloud_key_shares = {i: [] for i in range(self.num_clouds)}
        for key_idx, key in enumerate(keys):
            shares = self.sss.split_secret(key)
            for cloud_id in range(self.num_clouds):
                cloud_key_shares[cloud_id].append({
                    'key_idx': key_idx,
                    'share': shares[cloud_id]
                })
        return cloud_key_shares
    
    def _reconstruct_keys_from_shares(self, cloud_key_shares: Dict[int, List]) -> List[bytes]:
        available_clouds = [cid for cid in cloud_key_shares if cloud_key_shares[cid]]
        clouds_to_use = available_clouds[:self.threshold]
        
        keys = []
        for key_idx in range(self.total_pieces):
            shares_for_key = []
            for cloud_id in clouds_to_use:
                for share_info in cloud_key_shares[cloud_id]:
                    if share_info['key_idx'] == key_idx:
                        shares_for_key.append(share_info['share'])
                        break
            key = self.sss.reconstruct_secret(shares_for_key, length=32)
            keys.append(key)
        return keys
    
    def __del__(self):
        if hasattr(self, 'cpu_pool'):
            self.cpu_pool.close()
            self.cpu_pool.join()


DEFAULT_CONFIG = {
    'endpoints': [
        {'url': 'http://133.16.241.50:9000', 'access_key': 'minioadmin-aws', 
         'secret_key': 'NestedSSS_AWS_2025!', 'bucket': 'truenas-s3-01'},
        {'url': 'http://133.16.241.50:9010', 'access_key': 'minioadmin-gcp',
         'secret_key': 'NestedSSS_GCP_2025!', 'bucket': 'truenas-s3-02'},
        {'url': 'http://133.16.241.50:9020', 'access_key': 'minioadmin-azure',
         'secret_key': 'NestedSSS_Azure_2025!', 'bucket': 'truenas-s3-03'}
    ]
}
