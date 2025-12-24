#!/usr/bin/env python3
"""
NESTED SECRET SHARING SYSTEM - PARALLEL PROCESSING VERSION
Fixed: Each key is split separately with SSS (not combined)
"""

import os
import sys
import time
import secrets
import hashlib
import logging
import json
import concurrent.futures
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Tuple

sys.path.insert(0, str(Path(__file__).parent.parent))

from crypto.shamir_sss import ShamirSSS
from storage.s3_client import S3Client

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False


class AuditLogger:
    def __init__(self, log_dir: str = "logs"):
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(exist_ok=True)
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        log_file = self.log_dir / f"parallel_{timestamp}.log"
        for handler in logging.root.handlers[:]:
            logging.root.removeHandler(handler)
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s | %(levelname)s | %(message)s',
            handlers=[logging.FileHandler(log_file), logging.StreamHandler()]
        )
        self.logger = logging.getLogger('ParallelSSS')
    
    def start_operation(self, op_name: str):
        self.start_time = time.time()
        self.logger.info(f"START: {op_name}")
    
    def end_operation(self, op_name: str, success: bool = True):
        duration = time.time() - self.start_time
        self.logger.info(f"END: {op_name} | {'SUCCESS' if success else 'FAILED'} | {duration:.2f}s")
        return duration


class SimpleEncryption:
    def __init__(self):
        self.key_size = 32
        self.nonce_size = 12
    
    def generate_key(self) -> bytes:
        return secrets.token_bytes(self.key_size)
    
    def encrypt(self, plaintext: bytes, key: bytes) -> bytes:
        if HAS_CRYPTO:
            nonce = secrets.token_bytes(self.nonce_size)
            aesgcm = AESGCM(key)
            ciphertext = aesgcm.encrypt(nonce, plaintext, None)
            return nonce + ciphertext
        else:
            nonce = secrets.token_bytes(16)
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
            actual_ciphertext = ciphertext[16:]
            extended_key = self._extend_key(key, len(actual_ciphertext))
            return bytes(a ^ b for a, b in zip(actual_ciphertext, extended_key))
    
    def _extend_key(self, key: bytes, length: int) -> bytes:
        extended = b''
        current = key
        while len(extended) < length:
            current = hashlib.sha256(current).digest()
            extended += current
        return extended[:length]


class NestedSecretSharingParallel:
    def __init__(self, config: Dict, max_workers: int = 9):
        self.config = config
        self.max_workers = max_workers
        self.num_clouds = config.get('num_clouds', 3)
        self.threshold = config.get('threshold', 2)
        self.pieces_per_cloud = config.get('pieces_per_cloud', 3)
        self.total_pieces = self.num_clouds * self.pieces_per_cloud
        
        self.sss = ShamirSSS(threshold=self.threshold, total_shares=self.num_clouds)
        self.enc = SimpleEncryption()
        self.audit = AuditLogger()
        self.clouds = self._init_clouds()
    
    def _init_clouds(self) -> List[S3Client]:
        clouds = []
        for i, ep in enumerate(self.config.get('endpoints', [])):
            client = S3Client(
                endpoint=ep['url'],
                access_key=ep['access_key'],
                secret_key=ep['secret_key'],
                bucket=ep.get('bucket', f'nested-sss-{i}')
            )
            clouds.append(client)
            self.audit.logger.info(f"Connected to cloud {i}: {ep['url']}")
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
    
    def _upload_object(self, cloud_id: int, name: str, data: bytes) -> Dict:
        start = time.time()
        success = self.clouds[cloud_id].put_object(name, data)
        return {'cloud': cloud_id, 'name': name, 'success': success, 'time': time.time() - start}
    
    def _download_object(self, cloud_id: int, name: str) -> tuple:
        start = time.time()
        data = self.clouds[cloud_id].get_object(name)
        return (name, data, time.time() - start)
    
    def _split_keys_with_sss(self, keys: List[bytes]) -> Dict[int, List]:
        """Split each key separately and organize by cloud"""
        # For each cloud, we'll store shares of all 9 keys
        cloud_key_shares = {i: [] for i in range(self.num_clouds)}
        
        for key_idx, key in enumerate(keys):
            # Split this single 32-byte key into shares
            shares = self.sss.split_secret(key)  # Returns [(1, y1), (2, y2), (3, y3)]
            
            # Distribute: share[i] goes to cloud i
            for cloud_id in range(self.num_clouds):
                cloud_key_shares[cloud_id].append({
                    'key_idx': key_idx,
                    'share': shares[cloud_id]  # (x, y) tuple
                })
        
        return cloud_key_shares
    
    def _reconstruct_keys_from_shares(self, cloud_key_shares: Dict[int, List]) -> List[bytes]:
        """Reconstruct all keys from shares"""
        # We need shares from at least 'threshold' clouds
        available_clouds = [cid for cid in cloud_key_shares if cloud_key_shares[cid]]
        
        if len(available_clouds) < self.threshold:
            raise Exception(f"Not enough clouds: {len(available_clouds)} < {self.threshold}")
        
        # Use first 'threshold' clouds
        clouds_to_use = available_clouds[:self.threshold]
        
        # Reconstruct each key
        keys = []
        for key_idx in range(self.total_pieces):
            # Gather shares for this key from the clouds we're using
            shares_for_key = []
            for cloud_id in clouds_to_use:
                for share_info in cloud_key_shares[cloud_id]:
                    if share_info['key_idx'] == key_idx:
                        shares_for_key.append(share_info['share'])
                        break
            
            # Reconstruct
            key = self.sss.reconstruct_secret(shares_for_key, length=32)
            keys.append(key)
        
        return keys
    
    # =========================================================================
    # SEQUENTIAL UPLOAD
    # =========================================================================
    
    def upload_file_sequential(self, filepath: str) -> Dict:
        self.audit.start_operation(f"SEQUENTIAL_UPLOAD: {filepath}")
        start_time = time.time()
        
        try:
            with open(filepath, 'rb') as f:
                data = f.read()
            
            file_size = len(data)
            filename = Path(filepath).name
            
            pieces = self._split_data(data)
            keys = [self.enc.generate_key() for _ in range(self.total_pieces)]
            encrypted_pieces = [self.enc.encrypt(p, k) for p, k in zip(pieces, keys)]
            
            # Split each key separately with SSS
            cloud_key_shares = self._split_keys_with_sss(keys)
            
            # Key rotation for encrypted pieces
            key_rotation = [(i + 1) % self.num_clouds for i in range(self.num_clouds)]
            
            # SEQUENTIAL UPLOAD
            for cloud_id in range(self.num_clouds):
                start_idx = cloud_id * self.pieces_per_cloud
                key_cloud = key_rotation[cloud_id]
                
                # Upload encrypted pieces
                for i in range(self.pieces_per_cloud):
                    piece_idx = start_idx + i
                    piece_name = f"{filename}.piece_{piece_idx}"
                    self.clouds[cloud_id].put_object(piece_name, encrypted_pieces[piece_idx])
                
                # Upload raw keys to different cloud (for immediate decryption if needed)
                for i in range(self.pieces_per_cloud):
                    piece_idx = start_idx + i
                    key_name = f"{filename}.key_{piece_idx}"
                    self.clouds[key_cloud].put_object(key_name, keys[piece_idx])
                
                # Upload SSS key shares for this cloud
                shares_name = f"{filename}.keyshares_{cloud_id}"
                shares_data = json.dumps([
                    {'key_idx': s['key_idx'], 'share': list(s['share'])} 
                    for s in cloud_key_shares[cloud_id]
                ]).encode()
                self.clouds[cloud_id].put_object(shares_name, shares_data)
            
            elapsed = time.time() - start_time
            throughput = (file_size / (1024 * 1024)) / elapsed if elapsed > 0 else 0
            
            self.audit.end_operation(f"SEQUENTIAL_UPLOAD: {filepath}")
            
            return {
                'success': True,
                'method': 'SEQUENTIAL',
                'filename': filename,
                'file_size': file_size,
                'time_sec': round(elapsed, 4),
                'throughput_mbps': round(throughput, 4)
            }
        except Exception as e:
            self.audit.end_operation(f"SEQUENTIAL_UPLOAD: {filepath}", False)
            return {'success': False, 'error': str(e)}
    
    # =========================================================================
    # PARALLEL UPLOAD
    # =========================================================================
    
    def upload_file_parallel(self, filepath: str) -> Dict:
        self.audit.start_operation(f"PARALLEL_UPLOAD: {filepath}")
        start_time = time.time()
        
        try:
            with open(filepath, 'rb') as f:
                data = f.read()
            
            file_size = len(data)
            filename = Path(filepath).name
            
            pieces = self._split_data(data)
            keys = [self.enc.generate_key() for _ in range(self.total_pieces)]
            encrypted_pieces = [self.enc.encrypt(p, k) for p, k in zip(pieces, keys)]
            
            cloud_key_shares = self._split_keys_with_sss(keys)
            key_rotation = [(i + 1) % self.num_clouds for i in range(self.num_clouds)]
            
            # PARALLEL UPLOAD
            with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
                futures = []
                
                for cloud_id in range(self.num_clouds):
                    start_idx = cloud_id * self.pieces_per_cloud
                    key_cloud = key_rotation[cloud_id]
                    
                    # Upload encrypted pieces
                    for i in range(self.pieces_per_cloud):
                        piece_idx = start_idx + i
                        piece_name = f"{filename}.piece_{piece_idx}"
                        futures.append(executor.submit(
                            self._upload_object, cloud_id, piece_name, encrypted_pieces[piece_idx]
                        ))
                    
                    # Upload raw keys
                    for i in range(self.pieces_per_cloud):
                        piece_idx = start_idx + i
                        key_name = f"{filename}.key_{piece_idx}"
                        futures.append(executor.submit(
                            self._upload_object, key_cloud, key_name, keys[piece_idx]
                        ))
                    
                    # Upload SSS key shares
                    shares_name = f"{filename}.keyshares_{cloud_id}"
                    shares_data = json.dumps([
                        {'key_idx': s['key_idx'], 'share': list(s['share'])} 
                        for s in cloud_key_shares[cloud_id]
                    ]).encode()
                    futures.append(executor.submit(
                        self._upload_object, cloud_id, shares_name, shares_data
                    ))
                
                results = [f.result() for f in concurrent.futures.as_completed(futures)]
            
            elapsed = time.time() - start_time
            throughput = (file_size / (1024 * 1024)) / elapsed if elapsed > 0 else 0
            
            self.audit.end_operation(f"PARALLEL_UPLOAD: {filepath}")
            
            return {
                'success': True,
                'method': 'PARALLEL',
                'filename': filename,
                'file_size': file_size,
                'time_sec': round(elapsed, 4),
                'throughput_mbps': round(throughput, 4),
                'workers': self.max_workers
            }
        except Exception as e:
            self.audit.end_operation(f"PARALLEL_UPLOAD: {filepath}", False)
            return {'success': False, 'error': str(e)}
    
    # =========================================================================
    # SEQUENTIAL DOWNLOAD
    # =========================================================================
    
    def download_file_sequential(self, filename: str, output_path: str) -> Dict:
        self.audit.start_operation(f"SEQUENTIAL_DOWNLOAD: {filename}")
        start_time = time.time()
        
        try:
            # Get key shares from all available clouds
            cloud_key_shares = {}
            for cloud_id in range(self.num_clouds):
                shares_name = f"{filename}.keyshares_{cloud_id}"
                shares_data = self.clouds[cloud_id].get_object(shares_name)
                if shares_data:
                    shares_list = json.loads(shares_data.decode())
                    cloud_key_shares[cloud_id] = [
                        {'key_idx': s['key_idx'], 'share': tuple(s['share'])}
                        for s in shares_list
                    ]
            
            # Reconstruct keys
            keys = self._reconstruct_keys_from_shares(cloud_key_shares)
            
            # Download pieces SEQUENTIALLY
            encrypted_pieces = []
            for piece_idx in range(self.total_pieces):
                cloud_id = piece_idx // self.pieces_per_cloud
                piece_name = f"{filename}.piece_{piece_idx}"
                encrypted_pieces.append(self.clouds[cloud_id].get_object(piece_name))
            
            # Decrypt
            decrypted_pieces = [self.enc.decrypt(e, k) for e, k in zip(encrypted_pieces, keys)]
            
            data = b''.join(decrypted_pieces)
            with open(output_path, 'wb') as f:
                f.write(data)
            
            elapsed = time.time() - start_time
            throughput = (len(data) / (1024 * 1024)) / elapsed if elapsed > 0 else 0
            
            self.audit.end_operation(f"SEQUENTIAL_DOWNLOAD: {filename}")
            
            return {
                'success': True,
                'method': 'SEQUENTIAL',
                'file_size': len(data),
                'time_sec': round(elapsed, 4),
                'throughput_mbps': round(throughput, 4)
            }
        except Exception as e:
            self.audit.end_operation(f"SEQUENTIAL_DOWNLOAD: {filename}", False)
            return {'success': False, 'error': str(e)}
    
    # =========================================================================
    # PARALLEL DOWNLOAD
    # =========================================================================
    
    def download_file_parallel(self, filename: str, output_path: str) -> Dict:
        self.audit.start_operation(f"PARALLEL_DOWNLOAD: {filename}")
        start_time = time.time()
        
        try:
            # Get key shares in parallel
            cloud_key_shares = {}
            with concurrent.futures.ThreadPoolExecutor(max_workers=self.num_clouds) as executor:
                share_futures = {}
                for cloud_id in range(self.num_clouds):
                    shares_name = f"{filename}.keyshares_{cloud_id}"
                    future = executor.submit(self._download_object, cloud_id, shares_name)
                    share_futures[future] = cloud_id
                
                for future in concurrent.futures.as_completed(share_futures):
                    cloud_id = share_futures[future]
                    name, data, elapsed = future.result()
                    if data:
                        shares_list = json.loads(data.decode())
                        cloud_key_shares[cloud_id] = [
                            {'key_idx': s['key_idx'], 'share': tuple(s['share'])}
                            for s in shares_list
                        ]
            
            # Reconstruct keys
            keys = self._reconstruct_keys_from_shares(cloud_key_shares)
            
            # Download pieces in PARALLEL
            encrypted_pieces = [None] * self.total_pieces
            with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
                piece_futures = {}
                for piece_idx in range(self.total_pieces):
                    cloud_id = piece_idx // self.pieces_per_cloud
                    piece_name = f"{filename}.piece_{piece_idx}"
                    future = executor.submit(self._download_object, cloud_id, piece_name)
                    piece_futures[future] = piece_idx
                
                for future in concurrent.futures.as_completed(piece_futures):
                    piece_idx = piece_futures[future]
                    name, data, elapsed = future.result()
                    encrypted_pieces[piece_idx] = data
            
            # Decrypt
            decrypted_pieces = [self.enc.decrypt(e, k) for e, k in zip(encrypted_pieces, keys)]
            
            data = b''.join(decrypted_pieces)
            with open(output_path, 'wb') as f:
                f.write(data)
            
            elapsed = time.time() - start_time
            throughput = (len(data) / (1024 * 1024)) / elapsed if elapsed > 0 else 0
            
            self.audit.end_operation(f"PARALLEL_DOWNLOAD: {filename}")
            
            return {
                'success': True,
                'method': 'PARALLEL',
                'file_size': len(data),
                'time_sec': round(elapsed, 4),
                'throughput_mbps': round(throughput, 4),
                'workers': self.max_workers
            }
        except Exception as e:
            self.audit.end_operation(f"PARALLEL_DOWNLOAD: {filename}", False)
            return {'success': False, 'error': str(e)}


DEFAULT_CONFIG = {
    'num_clouds': 3,
    'threshold': 2,
    'pieces_per_cloud': 3,
    'endpoints': [
        {'url': 'http://133.16.241.50:9000', 'access_key': 'minioadmin', 'secret_key': 'minioadmin', 'bucket': 'truenas-s3-01'},
        {'url': 'http://133.16.241.50:9010', 'access_key': 'minioadmin', 'secret_key': 'minioadmin', 'bucket': 'truenas-s3-02'},
        {'url': 'http://133.16.241.50:9020', 'access_key': 'minioadmin', 'secret_key': 'minioadmin', 'bucket': 'truenas-s3-03'}
    ]
}
