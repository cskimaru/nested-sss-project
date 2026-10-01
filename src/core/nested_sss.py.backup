#!/usr/bin/env python3
"""
Nested Secret Sharing System for CIA Data Storage
Implements multi-layer encryption with secret sharing for both data and keys
"""
import os
import sys
import json
import random
import logging
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List

sys.path.insert(0, str(Path(__file__).parent.parent))

from crypto.shamir_sss import ShamirSSS
from crypto.aes_encryption import AESEncryption
from storage.s3_client import S3Client


class AuditLogger:
    """Comprehensive audit logging for compliance"""
    
    def __init__(self, log_dir: str = "logs"):
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(exist_ok=True)
        
        log_file = self.log_dir / f"audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        
        for handler in logging.root.handlers[:]:
            logging.root.removeHandler(handler)
        
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s | %(levelname)s | %(message)s',
            handlers=[
                logging.FileHandler(log_file),
                logging.StreamHandler()
            ]
        )
        self.logger = logging.getLogger('NestedSSS')
        self.log_file = log_file
        self.metrics = []
    
    def log(self, operation: str, details: dict):
        entry = {
            "timestamp": datetime.now().isoformat(),
            "operation": operation,
            **details
        }
        self.metrics.append(entry)
        self.logger.info(f"{operation} | {json.dumps(details)}")
    
    def save_metrics(self, filename: str = None):
        if filename is None:
            filename = self.log_dir / f"metrics_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(filename, 'w') as f:
            json.dump(self.metrics, f, indent=2)
        return filename


class NestedSecretSharing:
    """Complete Nested Secret Sharing Implementation"""
    
    def __init__(self, config_path: str = 'config', threshold: int = 2, num_clouds: int = 3, pieces_per_cloud: int = 3):
        self.config_path = Path(config_path)
        self.threshold = threshold
        self.num_clouds = num_clouds
        self.pieces_per_cloud = pieces_per_cloud
        self.total_pieces = num_clouds * pieces_per_cloud
        
        self.sss = ShamirSSS(threshold=threshold, total_shares=num_clouds)
        self.aes = AESEncryption()
        self.audit = AuditLogger()
        self.s3_clients = self._load_s3_clients()
        
        self.audit.log("SYSTEM_INIT", {
            "threshold": threshold,
            "num_clouds": num_clouds,
            "pieces_per_cloud": pieces_per_cloud,
            "total_pieces": self.total_pieces
        })
    
    def _load_s3_clients(self) -> List[Dict]:
        import yaml
        with open(self.config_path / 'csp_endpoints.yaml') as f:
            config = yaml.safe_load(f)
        
        clients = []
        for ep in config['endpoints']:
            client = S3Client(ep['endpoint_url'], ep['access_key'], ep['secret_key'], ep['bucket'])
            clients.append({'name': ep['name'], 'client': client, 'bucket': ep['bucket'], 'endpoint': ep['endpoint_url']})
        return clients
    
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
    
    def _combine_pieces(self, pieces: List[bytes]) -> bytes:
        return b''.join(pieces)
    
    def _encrypt_piece(self, piece: bytes, key: bytes) -> bytes:
        key_stream = (key * (len(piece) // 32 + 1))[:len(piece)]
        return bytes(a ^ b for a, b in zip(piece, key_stream))
    
    def _decrypt_piece(self, encrypted: bytes, key: bytes) -> bytes:
        return self._encrypt_piece(encrypted, key)
    
    def _generate_random_key_distribution(self, keys: List[bytes]) -> Dict[int, List[int]]:
        key_indices = list(range(len(keys)))
        random.shuffle(key_indices)
        distribution = {}
        keys_per_cloud = len(keys) // self.num_clouds
        for cloud_idx in range(self.num_clouds):
            start = cloud_idx * keys_per_cloud
            end = start + keys_per_cloud if cloud_idx < self.num_clouds - 1 else len(keys)
            distribution[cloud_idx] = key_indices[start:end]
        return distribution
    
    def _consolidate_keys(self, keys: List[bytes]) -> bytes:
        master_key = keys[0]
        for key in keys[1:]:
            master_key = bytes(a ^ b for a, b in zip(master_key, key))
        return master_key
    
    def upload_file(self, filepath: str) -> Dict:
        total_start = time.time()
        
        with open(filepath, 'rb') as f:
            original_data = f.read()
        
        file_size = len(original_data)
        filename = os.path.basename(filepath)
        
        self.audit.log("UPLOAD_START", {"filename": filename, "file_size_bytes": file_size})
        
        print(f"\n{'='*70}")
        print(f"NESTED SECRET SHARING UPLOAD")
        print(f"{'='*70}")
        print(f"File: {filename}")
        print(f"Size: {file_size:,} bytes ({file_size/1024:.2f} KB)")
        
        metrics = {"filename": filename, "file_size_bytes": file_size}
        
        # Level 1: Split
        print(f"\n[Level 1] Splitting data into {self.total_pieces} pieces...")
        split_start = time.time()
        pieces = self._split_data(original_data)
        split_time = time.time() - split_start
        metrics["split_time_sec"] = split_time
        print(f"  ✓ Split time: {split_time:.4f} sec")
        
        # Level 2: Keys & Encrypt
        print(f"\n[Level 2] Generating {self.total_pieces} keys & encrypting...")
        keygen_start = time.time()
        keys = [self.aes.generate_key() for _ in range(self.total_pieces)]
        keygen_time = time.time() - keygen_start
        metrics["keygen_time_sec"] = keygen_time
        
        encrypt_start = time.time()
        encrypted_pieces = []
        for i, (piece, key) in enumerate(zip(pieces, keys)):
            enc = self._encrypt_piece(piece, key)
            encrypted_pieces.append({'piece_id': i, 'data': enc.hex(), 'size': len(piece)})
        encrypt_time = time.time() - encrypt_start
        metrics["encryption_time_sec"] = encrypt_time
        print(f"  ✓ Keygen: {keygen_time:.4f} sec, Encrypt: {encrypt_time:.4f} sec")
        
        # Level 3: Random Key Distribution
        print(f"\n[Level 3] Random key distribution...")
        key_distribution = self._generate_random_key_distribution(keys)
        for cloud_idx, key_indices in key_distribution.items():
            print(f"  Cloud {cloud_idx}: Keys {key_indices}")
        
        # Level 4: Master Key
        print(f"\n[Level 4] Creating Master Key...")
        consolidate_start = time.time()
        master_key = self._consolidate_keys(keys)
        consolidate_time = time.time() - consolidate_start
        metrics["consolidation_time_sec"] = consolidate_time
        print(f"  ✓ Master Key: {master_key.hex()[:32]}...")
        
        # Level 5: SSS
        print(f"\n[Level 5] Secret sharing Master Key ({self.threshold}-of-{self.num_clouds})...")
        sss_start = time.time()
        mk_shares = self.sss.split_secret(master_key)
        sss_time = time.time() - sss_start
        metrics["sss_split_time_sec"] = sss_time
        print(f"  ✓ SSS time: {sss_time:.4f} sec")
        
        # Level 6: Upload
        print(f"\n[Level 6] Uploading to {self.num_clouds} clouds...")
        upload_times = []
        
        for cloud_idx, provider in enumerate(self.s3_clients):
            cloud_start = time.time()
            
            piece_start = cloud_idx * self.pieces_per_cloud
            piece_end = piece_start + self.pieces_per_cloud
            cloud_pieces = encrypted_pieces[piece_start:piece_end]
            
            cloud_key_indices = key_distribution[cloud_idx]
            cloud_keys = {idx: keys[idx].hex() for idx in cloud_key_indices}
            
            metadata = {
                'filename': filename, 'original_size': file_size, 'cloud_index': cloud_idx,
                'piece_range': [piece_start, piece_end], 'encrypted_pieces': cloud_pieces,
                'key_indices': cloud_key_indices, 'keys': cloud_keys,
                'mk_share': {'x': mk_shares[cloud_idx][0], 'y': str(mk_shares[cloud_idx][1])},
                'total_pieces': self.total_pieces, 'threshold': self.threshold,
                'timestamp': datetime.now().isoformat()
            }
            
            object_key = f"{filename}.cloud{cloud_idx}.json"
            success = provider['client'].put_object(object_key, json.dumps(metadata).encode())
            
            cloud_time = time.time() - cloud_start
            upload_times.append(cloud_time)
            
            status = "✓" if success else "✗"
            print(f"  {status} {provider['name']}: Pieces {[p['piece_id'] for p in cloud_pieces]}, Keys {cloud_key_indices} ({cloud_time:.4f}s)")
        
        total_time = time.time() - total_start
        metrics["upload_times"] = upload_times
        metrics["total_time_sec"] = total_time
        metrics["throughput_kbps"] = (file_size / 1024) / total_time
        
        print(f"\n{'='*70}")
        print(f"UPLOAD COMPLETE - {total_time:.4f} sec ({metrics['throughput_kbps']:.2f} KB/s)")
        print(f"{'='*70}")
        
        self.audit.log("UPLOAD_COMPLETE", metrics)
        return metrics
    
    def download_file(self, filename: str, output_path: str = None) -> Dict:
        total_start = time.time()
        self.audit.log("DOWNLOAD_START", {"filename": filename})
        
        print(f"\n{'='*70}")
        print(f"NESTED SECRET SHARING RECOVERY")
        print(f"{'='*70}")
        print(f"File: {filename}")
        
        metrics = {"filename": filename}
        
        # Step 1: Retrieve
        print(f"\n[Step 1] Retrieving from clouds...")
        retrieved_data = []
        all_mk_shares = []
        all_keys = {}
        all_encrypted_pieces = {}
        download_times = []
        
        for cloud_idx, provider in enumerate(self.s3_clients):
            cloud_start = time.time()
            object_key = f"{filename}.cloud{cloud_idx}.json"
            data = provider['client'].get_object(object_key)
            cloud_time = time.time() - cloud_start
            download_times.append(cloud_time)
            
            if data:
                metadata = json.loads(data.decode())
                retrieved_data.append(metadata)
                all_mk_shares.append((metadata['mk_share']['x'], int(metadata['mk_share']['y'])))
                for key_idx, key_hex in metadata['keys'].items():
                    all_keys[int(key_idx)] = bytes.fromhex(key_hex)
                for piece in metadata['encrypted_pieces']:
                    all_encrypted_pieces[piece['piece_id']] = {'data': bytes.fromhex(piece['data']), 'size': piece['size']}
                print(f"  ✓ {provider['name']} ({cloud_time:.4f}s)")
            else:
                print(f"  ✗ {provider['name']}")
        
        metrics["download_times"] = download_times
        
        if len(retrieved_data) < self.threshold:
            print(f"\n✗ ERROR: Need {self.threshold} clouds, only got {len(retrieved_data)}")
            return {"success": False}
        
        # Step 2: Reconstruct Master Key
        print(f"\n[Step 2] Reconstructing Master Key...")
        sss_start = time.time()
        master_key = self.sss.reconstruct_secret(all_mk_shares[:self.threshold], length=32)
        sss_time = time.time() - sss_start
        metrics["sss_reconstruct_time_sec"] = sss_time
        print(f"  ✓ Master Key: {master_key.hex()[:32]}... ({sss_time:.4f}s)")
        
        # Step 3: Decrypt pieces
        print(f"\n[Step 3] Decrypting {len(all_encrypted_pieces)} pieces...")
        decrypt_start = time.time()
        decrypted_pieces = [None] * self.total_pieces
        
        for piece_id, piece_data in all_encrypted_pieces.items():
            if piece_id in all_keys:
                decrypted_pieces[piece_id] = self._decrypt_piece(piece_data['data'], all_keys[piece_id])
                print(f"  ✓ Piece {piece_id}")
        
        decrypt_time = time.time() - decrypt_start
        metrics["decryption_time_sec"] = decrypt_time
        
        # Step 4: Combine
        print(f"\n[Step 4] Combining pieces...")
        if None in decrypted_pieces:
            missing = [i for i, p in enumerate(decrypted_pieces) if p is None]
            print(f"  ✗ Missing: {missing}")
            return {"success": False}
        
        reconstructed = self._combine_pieces(decrypted_pieces)
        
        # Step 5: Save
        if output_path is None:
            output_path = f"recovered_{filename}"
        
        with open(output_path, 'wb') as f:
            f.write(reconstructed)
        
        total_time = time.time() - total_start
        metrics["total_time_sec"] = total_time
        metrics["throughput_kbps"] = (len(reconstructed) / 1024) / total_time
        metrics["success"] = True
        
        print(f"\n{'='*70}")
        print(f"RECOVERY COMPLETE - {output_path}")
        print(f"Size: {len(reconstructed):,} bytes, Time: {total_time:.4f}s ({metrics['throughput_kbps']:.2f} KB/s)")
        print(f"{'='*70}")
        
        self.audit.log("DOWNLOAD_COMPLETE", metrics)
        return metrics


def run_benchmark(sizes_kb=[1, 10, 100, 500, 1024]):
    """Run benchmark for various file sizes"""
    system = NestedSecretSharing()
    results = []
    
    print(f"\n{'='*70}")
    print("BENCHMARK TEST")
    print(f"{'='*70}")
    
    for size_kb in sizes_kb:
        print(f"\n--- Testing {size_kb} KB ---")
        
        test_data = os.urandom(size_kb * 1024)
        test_file = f"/tmp/test_{size_kb}kb.bin"
        with open(test_file, 'wb') as f:
            f.write(test_data)
        
        upload_metrics = system.upload_file(test_file)
        
        output_file = f"/tmp/recovered_{size_kb}kb.bin"
        download_metrics = system.download_file(os.path.basename(test_file), output_file)
        
        with open(output_file, 'rb') as f:
            recovered = f.read()
        
        match = test_data == recovered
        results.append({"size_kb": size_kb, "upload": upload_metrics, "download": download_metrics, "match": match})
        
        os.unlink(test_file)
        if os.path.exists(output_file):
            os.unlink(output_file)
        
        print(f"Data Match: {'✓' if match else '✗'}")
    
    # Summary
    print(f"\n{'='*70}")
    print("BENCHMARK SUMMARY")
    print(f"{'='*70}")
    print(f"{'Size':<10} {'Upload(s)':<12} {'Download(s)':<12} {'Throughput':<12} {'Match'}")
    print("-" * 55)
    for r in results:
        print(f"{r['size_kb']:<10} {r['upload']['total_time_sec']:<12.4f} {r['download']['total_time_sec']:<12.4f} {r['upload']['throughput_kbps']:<12.2f} {'✓' if r['match'] else '✗'}")
    
    # Save
    with open(f"logs/benchmark_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json", 'w') as f:
        json.dump(results, f, indent=2, default=str)
    
    return results


def main():
    import argparse
    parser = argparse.ArgumentParser(description='Nested Secret Sharing System')
    parser.add_argument('command', choices=['upload', 'download', 'test', 'benchmark'])
    parser.add_argument('file', nargs='?')
    parser.add_argument('-o', '--output')
    parser.add_argument('-s', '--size', type=int, default=100)
    args = parser.parse_args()
    
    if args.command == 'upload':
        NestedSecretSharing().upload_file(args.file)
    elif args.command == 'download':
        NestedSecretSharing().download_file(args.file, args.output)
    elif args.command == 'test':
        system = NestedSecretSharing()
        test_data = os.urandom(args.size * 1024)
        test_file = f"/tmp/test_{args.size}kb.bin"
        with open(test_file, 'wb') as f:
            f.write(test_data)
        
        system.upload_file(test_file)
        output_file = f"/tmp/recovered_{args.size}kb.bin"
        system.download_file(os.path.basename(test_file), output_file)
        
        with open(output_file, 'rb') as f:
            recovered = f.read()
        
        print(f"\n{'='*70}")
        print(f"VERIFICATION: {'✓ SUCCESS' if test_data == recovered else '✗ FAILED'}")
        print(f"{'='*70}")
        
        os.unlink(test_file)
        os.unlink(output_file)
    elif args.command == 'benchmark':
        run_benchmark()
    
    return 0

if __name__ == "__main__":
    sys.exit(main())
