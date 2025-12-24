#!/usr/bin/env python3
"""
Nested Secret Sharing System - Main Application
Combines AES encryption + Shamir SSS + S3 distribution
"""
import os
import sys
import json
import yaml
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent))

from crypto.shamir_sss import ShamirSSS
from crypto.aes_encryption import AESEncryption
from storage.s3_client import S3Client


class NestedSSS:
    """Main orchestrator for nested secret sharing"""
    
    def __init__(self, config_path='config'):
        self.config_path = Path(config_path)
        self.load_config()
        
        # Initialize crypto
        with open(self.config_path / 'security_params.yaml') as f:
            security = yaml.safe_load(f)
        
        self.sss = ShamirSSS(
            threshold=security['secret_sharing']['threshold'],
            total_shares=security['secret_sharing']['total_shares']
        )
        
        chunk_size = security['encryption']['key_size_bits'] // 8 * 1024
        self.aes = AESEncryption(chunk_size=chunk_size)
        
        print(f"✓ Initialized with:")
        print(f"  - Secret sharing: {self.sss.k}-of-{self.sss.n}")
        print(f"  - Encryption: {security['encryption']['algorithm']}")
        print(f"  - {len(self.s3_clients)} S3 providers")
    
    def load_config(self):
        """Load S3 endpoint configuration"""
        with open(self.config_path / 'csp_endpoints.yaml') as f:
            config = yaml.safe_load(f)
        
        self.s3_clients = []
        for ep in config['endpoints']:
            client = S3Client(
                ep['endpoint_url'],
                ep['access_key'],
                ep['secret_key'],
                ep['bucket']
            )
            self.s3_clients.append({
                'name': ep['name'],
                'client': client
            })
    
    def upload_file(self, filepath: str):
        """
        Upload file with nested secret sharing:
        1. Encrypt file with AES-256
        2. Split AES key with Shamir SSS
        3. Distribute chunks + shares to providers
        """
        print(f"\n{'='*60}")
        print(f"UPLOADING: {filepath}")
        print(f"{'='*60}\n")
        
        # Step 1: Generate AES key
        print("Step 1: Generating AES-256 key...")
        aes_key = self.aes.generate_key()
        print(f"  ✓ Key: {aes_key.hex()[:32]}...")
        
        # Step 2: Encrypt file
        print(f"\nStep 2: Encrypting file...")
        encrypted = self.aes.encrypt_file(filepath, aes_key)
        print(f"  ✓ Created {encrypted['total']} encrypted chunks")
        
        # Step 3: Split key
        print(f"\nStep 3: Splitting key with Shamir SSS...")
        key_shares = self.sss.split_secret(aes_key)
        print(f"  ✓ Generated {len(key_shares)} key shares")
        print(f"  ✓ Threshold: {self.sss.k} shares needed")
        
        # Step 4: Distribute
        print(f"\nStep 4: Distributing to providers...")
        
        filename = os.path.basename(filepath)
        chunks = encrypted['chunks']
        
        for i, provider in enumerate(self.s3_clients):
            # Distribute chunks round-robin
            provider_chunks = [c for c in chunks if c['id'] % len(self.s3_clients) == i]
            
            # Assign key share
            share_x, share_y = key_shares[i]
            
            print(f"\n  Provider: {provider['name']}")
            print(f"    - Chunks: {[c['id'] for c in provider_chunks]}")
            print(f"    - Key share: ({share_x}, {str(share_y)[:20]}...)")
            
            # Upload metadata
            metadata = {
                'filename': filename,
                'chunks': provider_chunks,
                'key_share': {'x': share_x, 'y': share_y}
            }
            
            metadata_key = f"{filename}.metadata.json"
            success = provider['client'].put_object(
                metadata_key,
                json.dumps(metadata).encode()
            )
            
            if success:
                print(f"    ✓ Uploaded metadata")
            else:
                print(f"    ✗ Upload failed (TrueNAS S3 not accessible)")
        
        print(f"\n{'='*60}")
        print(f"UPLOAD COMPLETE")
        print(f"{'='*60}\n")
        
        return {
            'filename': filename,
            'chunks': encrypted['total'],
            'providers': len(self.s3_clients)
        }


def main():
    """CLI interface"""
    import argparse
    
    parser = argparse.ArgumentParser(
        description='Nested Secret Sharing System',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument('command', choices=['upload', 'download', 'demo'],
                       help='Command to execute')
    parser.add_argument('file', nargs='?', help='File to upload/download')
    
    args = parser.parse_args()
    
    # Initialize system
    try:
        system = NestedSSS()
    except Exception as e:
        print(f"Error initializing system: {e}")
        return 1
    
    if args.command == 'upload':
        if not args.file:
            print("Error: Please specify a file to upload")
            return 1
        
        if not os.path.exists(args.file):
            print(f"Error: File not found: {args.file}")
            return 1
        
        system.upload_file(args.file)
    
    elif args.command == 'demo':
        print("\n" + "="*60)
        print("DEMO MODE - Testing without S3")
        print("="*60 + "\n")
        
        # Create test file
        import tempfile
        test_file = tempfile.NamedTemporaryFile(delete=False, mode='w', suffix='.txt')
        test_file.write("This is a test file for the nested SSS system.\n" * 10)
        test_file.close()
        
        system.upload_file(test_file.name)
        
        os.unlink(test_file.name)
        print("\n✓ Demo complete!")
    
    else:
        print(f"Command '{args.command}' not yet implemented")
        return 1
    
    return 0


if __name__ == "__main__":
    sys.exit(main())
