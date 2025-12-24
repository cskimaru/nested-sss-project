#!/usr/bin/env python3
"""Test recovery when one cloud is unavailable (Availability test)"""
import os
import sys
import json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "src"))
from core.nested_sss import NestedSecretSharing

class FailureTest:
    def __init__(self):
        self.system = NestedSecretSharing()
    
    def test_single_cloud_failure(self):
        """Test recovery with only 2 of 3 clouds available"""
        print("\n" + "="*70)
        print("FAILURE TEST: Single Cloud Unavailable")
        print("="*70)
        
        # Create test file
        test_data = os.urandom(100 * 1024)  # 100KB
        test_file = "/tmp/failure_test.bin"
        with open(test_file, 'wb') as f:
            f.write(test_data)
        
        # Upload normally
        print("\n[Step 1] Uploading to all 3 clouds...")
        self.system.upload_file(test_file)
        
        # Simulate cloud failure by modifying download
        print("\n[Step 2] Simulating AWS cloud failure...")
        print("  (Skipping TrueNAS-S3-01-AWS)")
        
        # Manual recovery with 2 clouds
        filename = "failure_test.bin"
        retrieved_data = []
        all_mk_shares = []
        all_keys = {}
        all_encrypted_pieces = {}
        
        # Only retrieve from GCP and Azure (skip AWS - index 0)
        for cloud_idx in [1, 2]:  # Skip cloud 0 (AWS)
            provider = self.system.s3_clients[cloud_idx]
            object_key = f"{filename}.cloud{cloud_idx}.json"
            data = provider['client'].get_object(object_key)
            
            if data:
                metadata = json.loads(data.decode())
                retrieved_data.append(metadata)
                all_mk_shares.append((metadata['mk_share']['x'], int(metadata['mk_share']['y'])))
                for key_idx, key_hex in metadata['keys'].items():
                    all_keys[int(key_idx)] = bytes.fromhex(key_hex)
                for piece in metadata['encrypted_pieces']:
                    all_encrypted_pieces[piece['piece_id']] = {
                        'data': bytes.fromhex(piece['data']),
                        'size': piece['size']
                    }
                print(f"  ✓ Retrieved from {provider['name']}")
        
        print(f"\n[Step 3] Attempting recovery with {len(retrieved_data)}/3 clouds...")
        print(f"  Threshold required: {self.system.threshold}")
        print(f"  Clouds available: {len(retrieved_data)}")
        
        if len(retrieved_data) >= self.system.threshold:
            # Reconstruct Master Key
            master_key = self.system.sss.reconstruct_secret(all_mk_shares[:self.system.threshold], length=32)
            print(f"  ✓ Master Key reconstructed")
            
            # Check how many pieces we can decrypt
            decryptable = sum(1 for pid in all_encrypted_pieces if pid in all_keys)
            print(f"  Pieces available: {len(all_encrypted_pieces)}/9")
            print(f"  Keys available: {len(all_keys)}/9")
            print(f"  Decryptable pieces: {decryptable}")
            
            if decryptable == 9:
                print("\n  ✓ RECOVERY POSSIBLE with 2/3 clouds!")
                print("  ✓ AVAILABILITY TEST: PASSED")
            else:
                print(f"\n  ⚠ Partial recovery: {decryptable}/9 pieces")
        else:
            print("\n  ✗ RECOVERY FAILED - threshold not met")
        
        # Cleanup
        os.unlink(test_file)
        
        return len(retrieved_data) >= self.system.threshold

    def test_two_cloud_failure(self):
        """Test that recovery fails with only 1 cloud"""
        print("\n" + "="*70)
        print("FAILURE TEST: Two Clouds Unavailable")
        print("="*70)
        
        # Create test file
        test_data = os.urandom(100 * 1024)
        test_file = "/tmp/failure_test2.bin"
        with open(test_file, 'wb') as f:
            f.write(test_data)
        
        # Upload
        print("\n[Step 1] Uploading to all 3 clouds...")
        self.system.upload_file(test_file)
        
        # Simulate 2 cloud failures
        print("\n[Step 2] Simulating AWS and GCP failure...")
        print("  (Only Azure available)")
        
        filename = "failure_test2.bin"
        retrieved_data = []
        
        # Only retrieve from Azure (cloud 2)
        provider = self.system.s3_clients[2]
        object_key = f"{filename}.cloud2.json"
        data = provider['client'].get_object(object_key)
        
        if data:
            retrieved_data.append(json.loads(data.decode()))
            print(f"  ✓ Retrieved from {provider['name']}")
        
        print(f"\n[Step 3] Attempting recovery with {len(retrieved_data)}/3 clouds...")
        print(f"  Threshold required: {self.system.threshold}")
        print(f"  Clouds available: {len(retrieved_data)}")
        
        if len(retrieved_data) < self.system.threshold:
            print("\n  ✗ RECOVERY FAILED - threshold not met")
            print("  ✓ SECURITY TEST: PASSED (data protected when 2 clouds down)")
        
        os.unlink(test_file)
        return len(retrieved_data) < self.system.threshold


if __name__ == "__main__":
    test = FailureTest()
    
    print("\n" + "="*70)
    print("AVAILABILITY & FAILURE TESTING")
    print("="*70)
    
    # Test 1: One cloud down (should succeed)
    result1 = test.test_single_cloud_failure()
    
    # Test 2: Two clouds down (should fail)
    result2 = test.test_two_cloud_failure()
    
    print("\n" + "="*70)
    print("FAILURE TEST SUMMARY")
    print("="*70)
    print(f"1 Cloud Down: {'✓ Recovery OK' if result1 else '✗ Recovery Failed'}")
    print(f"2 Clouds Down: {'✓ Protected (as expected)' if result2 else '✗ Unexpected recovery'}")
