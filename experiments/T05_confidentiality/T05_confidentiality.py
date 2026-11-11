#!/usr/bin/env python3
"""
Test 5: Confidentiality - Single Provider Breach
Methodology: 10 file sizes (100MB-1000MB) × 10 runs each = 100 measurements
Expected Result: 0% recovery from single cloud
"""

import os
import sys
import json
import time
import hashlib
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent / 'src'))

from core.nested_sss import NestedSecretSharing

class Test5Confidentiality:
    """Test confidentiality - single cloud breach"""
    
    def __init__(self):
        self.nss = NestedSecretSharing()
        self.test_dir = Path("test_data/confidentiality")
        self.results_dir = Path("results/test_5_confidentiality")
        self.test_dir.mkdir(parents=True, exist_ok=True)
        self.results_dir.mkdir(parents=True, exist_ok=True)
        
    def create_test_file(self, size_mb: int, run: int) -> str:
        """Create test file of specified size"""
        filename = self.test_dir / f"test_{size_mb}mb_run{run}.bin"
        
        # Create file with random data
        with open(filename, 'wb') as f:
            # Write in 1MB chunks to avoid memory issues
            for _ in range(size_mb):
                f.write(os.urandom(1024 * 1024))
        
        return str(filename)
    
    def calculate_hash(self, filepath: str) -> str:
        """Calculate SHA-256 hash of file"""
        sha256 = hashlib.sha256()
        with open(filepath, 'rb') as f:
            while chunk := f.read(8192):
                sha256.update(chunk)
        return sha256.hexdigest()
    
    def upload_file(self, filepath: str) -> dict:
        """Upload file via nested SSS"""
        print(f"  Uploading {Path(filepath).name}...")
        metrics = self.nss.upload_file(filepath)
        return metrics
    
    def extract_from_single_cloud(self, filename: str, cloud_id: int = 0) -> dict:
        """Extract data from single cloud only"""
        print(f"  Extracting from Cloud {cloud_id} only...")
        
        # Get metadata from the specified cloud
        cloud = self.nss.s3_clients[cloud_id]
        object_key = f"{filename}.cloud{cloud_id}.json"
        
        try:
            metadata_bytes = cloud['client'].get_object(object_key)
            if metadata_bytes:
                metadata = json.loads(metadata_bytes.decode())
                return {
                    'cloud_id': cloud_id,
                    'pieces': metadata.get('encrypted_pieces', []),
                    'keys': metadata.get('keys', {}),
                    'has_mk_share': 'mk_share' in metadata
                }
            return None
        except Exception as e:
            print(f"    Error: {e}")
            return None
    
    def attempt_reconstruction(self, cloud_data: dict, original_hash: str) -> dict:
        """
        Attempt to reconstruct file from single cloud data
        Should FAIL with 0% recovery
        """
        print(f"  Attempting reconstruction from single cloud...")
        
        # Check what we have
        num_pieces = len(cloud_data.get('pieces', []))
        num_keys = len(cloud_data.get('keys', {}))
        
        print(f"    Available: {num_pieces} pieces, {num_keys} keys")
        
        # Try to decrypt pieces with available keys
        decrypted_pieces = []
        for piece in cloud_data['pieces']:
            piece_id = piece['piece_id']
            
            # Check if we have the key for this piece
            if str(piece_id) in cloud_data['keys']:
                try:
                    # Try to decrypt
                    encrypted_data = bytes.fromhex(piece['data'])
                    key = bytes.fromhex(cloud_data['keys'][str(piece_id)])
                    
                    # Decrypt using nested SSS's method
                    decrypted = self.nss._decrypt_piece(encrypted_data, key)
                    decrypted_pieces.append(decrypted)
                    print(f"    ✓ Piece {piece_id} decrypted")
                except Exception as e:
                    print(f"    ✗ Piece {piece_id} decrypt failed: {e}")
            else:
                print(f"    ✗ Piece {piece_id} - NO KEY AVAILABLE")
        
        # Calculate recovery rate
        if len(decrypted_pieces) == 0:
            recovery_rate = 0.0
            print(f"    Result: 0% recovery (NO pieces decrypted) ✓")
        else:
            # Even if we decrypt some pieces, we can't reconstruct full file
            # because we need pieces from OTHER clouds too
            recovery_rate = (len(decrypted_pieces) / 9) * 100  # 9 total pieces
            print(f"    Result: {recovery_rate:.1f}% partial recovery")
        
        return {
            'total_pieces': 9,
            'pieces_from_cloud': num_pieces,
            'keys_available': num_keys,
            'pieces_decrypted': len(decrypted_pieces),
            'recovery_rate': recovery_rate,
            'expected': 0.0,
            'passed': recovery_rate == 0.0
        }
    
    def run_single_test(self, size_mb: int, run: int) -> dict:
        """Run single confidentiality test"""
        print(f"\n{'='*70}")
        print(f"Test 5 - Run {run+1}/10 - Size: {size_mb}MB")
        print(f"{'='*70}")
        
        start_time = time.time()
        
        # 1. Create test file
        filepath = self.create_test_file(size_mb, run)
        original_hash = self.calculate_hash(filepath)
        print(f"✓ Created: {Path(filepath).name}")
        print(f"  Original hash: {original_hash[:16]}...")
        
        # 2. Upload via nested SSS
        upload_metrics = self.upload_file(filepath)
        
        # 3. Extract from single cloud only
        filename = os.path.basename(filepath)
        cloud_data = self.extract_from_single_cloud(filename, cloud_id=0)
        
        if not cloud_data:
            print("  ERROR: Could not extract cloud data")
            return None
        
        # 4. Attempt reconstruction
        breach_result = self.attempt_reconstruction(cloud_data, original_hash)
        
        # 5. Cleanup test file
        os.remove(filepath)
        
        total_time = time.time() - start_time
        
        result = {
            'size_mb': size_mb,
            'run': run + 1,
            'original_hash': original_hash,
            'upload_time': upload_metrics.get('total_time_sec', 0),
            'total_time': total_time,
            **breach_result
        }
        
        print(f"\n{'='*70}")
        print(f"Result: {'PASSED ✓' if breach_result['passed'] else 'FAILED ✗'}")
        print(f"Recovery Rate: {breach_result['recovery_rate']:.1f}% (Expected: 0%)")
        print(f"{'='*70}")
        
        return result
    
    def run_full_test(self):
        """Run complete Test 5 with all sizes and runs"""
        print("\n" + "="*70)
        print("TEST 5: CONFIDENTIALITY - SINGLE PROVIDER BREACH")
        print("="*70)
        print(f"Methodology: 10 sizes (100-1000MB) × 10 runs = 100 measurements")
        print(f"Expected: 0% recovery from single cloud")
        print("="*70 + "\n")
        
        # File sizes: 100MB to 1000MB in 100MB increments
        file_sizes = [100, 200, 300, 400, 500, 600, 700, 800, 900, 1000]
        all_results = []
        
        for size_mb in file_sizes:
            print(f"\n{'#'*70}")
            print(f"# FILE SIZE: {size_mb}MB")
            print(f"{'#'*70}")
            
            size_results = []
            
            for run in range(10):
                result = self.run_single_test(size_mb, run)
                if result:
                    size_results.append(result)
                    all_results.append(result)
            
            # Calculate statistics for this size
            if size_results:
                avg_recovery = sum(r['recovery_rate'] for r in size_results) / len(size_results)
                passed = sum(1 for r in size_results if r['passed'])
                
                print(f"\n{'-'*70}")
                print(f"STATISTICS FOR {size_mb}MB (10 runs):")
                print(f"  Average Recovery Rate: {avg_recovery:.2f}%")
                print(f"  Tests Passed: {passed}/10")
                print(f"{'-'*70}")
        
        # Save all results
        results_file = self.results_dir / "raw_data" / "all_results.json"
        results_file.parent.mkdir(parents=True, exist_ok=True)
        
        with open(results_file, 'w') as f:
            json.dump(all_results, f, indent=2)
        
        print(f"\n✓ Results saved to: {results_file}")
        
        # Generate summary
        self.generate_summary(all_results)
        
        return all_results
    
    def generate_summary(self, results: list):
        """Generate summary statistics"""
        if not results:
            return
        
        summary_file = self.results_dir / "processed" / "summary.txt"
        summary_file.parent.mkdir(parents=True, exist_ok=True)
        
        with open(summary_file, 'w') as f:
            f.write("="*70 + "\n")
            f.write("TEST 5: CONFIDENTIALITY - SUMMARY\n")
            f.write("="*70 + "\n\n")
            
            # Overall statistics
            total_tests = len(results)
            passed_tests = sum(1 for r in results if r['passed'])
            avg_recovery = sum(r['recovery_rate'] for r in results) / total_tests
            
            f.write(f"Total Tests: {total_tests}\n")
            f.write(f"Passed: {passed_tests}/{total_tests} ({passed_tests/total_tests*100:.1f}%)\n")
            f.write(f"Average Recovery Rate: {avg_recovery:.2f}% (Expected: 0%)\n")
            f.write(f"\n")
            
            # By file size
            f.write("-"*70 + "\n")
            f.write("RESULTS BY FILE SIZE:\n")
            f.write("-"*70 + "\n\n")
            
            file_sizes = sorted(set(r['size_mb'] for r in results))
            
            f.write(f"{'Size':<10} {'Runs':<10} {'Passed':<10} {'Avg Recovery':<15}\n")
            f.write("-"*70 + "\n")
            
            for size in file_sizes:
                size_results = [r for r in results if r['size_mb'] == size]
                size_passed = sum(1 for r in size_results if r['passed'])
                size_recovery = sum(r['recovery_rate'] for r in size_results) / len(size_results)
                
                f.write(f"{size}MB{'':<6} {len(size_results):<10} {size_passed}/{len(size_results):<7} {size_recovery:.2f}%\n")
        
        print(f"✓ Summary saved to: {summary_file}")
        
        # Print to console
        with open(summary_file, 'r') as f:
            print("\n" + f.read())


if __name__ == "__main__":
    test = Test5Confidentiality()
    results = test.run_full_test()
