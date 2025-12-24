#!/usr/bin/env python3
"""
PARALLEL VS SEQUENTIAL COMPARISON TEST
"""

import os
import sys
import time
import hashlib
import json
from pathlib import Path

sys.path.insert(0, 'src')

from core.nested_sss_parallel import NestedSecretSharingParallel, DEFAULT_CONFIG


def create_test_file(size_bytes: int, filepath: str) -> str:
    """Create a test file with random data"""
    print(f"  Creating {size_bytes / (1024*1024):.1f} MB test file...")
    with open(filepath, 'wb') as f:
        chunk_size = 1024 * 1024
        remaining = size_bytes
        while remaining > 0:
            write_size = min(chunk_size, remaining)
            f.write(os.urandom(write_size))
            remaining -= write_size
    return filepath


def get_file_hash(filepath: str) -> str:
    """Calculate SHA-256 hash of file"""
    sha256 = hashlib.sha256()
    with open(filepath, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            sha256.update(chunk)
    return sha256.hexdigest()


def run_comparison_test(file_size_mb: int, sss) -> dict:
    """Run both sequential and parallel tests"""
    
    file_size_bytes = file_size_mb * 1024 * 1024
    test_file = f"/tmp/test_{file_size_mb}mb.bin"
    output_seq = f"/tmp/output_seq_{file_size_mb}mb.bin"
    output_par = f"/tmp/output_par_{file_size_mb}mb.bin"
    
    print(f"\n{'='*60}")
    print(f"TESTING {file_size_mb} MB FILE")
    print(f"{'='*60}")
    
    # Create test file
    create_test_file(file_size_bytes, test_file)
    original_hash = get_file_hash(test_file)
    print(f"  Original hash: {original_hash[:16]}...")
    
    results = {
        'file_size_mb': file_size_mb,
        'file_size_bytes': file_size_bytes
    }
    
    filename = Path(test_file).name
    
    # TEST 1: SEQUENTIAL UPLOAD
    print(f"\n[1/4] SEQUENTIAL UPLOAD...")
    seq_upload = sss.upload_file_sequential(test_file)
    if seq_upload['success']:
        print(f"      Time: {seq_upload['time_sec']:.2f} sec | Throughput: {seq_upload['throughput_mbps']:.2f} MB/s")
        results['seq_upload_time'] = seq_upload['time_sec']
        results['seq_upload_throughput'] = seq_upload['throughput_mbps']
    else:
        print(f"      FAILED: {seq_upload.get('error')}")
        return results
    
    # TEST 2: SEQUENTIAL DOWNLOAD
    print(f"[2/4] SEQUENTIAL DOWNLOAD...")
    seq_download = sss.download_file_sequential(filename, output_seq)
    if seq_download['success']:
        print(f"      Time: {seq_download['time_sec']:.2f} sec | Throughput: {seq_download['throughput_mbps']:.2f} MB/s")
        results['seq_download_time'] = seq_download['time_sec']
        results['seq_download_throughput'] = seq_download['throughput_mbps']
        
        seq_hash = get_file_hash(output_seq)
        results['seq_integrity'] = (original_hash == seq_hash)
        print(f"      Integrity: {'PASS ✓' if results['seq_integrity'] else 'FAIL ✗'}")
    else:
        print(f"      FAILED: {seq_download.get('error')}")
    
    if os.path.exists(output_seq):
        os.remove(output_seq)
    
    # TEST 3: PARALLEL UPLOAD
    print(f"[3/4] PARALLEL UPLOAD (9 workers)...")
    par_upload = sss.upload_file_parallel(test_file)
    if par_upload['success']:
        print(f"      Time: {par_upload['time_sec']:.2f} sec | Throughput: {par_upload['throughput_mbps']:.2f} MB/s")
        results['par_upload_time'] = par_upload['time_sec']
        results['par_upload_throughput'] = par_upload['throughput_mbps']
    else:
        print(f"      FAILED: {par_upload.get('error')}")
        return results
    
    # TEST 4: PARALLEL DOWNLOAD
    print(f"[4/4] PARALLEL DOWNLOAD (9 workers)...")
    par_download = sss.download_file_parallel(filename, output_par)
    if par_download['success']:
        print(f"      Time: {par_download['time_sec']:.2f} sec | Throughput: {par_download['throughput_mbps']:.2f} MB/s")
        results['par_download_time'] = par_download['time_sec']
        results['par_download_throughput'] = par_download['throughput_mbps']
        
        par_hash = get_file_hash(output_par)
        results['par_integrity'] = (original_hash == par_hash)
        print(f"      Integrity: {'PASS ✓' if results['par_integrity'] else 'FAIL ✗'}")
    else:
        print(f"      FAILED: {par_download.get('error')}")
    
    # Calculate speedup
    if 'seq_upload_time' in results and 'par_upload_time' in results:
        results['upload_speedup'] = round(results['seq_upload_time'] / results['par_upload_time'], 2)
        print(f"\n  >> UPLOAD SPEEDUP: {results['upload_speedup']}x faster with parallel!")
    if 'seq_download_time' in results and 'par_download_time' in results:
        results['download_speedup'] = round(results['seq_download_time'] / results['par_download_time'], 2)
        print(f"  >> DOWNLOAD SPEEDUP: {results['download_speedup']}x faster with parallel!")
    
    # Cleanup
    for f in [test_file, output_par]:
        if os.path.exists(f):
            os.remove(f)
    
    return results


def print_summary(all_results: list):
    """Print summary table"""
    
    print(f"\n{'='*80}")
    print("FINAL RESULTS: SEQUENTIAL vs PARALLEL COMPARISON")
    print(f"{'='*80}")
    
    print(f"\n{'Size':<8} {'Seq Up':<10} {'Par Up':<10} {'Up Speed':<10} {'Seq Down':<10} {'Par Down':<10} {'Down Speed':<10}")
    print(f"{'(MB)':<8} {'(sec)':<10} {'(sec)':<10} {'(x)':<10} {'(sec)':<10} {'(sec)':<10} {'(x)':<10}")
    print("-" * 80)
    
    for r in all_results:
        if 'error' in r:
            print(f"{r.get('file_size_mb', '?'):<8} ERROR: {r.get('error', 'Unknown')}")
            continue
            
        size = r.get('file_size_mb', 0)
        seq_up = r.get('seq_upload_time', 0)
        par_up = r.get('par_upload_time', 0)
        up_speed = r.get('upload_speedup', 0)
        seq_down = r.get('seq_download_time', 0)
        par_down = r.get('par_download_time', 0)
        down_speed = r.get('download_speedup', 0)
        
        print(f"{size:<8} {seq_up:<10.2f} {par_up:<10.2f} {up_speed:<10.1f} {seq_down:<10.2f} {par_down:<10.2f} {down_speed:<10.1f}")
    
    print("-" * 80)
    
    # Calculate averages
    valid_results = [r for r in all_results if 'upload_speedup' in r]
    if valid_results:
        avg_up = sum(r['upload_speedup'] for r in valid_results) / len(valid_results)
        avg_down = sum(r['download_speedup'] for r in valid_results) / len(valid_results)
        
        print(f"\nAVERAGE SPEEDUP:")
        print(f"  Upload:   {avg_up:.1f}x faster with parallel processing")
        print(f"  Download: {avg_down:.1f}x faster with parallel processing")
    
    all_passed = all(r.get('seq_integrity', False) and r.get('par_integrity', False) 
                     for r in valid_results)
    print(f"\nINTEGRITY CHECK: {'ALL PASSED ✓' if all_passed else 'SOME FAILED ✗'}")


def main():
    print("="*60)
    print("PARALLEL VS SEQUENTIAL PERFORMANCE TEST")
    print("="*60)
    print(f"Started at: {time.strftime('%Y-%m-%d %H:%M:%S')}")
    
    # Initialize
    print("\nInitializing Nested SSS...")
    print(f"  MinIO endpoints: 133.16.241.50 ports 9000, 9010, 9020")
    
    try:
        sss = NestedSecretSharingParallel(DEFAULT_CONFIG, max_workers=9)
        print("  Connection: SUCCESS ✓")
    except Exception as e:
        print(f"  Connection: FAILED ✗")
        print(f"  Error: {e}")
        return
    
    # Test sizes - start small
    test_sizes = [1, 10, 50, 100]
    
    print(f"\nTest file sizes: {test_sizes} MB")
    print("This will take a few minutes...")
    
    all_results = []
    
    for size_mb in test_sizes:
        try:
            result = run_comparison_test(size_mb, sss)
            all_results.append(result)
        except Exception as e:
            print(f"Error testing {size_mb}MB: {e}")
            all_results.append({'file_size_mb': size_mb, 'error': str(e)})
    
    # Print summary
    print_summary(all_results)
    
    # Save results
    results_file = "parallel_test_results.json"
    with open(results_file, 'w') as f:
        json.dump(all_results, f, indent=2)
    print(f"\nResults saved to: {results_file}")
    
    print(f"\nCompleted at: {time.strftime('%Y-%m-%d %H:%M:%S')}")


if __name__ == "__main__":
    main()
