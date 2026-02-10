#!/usr/bin/env python3
"""
Quick benchmark for optimized implementation
Target: >100 MB/s for both sequential and parallel
"""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from nested_sss_optimized import NestedSSSOptimized, DEFAULT_CONFIG

def run_quick_test():
    """Test optimized version at 100MB intervals"""
    
    sizes = [100, 200, 300, 400, 500, 600, 700, 800, 900, 1000]
    system = NestedSSSOptimized(DEFAULT_CONFIG, max_workers=15)
    
    print("\n" + "="*70)
    print("OPTIMIZED NESTED SSS BENCHMARK - Target: >100 MB/s")
    print("="*70)
    print("\nKey improvements:")
    print("  1. Binary data (not hex) - 2x speedup")
    print("  2. Connection pooling - reuses HTTP connections")
    print("  3. Multiprocessing encryption - uses all CPU cores")
    print("  4. Optimized network ops")
    print("\n" + "="*70)
    
    results = {'sequential': [], 'parallel': []}
    
    for size in sizes:
        print(f"\n--- {size}MB ---")
        
        # Create test file
        test_file = f'/tmp/test_opt_{size}mb.bin'
        with open(test_file, 'wb') as f:
            f.write(os.urandom(size * 1024 * 1024))
        
        filename = os.path.basename(test_file)
        
        # Sequential
        try:
            seq_up = system.upload_file_sequential_optimized(test_file)
            seq_down = system.download_file_sequential_optimized(filename, f'/tmp/rec_seq_{size}.bin')
            results['sequential'].append({
                'size': size,
                'upload': seq_up['throughput_mbps'],
                'download': seq_down['throughput_mbps']
            })
            os.remove(f'/tmp/rec_seq_{size}.bin')
        except Exception as e:
            print(f"  Sequential failed: {e}")
        
        # Parallel
        try:
            par_up = system.upload_file_parallel_optimized(test_file)
            par_down = system.download_file_parallel_optimized(filename, f'/tmp/rec_par_{size}.bin')
            results['parallel'].append({
                'size': size,
                'upload': par_up['throughput_mbps'],
                'download': par_down['throughput_mbps']
            })
            os.remove(f'/tmp/rec_par_{size}.bin')
        except Exception as e:
            print(f"  Parallel failed: {e}")
        
        # Cleanup
        os.remove(test_file)
    
    # Summary
    print("\n" + "="*70)
    print("RESULTS SUMMARY")
    print("="*70)
    print(f"{'Size':<10} {'Seq Upload':<15} {'Par Upload':<15} {'Seq Download':<15} {'Par Download'}")
    print("-"*70)
    
    for i, size in enumerate(sizes):
        if i < len(results['sequential']) and i < len(results['parallel']):
            seq = results['sequential'][i]
            par = results['parallel'][i]
            print(f"{size:>4}MB    "
                  f"{seq['upload']:>6.1f} MB/s     "
                  f"{par['upload']:>6.1f} MB/s     "
                  f"{seq['download']:>6.1f} MB/s     "
                  f"{par['download']:>6.1f} MB/s")
    
    # Check if target met
    print("\n" + "="*70)
    print("TARGET CHECK (>100 MB/s):")
    print("="*70)
    
    if results['sequential'] and results['parallel']:
        avg_seq_up = sum([r['upload'] for r in results['sequential']]) / len(results['sequential'])
        avg_par_up = sum([r['upload'] for r in results['parallel']]) / len(results['parallel'])
        avg_seq_down = sum([r['download'] for r in results['sequential']]) / len(results['sequential'])
        avg_par_down = sum([r['download'] for r in results['parallel']]) / len(results['parallel'])
        
        print(f"Sequential Upload:   {avg_seq_up:.1f} MB/s {'✓' if avg_seq_up > 100 else '✗ (need more)'}")
        print(f"Parallel Upload:     {avg_par_up:.1f} MB/s {'✓' if avg_par_up > 100 else '✗ (need more)'}")
        print(f"Sequential Download: {avg_seq_down:.1f} MB/s {'✓' if avg_seq_down > 100 else '✗ (need more)'}")
        print(f"Parallel Download:   {avg_par_down:.1f} MB/s {'✓' if avg_par_down > 100 else '✗ (need more)'}")
        
        if all([avg_seq_up > 100, avg_par_up > 100, avg_seq_down > 100, avg_par_down > 100]):
            print("\n🎉 TARGET ACHIEVED! All operations >100 MB/s!")
        else:
            print("\n⚠️ Target not fully met - may need further optimization")
    
    print("="*70)

if __name__ == "__main__":
    run_quick_test()
