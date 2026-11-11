#!/usr/bin/env python3
"""
Test 1: Sequential vs Parallel Upload Performance (Baseline)
Methodology: 10 sizes × 20 runs × 2 modes = 400 measurements
Expected: Parallel faster than Sequential (baseline comparison)
"""

import os
import sys
import json
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / 'src'))
from core.nested_sss_parallel import NestedSecretSharingParallel

class Test1SequentialVsParallel:
    """Compare sequential vs parallel upload performance"""
    
    def __init__(self):
        config = {
            'config_path': 'config',
            'num_clouds': 3,
            'pieces_per_cloud': 3,
            'threshold': 2
        }
        self.nss = NestedSecretSharingParallel(config, max_workers=9)
        self.test_dir = Path("test_data/test_1")
        self.results_dir = Path("results_comprehensive/test_1_sequential_vs_parallel")
        self.test_dir.mkdir(parents=True, exist_ok=True)
        self.results_dir.mkdir(parents=True, exist_ok=True)
    
    def create_test_file(self, size_mb: int, run: int) -> str:
        """Create test file"""
        filename = self.test_dir / f"test_{size_mb}mb_run{run}.bin"
        with open(filename, 'wb') as f:
            for _ in range(size_mb):
                f.write(os.urandom(1024 * 1024))
        return str(filename)
    
    def run_single_test(self, size_mb: int, run: int, mode: str) -> dict:
        """Run single upload test"""
        print(f"\n{'='*70}")
        print(f"Test 1 - {mode.upper()} - Size: {size_mb}MB - Run {run+1}/20")
        print(f"{'='*70}")
        
        filepath = self.create_test_file(size_mb, run)
        
        # Upload
        if mode == 'sequential':
            result = self.nss.upload_file_sequential(filepath)
        else:
            result = self.nss.upload_file_parallel(filepath)
        
        # Cleanup
        os.remove(filepath)
        
        print(f"✓ {mode.upper()}: {result.get('time_sec', 0):.2f}s, {result.get('throughput_mbps', 0):.2f} MB/s")
        
        return {
            'mode': mode,
            'size_mb': size_mb,
            'run': run + 1,
            'upload_time': result.get('time_sec', 0),
            'throughput_mbps': result.get('throughput_mbps', 0),
            'success': result.get('success', False)
        }
    
    def run_full_test(self):
        """Run complete Test 1"""
        print("\n" + "="*70)
        print("TEST 1: SEQUENTIAL VS PARALLEL PERFORMANCE")
        print("="*70)
        print("Baseline comparison (no TC simulation)")
        print("10 sizes × 20 runs × 2 modes = 400 measurements")
        print("="*70 + "\n")
        
        file_sizes = [100, 200, 300, 400, 500, 600, 700, 800, 900, 1000]
        modes = ['sequential', 'parallel']
        all_results = []
        
        for mode in modes:
            for size_mb in file_sizes:
                for run in range(20):
                    result = self.run_single_test(size_mb, run, mode)
                    all_results.append(result)
                    # ZFS cooldown — lets write buffers drain for stable next run
                    if run < 19:
                        print(f"  ⏳ Cooldown 120s...", end="", flush=True)
                        import time
                        for _ in range(120): time.sleep(1); print(".", end="", flush=True)
                        print(" done")
        
        # Save results
        results_file = self.results_dir / "results.json"
        with open(results_file, 'w') as f:
            json.dump(all_results, f, indent=2)
        
        print(f"\n✓ Test 1 complete! Results: {results_file}")
        return all_results

if __name__ == "__main__":
    test = Test1SequentialVsParallel()
    test.run_full_test()
