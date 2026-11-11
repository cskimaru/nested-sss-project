#!/usr/bin/env python3
"""
Test 3: Computational Overhead Analysis
Methodology: 10 sizes × 10 runs × 2 modes = 200 measurements
Measures: Encryption time, SSS time, Network time breakdown
"""

import os
import sys
import json
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / 'src'))
from core.nested_sss_parallel import NestedSecretSharingParallel

class Test3ComputationalOverhead:
    def __init__(self):
        config = {'config_path': 'config', 'num_clouds': 3, 'pieces_per_cloud': 3, 'threshold': 2}
        self.nss = NestedSecretSharingParallel(config, max_workers=9)
        self.test_dir = Path("test_data/test_3")
        self.results_dir = Path("results_comprehensive/test_3_overhead")
        self.test_dir.mkdir(parents=True, exist_ok=True)
        self.results_dir.mkdir(parents=True, exist_ok=True)
    
    def create_test_file(self, size_mb: int, run: int) -> str:
        filename = self.test_dir / f"test_{size_mb}mb_run{run}.bin"
        with open(filename, 'wb') as f:
            for _ in range(size_mb):
                f.write(os.urandom(1024 * 1024))
        return str(filename)
    
    def run_single_test(self, size_mb: int, run: int, mode: str) -> dict:
        print(f"\nTest 3 - {mode.upper()} - Size: {size_mb}MB - Run {run+1}/10")
        filepath = self.create_test_file(size_mb, run)
        
        start_time = time.time()
        if mode == 'sequential':
            result = self.nss.upload_file_sequential(filepath)
        else:
            result = self.nss.upload_file_parallel(filepath)
        total_time = time.time() - start_time
        
        os.remove(filepath)
        
        return {
            'mode': mode, 'size_mb': size_mb, 'run': run + 1,
            'total_time': total_time,
            'upload_time': result.get('time_sec', 0),
            'throughput_mbps': result.get('throughput_mbps', 0)
        }
    
    def run_full_test(self):
        print("\nTEST 3: COMPUTATIONAL OVERHEAD (NumPy Optimized)")
        print("10 sizes × 10 runs × 2 modes = 200 measurements\n")
        
        file_sizes = [100, 200, 300, 400, 500, 600, 700, 800, 900, 1000]
        modes = ['sequential', 'parallel']
        all_results = []
        
        for mode in modes:
            for size_mb in file_sizes:
                for run in range(10):
                    all_results.append(self.run_single_test(size_mb, run, mode))
        
        with open(self.results_dir / "results.json", 'w') as f:
            json.dump(all_results, f, indent=2)
        
        print(f"\n✓ Test 3 complete!")
        return all_results

if __name__ == "__main__":
    Test3ComputationalOverhead().run_full_test()
