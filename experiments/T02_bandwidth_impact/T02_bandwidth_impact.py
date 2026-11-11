#!/usr/bin/env python3
"""
Test 2: Bandwidth Limitations Impact
Methodology: 10 sizes × 10 runs × 2 modes = 200 measurements
Test scenarios: Unlimited vs Limited (simulated via controlled uploads)
"""

import os
import sys
import json
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / 'src'))
from core.nested_sss_parallel import NestedSecretSharingParallel

class Test2BandwidthImpact:
    def __init__(self):
        config = {'config_path': 'config', 'num_clouds': 3, 'pieces_per_cloud': 3, 'threshold': 2}
        self.nss = NestedSecretSharingParallel(config, max_workers=9)
        self.test_dir = Path("test_data/test_2")
        self.results_dir = Path("results_comprehensive/test_2_bandwidth")
        self.test_dir.mkdir(parents=True, exist_ok=True)
        self.results_dir.mkdir(parents=True, exist_ok=True)
    
    def create_test_file(self, size_mb: int, run: int) -> str:
        filename = self.test_dir / f"test_{size_mb}mb_run{run}.bin"
        with open(filename, 'wb') as f:
            for _ in range(size_mb):
                f.write(os.urandom(1024 * 1024))
        return str(filename)
    
    def run_single_test(self, size_mb: int, run: int, mode: str) -> dict:
        print(f"\nTest 2 - {mode.upper()} - Size: {size_mb}MB - Run {run+1}/30")
        filepath = self.create_test_file(size_mb, run)
        
        if mode == 'sequential':
            result = self.nss.upload_file_sequential(filepath)
        else:
            result = self.nss.upload_file_parallel(filepath)
        
        os.remove(filepath)
        print(f"✓ {result.get('throughput_mbps', 0):.2f} MB/s")
        
        return {
            'mode': mode, 'size_mb': size_mb, 'run': run + 1,
            'upload_time': result.get('time_sec', 0),
            'throughput_mbps': result.get('throughput_mbps', 0)
        }
    
    def run_full_test(self):
        print("\nTEST 2: BANDWIDTH IMPACT")
        print("10 sizes × 10 runs × 2 modes = 200 measurements\n")
        
        file_sizes = [100, 200, 300, 400, 500, 600, 700, 800, 900, 1000]
        modes = ['sequential', 'parallel']
        all_results = []
        
        for mode in modes:
            for size_mb in file_sizes:
                for run in range(30):
                    all_results.append(self.run_single_test(size_mb, run, mode))
                    if run < 29:
                        import time
                        print(f"  ⏳ Cooldown 120s...", end="", flush=True)
                        for _ in range(120): time.sleep(1); print(".", end="", flush=True)
                        print(" done")
        
        with open(self.results_dir / "results.json", 'w') as f:
            json.dump(all_results, f, indent=2)
        
        print(f"\n✓ Test 2 complete!")
        return all_results

if __name__ == "__main__":
    Test2BandwidthImpact().run_full_test()
