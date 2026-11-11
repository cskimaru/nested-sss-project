#!/usr/bin/env python3
"""Test RAW S3 upload speed without encryption/SSS overhead"""

import os
import sys
import time
from pathlib import Path

sys.path.insert(0, 'src')

from storage.s3_client import S3Client
import yaml

print("="*80)
print("RAW S3 PERFORMANCE TEST")
print("="*80)

# Load S3 config
with open('config/csp_endpoints.yaml', 'r') as f:
    config = yaml.safe_load(f)

clouds = []
for ep in config['endpoints']:
    client = S3Client(
        ep['endpoint_url'],
        ep['access_key'],
        ep['secret_key'],
        ep['bucket']
    )
    clouds.append({'name': ep['name'], 'client': client})

print(f"\nTesting {len(clouds)} clouds...")

# Test sizes
test_sizes = [10, 50, 100, 500, 1000]  # MB

results = []

for size_mb in test_sizes:
    print(f"\n{'='*80}")
    print(f"Testing {size_mb}MB raw upload...")
    print(f"{'='*80}")
    
    # Create test data
    test_data = os.urandom(size_mb * 1024 * 1024)
    
    # Test each cloud
    cloud_results = []
    for cloud in clouds:
        print(f"\n{cloud['name']}:")
        
        # Upload
        start = time.time()
        success = cloud['client'].put_object(f"raw_test_{size_mb}mb.bin", test_data)
        upload_time = time.time() - start
        
        if success:
            throughput = (size_mb / upload_time)
            print(f"  ✓ Upload: {upload_time:.2f}s → {throughput:.2f} MB/s")
            cloud_results.append(throughput)
        else:
            print(f"  ✗ Upload failed!")
            cloud_results.append(0)
    
    avg_throughput = sum(cloud_results) / len(cloud_results)
    max_throughput = max(cloud_results)
    
    print(f"\nAverage: {avg_throughput:.2f} MB/s")
    print(f"Maximum: {max_throughput:.2f} MB/s")
    
    results.append({
        'size_mb': size_mb,
        'avg_mbps': avg_throughput,
        'max_mbps': max_throughput,
        'clouds': cloud_results
    })

# Summary
print("\n" + "="*80)
print("RAW S3 PERFORMANCE SUMMARY")
print("="*80)
print(f"{'Size':>8} | {'Avg Speed':>12} | {'Max Speed':>12}")
print(f"{'(MB)':>8} | {'(MB/s)':>12} | {'(MB/s)':>12}")
print("-" * 80)

for r in results:
    print(f"{r['size_mb']:>8} | {r['avg_mbps']:>12.2f} | {r['max_mbps']:>12.2f}")

print("="*80)
print("\nThis shows MAXIMUM possible throughput without encryption/SSS")
print("="*80)
