#!/usr/bin/env python3
"""
Nested Secret Sharing System - Baseline Performance Test
=========================================================
Tests: 100 MB to 1000 MB in 100 MB steps
Modes: Parallel and Sequential upload/download
Iterations: 30 per file size per mode
Output: Timestamped CSV + console log in results/
"""

import os
import sys
import csv
import time
import statistics
import hashlib
from datetime import datetime
from pathlib import Path

sys.path.insert(0, "src")
from core.nested_sss import NestedSecretSharing

SIZES_MB   = [100, 200, 300, 400, 500, 600, 700, 800, 900, 1000]
ITERATIONS = 30
TMP_FILE   = "/tmp/nss_baseline_test.bin"
TMP_OUT    = "/tmp/nss_baseline_recovered.bin"

Path("results").mkdir(exist_ok=True)
stamp    = datetime.now().strftime("%Y%m%d_%H%M%S")
csv_path = f"results/baseline_30iter_{stamp}.csv"

nss = NestedSecretSharing()

csv_fields = [
    "size_mb", "mode", "iteration",
    "upload_sec", "upload_mbps",
    "download_sec", "download_mbps",
    "integrity", "timestamp"
]

def wipe_objects(filename):
    import boto3
    from botocore.config import Config
    cfg = Config(s3={"addressing_style":"path"},
                 signature_version="s3v4", proxies={})
    clouds = [
        ("http://133.16.241.50:9000","minioadmin-aws","NestedSSS_AWS_2025!","truenas-s3-01"),
        ("http://133.16.241.50:9010","minioadmin-gcp","NestedSSS_GCP_2025!","truenas-s3-02"),
        ("http://133.16.241.50:9020","minioadmin-azure","NestedSSS_Azure_2025!","truenas-s3-03"),
    ]
    total = 0
    for ep, ak, sk, bk in clouds:
        client = boto3.client("s3", endpoint_url=ep,
                              aws_access_key_id=ak,
                              aws_secret_access_key=sk,
                              config=cfg, region_name="us-east-1")
        objects = client.list_objects_v2(Bucket=bk).get("Contents", [])
        targets = [o for o in objects if filename in o["Key"]]
        if targets:
            client.delete_objects(Bucket=bk,
                Delete={"Objects": [{"Key": o["Key"]} for o in targets]})
            total += len(targets)
    print(f"  Cleaned {total} objects from MinIO")

def run_iteration(size_mb, mode, iteration):
    data = os.urandom(size_mb * 1024 * 1024)
    original_hash = hashlib.sha256(data).hexdigest()
    with open(TMP_FILE, "wb") as f:
        f.write(data)
    filename = os.path.basename(TMP_FILE)

    up = nss.upload(TMP_FILE, mode=mode)
    dn = nss.download(filename, TMP_OUT, mode=mode)

    with open(TMP_OUT, "rb") as f:
        recovered_hash = hashlib.sha256(f.read()).hexdigest()
    integrity = original_hash == recovered_hash

    for p in [TMP_FILE, TMP_OUT]:
        if os.path.exists(p):
            os.unlink(p)

    return {
        "size_mb":       size_mb,
        "mode":          mode,
        "iteration":     iteration,
        "upload_sec":    round(up["total_time_sec"], 4),
        "upload_mbps":   round(up["throughput_mbps"], 4),
        "download_sec":  round(dn["total_time_sec"], 4),
        "download_mbps": round(dn["throughput_mbps"], 4),
        "integrity":     "PASS" if integrity else "FAIL",
        "timestamp":     datetime.now().isoformat(),
    }

def print_summary(size_mb, mode, rows):
    ups   = [r["upload_mbps"]   for r in rows]
    dns   = [r["download_mbps"] for r in rows]
    fails = sum(1 for r in rows if r["integrity"] == "FAIL")
    print(f"\n  {'─'*56}")
    print(f"  {size_mb} MB | {mode.upper()} | {len(rows)} iterations")
    print(f"  {'─'*56}")
    print(f"  Upload   mean={statistics.mean(ups):6.2f}  "
          f"std={statistics.stdev(ups):5.2f}  "
          f"min={min(ups):6.2f}  max={max(ups):6.2f}  MB/s")
    print(f"  Download mean={statistics.mean(dns):6.2f}  "
          f"std={statistics.stdev(dns):5.2f}  "
          f"min={min(dns):6.2f}  max={max(dns):6.2f}  MB/s")
    print(f"  Integrity failures: {fails}/{len(rows)}")

print("=" * 60)
print("  NESTED SSS - BASELINE PERFORMANCE TEST")
print(f"  Sizes: {SIZES_MB[0]}-{SIZES_MB[-1]} MB | Iterations: {ITERATIONS}")
print(f"  Results: {csv_path}")
print(f"  Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
print("=" * 60)

all_rows = []

with open(csv_path, "w", newline="") as csvf:
    writer = csv.DictWriter(csvf, fieldnames=csv_fields)
    writer.writeheader()

    for size_mb in SIZES_MB:
        filename = os.path.basename(TMP_FILE)
        print(f"\n{'='*60}")
        print(f"  FILE SIZE: {size_mb} MB")
        print(f"{'='*60}")

        for mode in ["parallel", "sequential"]:
            print(f"\n  Mode: {mode.upper()}")
            mode_rows = []

            for i in range(1, ITERATIONS + 1):
                sys.stdout.write(f"\r    Iteration {i:2d}/{ITERATIONS} ...")
                sys.stdout.flush()
                try:
                    row = run_iteration(size_mb, mode, i)
                    mode_rows.append(row)
                    all_rows.append(row)
                    writer.writerow(row)
                    csvf.flush()
                except Exception as e:
                    print(f"\n    ERROR iter {i}: {e}")

            print_summary(size_mb, mode, mode_rows)

        print(f"\n  Cleaning MinIO for {size_mb} MB file...")
        wipe_objects(filename)

print(f"\n{'='*60}")
print(f"  BASELINE COMPLETE")
print(f"  Total iterations: {len(all_rows)}")
print(f"  Results: {csv_path}")
print(f"  Finished: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
print(f"{'='*60}")

print(f"\n{'─'*72}")
print(f"{'Size':>6} {'Mode':<12} {'Up Mean':>9} {'Up Std':>8} {'Dn Mean':>9} {'Dn Std':>8} {'Fails':>6}")
print(f"{'─'*72}")
for size_mb in SIZES_MB:
    for mode in ["parallel", "sequential"]:
        rows = [r for r in all_rows
                if r["size_mb"] == size_mb and r["mode"] == mode]
        if not rows:
            continue
        ups   = [r["upload_mbps"]   for r in rows]
        dns   = [r["download_mbps"] for r in rows]
        fails = sum(1 for r in rows if r["integrity"] == "FAIL")
        print(f"{size_mb:>5}MB {mode:<12} "
              f"{statistics.mean(ups):>8.2f}  "
              f"{statistics.stdev(ups):>7.2f}  "
              f"{statistics.mean(dns):>8.2f}  "
              f"{statistics.stdev(dns):>7.2f}  "
              f"{fails:>5}")
print(f"{'─'*72}")
print(f"\nCSV saved: {csv_path}")
