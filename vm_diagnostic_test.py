#!/usr/bin/env python3
"""
NSS VM Diagnostic Test
VM Cloud Service Provider 57 / 58 / 59
Tests upload variance using 3 SEPARATE VMs (each with own disk)
Run: sudo ~/nss_env/bin/python3 vm_diagnostic_test.py
"""

import sys, os, time, subprocess, json, threading
sys.path.insert(0, 'src')

import boto3
from botocore.client import Config
from botocore.exceptions import ClientError

# ─────────────────────────────────────────────────────────────────────────────
#  VM CLOUD SERVICE PROVIDER DEFINITIONS  57 / 58 / 59
# ─────────────────────────────────────────────────────────────────────────────
VM_CLOUDS = [
    {
        "name":       "VM-CSP-AWS   (133.16.241.59)",
        "short":      "VM-CSP-AWS",
        "ip":         "133.16.241.59",
        "access_key": "minioadmin-aws",
        "secret_key": "Kim_2018!",
        "bucket":     "cloud-aws-s3",
        "try_ports":  [9000, 9002, 9001],
    },
    {
        "name":       "VM-CSP-GCP   (133.16.241.58)",
        "short":      "VM-CSP-GCP",
        "ip":         "133.16.241.58",
        "access_key": "minioadmin-gcp",
        "secret_key": "Kim_2018!",
        "bucket":     "cloud-gcp-s3",
        "try_ports":  [9000, 9002, 9001],
    },
    {
        "name":       "VM-CSP-Azure (133.16.241.57)",
        "short":      "VM-CSP-Azure",
        "ip":         "133.16.241.57",
        "access_key": "minioadmin-azure",
        "secret_key": "Kim_2018!",
        "bucket":     "cloud-azure-s3",
        "try_ports":  [9000, 9002, 9001],
    },
]

RESULTS_DIR  = "results"
TEST_SIZE_MB = 1000
ITERATIONS   = 5
PART_SIZE    = 64 * 1024 * 1024   # 64 MB multipart chunk

os.makedirs(RESULTS_DIR, exist_ok=True)

# ─────────────────────────────────────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def make_client(cloud, port):
    return boto3.client(
        "s3",
        endpoint_url      = f"http://{cloud['ip']}:{port}",
        aws_access_key_id     = cloud["access_key"],
        aws_secret_access_key = cloud["secret_key"],
        config = Config(
            signature_version  = "s3v4",
            connect_timeout    = 10,
            read_timeout       = 300,
            retries            = {"max_attempts": 1},
            max_pool_connections = 20,
        ),
        region_name = "us-east-1",
    )

def probe_port(cloud):
    """Try each port; return (client, port) for the first that responds."""
    for port in cloud["try_ports"]:
        try:
            c = make_client(cloud, port)
            c.list_buckets()
            return c, port
        except Exception:
            pass
    return None, None

# ─────────────────────────────────────────────────────────────────────────────
#  STEP 1 — CONNECTIVITY & PORT DETECTION
# ─────────────────────────────────────────────────────────────────────────────

def check_connectivity():
    print("\n[STEP 1] Probing VM connectivity and detecting MinIO ports...\n")
    ok = True
    for cloud in VM_CLOUDS:
        client, port = probe_port(cloud)
        if client is None:
            print(f"  ✗ {cloud['name']}  → UNREACHABLE on ports {cloud['try_ports']}")
            ok = False
        else:
            cloud["client"] = client
            cloud["port"]   = port
            print(f"  ✓ {cloud['name']}  → port {port}  connected")
    return ok

# ─────────────────────────────────────────────────────────────────────────────
#  STEP 2 — CLEAN EACH VM BUCKET BEFORE UPLOAD
# ─────────────────────────────────────────────────────────────────────────────

def clean_bucket(cloud):
    client = cloud["client"]
    bucket = cloud["bucket"]
    short  = cloud["short"]
    try:
        # Ensure bucket exists
        try:
            client.head_bucket(Bucket=bucket)
        except ClientError:
            client.create_bucket(Bucket=bucket)
            print(f"  ✓ {short}: bucket '{bucket}' created")
            return

        # List and delete all objects
        paginator = client.get_paginator("list_objects_v2")
        deleted   = 0
        for page in paginator.paginate(Bucket=bucket):
            objects = page.get("Contents", [])
            if objects:
                client.delete_objects(
                    Bucket=bucket,
                    Delete={"Objects": [{"Key": o["Key"]} for o in objects]},
                )
                deleted += len(objects)
        print(f"  ✓ {short}: bucket '{bucket}' cleaned  ({deleted} objects removed)")
    except Exception as e:
        print(f"  ✗ {short}: clean failed — {e}")

def clean_all_vms():
    print("\n[STEP 2] Cleaning all VM buckets before upload...\n")
    threads = [threading.Thread(target=clean_bucket, args=(c,)) for c in VM_CLOUDS]
    for t in threads: t.start()
    for t in threads: t.join()

# ─────────────────────────────────────────────────────────────────────────────
#  STEP 3 — MULTIPART UPLOAD / DOWNLOAD TO A SINGLE VM
# ─────────────────────────────────────────────────────────────────────────────

def upload_to_vm(cloud, data, key):
    client = cloud["client"]
    bucket = cloud["bucket"]
    size   = len(data)

    mpu    = client.create_multipart_upload(Bucket=bucket, Key=key)
    uid    = mpu["UploadId"]
    parts  = []
    offset = 0
    pnum   = 1

    while offset < size:
        chunk = data[offset: offset + PART_SIZE]
        resp  = client.upload_part(
            Bucket=bucket, Key=key, UploadId=uid,
            PartNumber=pnum, Body=chunk,
        )
        parts.append({"PartNumber": pnum, "ETag": resp["ETag"]})
        offset += len(chunk)
        pnum   += 1

    client.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=uid,
        MultipartUpload={"Parts": parts},
    )

def download_from_vm(cloud, key):
    resp = cloud["client"].get_object(Bucket=cloud["bucket"], Key=key)
    return resp["Body"].read()

# ─────────────────────────────────────────────────────────────────────────────
#  STEP 4 — PARALLEL UPLOAD TO ALL 3 VMs  (simulates NSS piece distribution)
# ─────────────────────────────────────────────────────────────────────────────

def parallel_upload(data, key):
    errors  = {}
    timings = {}

    def worker(cloud):
        t0 = time.perf_counter()
        try:
            upload_to_vm(cloud, data, key)
            timings[cloud["short"]] = time.perf_counter() - t0
        except Exception as e:
            errors[cloud["short"]] = str(e)
            timings[cloud["short"]] = None

    threads = [threading.Thread(target=worker, args=(c,)) for c in VM_CLOUDS]
    t_start = time.perf_counter()
    for t in threads: t.start()
    for t in threads: t.join()
    wall = time.perf_counter() - t_start

    return wall, timings, errors

def parallel_download(key):
    results = {}

    def worker(cloud):
        t0 = time.perf_counter()
        try:
            data = download_from_vm(cloud, key)
            results[cloud["short"]] = (time.perf_counter() - t0, len(data))
        except Exception as e:
            results[cloud["short"]] = (None, str(e))

    threads = [threading.Thread(target=worker, args=(c,)) for c in VM_CLOUDS]
    t_start = time.perf_counter()
    for t in threads: t.start()
    for t in threads: t.join()
    wall = time.perf_counter() - t_start

    return wall, results

# ─────────────────────────────────────────────────────────────────────────────
#  STEP 5 — MAIN TEST LOOP
# ─────────────────────────────────────────────────────────────────────────────

def run_tests():
    print(f"\n[STEP 3] Generating {TEST_SIZE_MB} MB test payload...")
    import secrets
    data = secrets.token_bytes(TEST_SIZE_MB * 1024 * 1024)
    print(f"  ✓ {len(data) / (1024**2):.0f} MB payload ready")

    up_results   = []
    down_results = []
    key          = "vm_diagnostic_test.bin"

    print(f"\n[STEP 4] Running {ITERATIONS} × {TEST_SIZE_MB} MB parallel uploads to 3 VMs...\n")

    for i in range(1, ITERATIONS + 1):
        print(f"  Iteration {i}/{ITERATIONS}...")

        # Upload
        wall_up, up_timings, up_errors = parallel_upload(data, key)
        mb_s_up = (TEST_SIZE_MB) / wall_up
        label = "NORMAL ✓" if mb_s_up >= 40 else "SLOW ❌"
        print(f"    Upload:   {mb_s_up:6.1f} MB/s  ({wall_up:.2f}s)  {label}")
        for vm, t in up_timings.items():
            tag = f"{(TEST_SIZE_MB/t):.1f} MB/s" if t else "FAILED"
            print(f"      {vm}: {tag}")
        if up_errors:
            for vm, err in up_errors.items():
                print(f"      ✗ {vm}: {err}")
        up_results.append(mb_s_up)

        # Download
        wall_dn, dn_results_iter = parallel_download(key)
        mb_s_dn = (TEST_SIZE_MB) / wall_dn
        print(f"    Download: {mb_s_dn:6.1f} MB/s  ({wall_dn:.2f}s)")
        down_results.append(mb_s_dn)
        print()

    return up_results, down_results

# ─────────────────────────────────────────────────────────────────────────────
#  STEP 6 — REPORT
# ─────────────────────────────────────────────────────────────────────────────

def print_report(up_results, down_results, old_up_mean=34.1, old_up_range=61.9):
    import statistics
    print("=" * 70)
    print("  VM DIAGNOSTIC SUMMARY  —  Cloud Service Provider 57 / 58 / 59")
    print("=" * 70)

    u_mean  = statistics.mean(up_results)
    u_min   = min(up_results)
    u_max   = max(up_results)
    u_range = u_max - u_min
    u_stdev = statistics.stdev(up_results) if len(up_results) > 1 else 0

    d_mean  = statistics.mean(down_results)
    d_range = max(down_results) - min(down_results)

    up_variance_ok   = u_range < 20
    up_speed_ok      = u_mean  > 50

    print(f"\nUPLOAD PERFORMANCE ({TEST_SIZE_MB} MB × {ITERATIONS} iterations):")
    print(f"  Mean:   {u_mean:6.1f} MB/s")
    print(f"  Min:    {u_min:6.1f} MB/s")
    print(f"  Max:    {u_max:6.1f} MB/s")
    print(f"  Range:  {u_range:6.1f} MB/s  {'LOW VARIANCE ✓' if up_variance_ok else 'HIGH VARIANCE ❌'}")
    print(f"  Stdev:  {u_stdev:6.1f} MB/s")

    print(f"\nDOWNLOAD PERFORMANCE:")
    print(f"  Mean:   {d_mean:6.1f} MB/s")
    print(f"  Range:  {d_range:6.1f} MB/s")

    print(f"\nCOMPARISON vs SINGLE-BOX TRUENAS (133.16.241.50):")
    print(f"  Old upload mean:   {old_up_mean:6.1f} MB/s   New: {u_mean:6.1f} MB/s  "
          f"({'FASTER ✓' if u_mean > old_up_mean else 'SLOWER ❌'})")
    print(f"  Old upload range:  {old_up_range:6.1f} MB/s   New: {u_range:6.1f} MB/s  "
          f"({'BETTER ✓' if u_range < old_up_range else 'WORSE ❌'})")

    print(f"\nDIAGNOSIS:")
    if up_variance_ok and up_speed_ok:
        print("  ✓ ZFS contention ELIMINATED — separate VM disks working as expected")
        print("  ✓ Upload variance is within acceptable range for paper reporting")
    elif up_variance_ok:
        print("  ✓ Variance fixed — but throughput lower than expected")
        print("  → Check VM disk type / iperf3 between client and VMs")
    else:
        print("  ❌ Variance still present — likely network issue between client and VMs")
        print("  → Run iperf3 test between client and each VM to confirm bandwidth")

    # Save JSON
    ts = time.strftime("%Y%m%d_%H%M%S")
    report = {
        "timestamp":    ts,
        "test_size_mb": TEST_SIZE_MB,
        "iterations":   ITERATIONS,
        "vms": [c["name"] for c in VM_CLOUDS],
        "upload": {
            "results_mb_s": up_results,
            "mean": round(u_mean, 2),
            "min":  round(u_min, 2),
            "max":  round(u_max, 2),
            "range": round(u_range, 2),
            "stdev": round(u_stdev, 2),
        },
        "download": {
            "results_mb_s": down_results,
            "mean": round(d_mean, 2),
            "range": round(d_range, 2),
        },
        "vs_truenas": {
            "old_mean_mb_s":  old_up_mean,
            "old_range_mb_s": old_up_range,
            "new_mean_mb_s":  round(u_mean, 2),
            "new_range_mb_s": round(u_range, 2),
        },
    }
    out_path = f"{RESULTS_DIR}/vm_diagnostic_{ts}.json"
    with open(out_path, "w") as f:
        json.dump(report, f, indent=2)

    print(f"\n✓ Full report saved: {out_path}")
    print("=" * 70 + "\n")

# ─────────────────────────────────────────────────────────────────────────────
#  ENTRY POINT
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("\n" + "=" * 70)
    print("  NSS VM DIAGNOSTIC TEST")
    print("  VM Cloud Service Provider  57-Azure / 58-GCP / 59-AWS")
    print("  Separate-disk VMs vs single ZFS box (133.16.241.50)")
    print("=" * 70)

    # Step 1: connectivity
    if not check_connectivity():
        print("\n✗ One or more VMs unreachable. Fix connectivity before proceeding.")
        sys.exit(1)

    # Step 2: clean buckets
    clean_all_vms()

    # Steps 3-4: run tests
    up_results, down_results = run_tests()

    # Step 5: report
    print_report(up_results, down_results)
