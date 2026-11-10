#!/usr/bin/env python3
"""
T16 — Unencrypted Comparison
=============================
Purpose:
    Run the NSS-EC pipeline WITHOUT AES-256-GCM encryption and WITHOUT
    Shamir key splitting. Upload raw RS-encoded shards directly to MinIO.
    Compare timing and memory against T15 (full pipeline) to isolate the
    cost of cryptographic operations from raw transfer cost.

Supervisor context (action item 5):
    "Is it worth encrypting? Compare storage and retrieval with an
    unencrypted version."

What changes vs T15:
    - stage_key_derive  REMOVED
    - stage_aes_encrypt REMOVED  (raw shards uploaded instead)
    - stage_shamir_split REMOVED
    Upload receives RS-encoded shards directly — no key material generated.

Metrics (same as T15):
    - wall time per stage (perf_counter)
    - tracemalloc peak allocation per stage
    - process RSS before/after per stage (psutil)

Run:
    sudo /home/nkimr25/nss_env/bin/python3 T16_local_v1.py

Results:
    results/T16_local_v1_results.json
"""

import io, os, json, time, tracemalloc, traceback, secrets
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

import psutil
import boto3
import zfec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM   # noqa (keep dep check easy)

# ── Config ────────────────────────────────────────────────────────────────────
CSP_ENDPOINTS = {
    "japan": "http://133.16.241.50:9000",
    "apac":  "http://133.16.241.50:9010",
    "us":    "http://133.16.241.50:9020",
}
CSP_CREDENTIALS = {
    "japan": {"access_key": "minioadmin-aws",   "secret_key": "NestedSSS_AWS_2025!"},
    "apac":  {"access_key": "minioadmin-gcp",   "secret_key": "NestedSSS_GCP_2025!"},
    "us":    {"access_key": "minioadmin-azure",  "secret_key": "NestedSSS_Azure_2025!"},
}
BUCKET       = "nss-t16"
FILE_SIZES   = [100, 300, 500, 800, 1000]   # MB
REPS         = 5
RESULTS_PATH = "/home/nkimr25/nested-sss-project/results/T16_local_v1_results.json"

K_DATA  = 6; RS_N = 9
SHARD_LAYOUT = {"japan": [0,1,6], "apac": [2,3,7], "us": [4,5,8]}

# ── Helpers ───────────────────────────────────────────────────────────────────
def ram_mb():
    return psutil.Process(os.getpid()).memory_info().rss / 1_048_576

def system_ram():
    v = psutil.virtual_memory()
    return {"total_mb": v.total/1e6, "available_mb": v.available/1e6,
            "used_mb": v.used/1e6, "percent": v.percent}

def stage(label, fn, *args, **kwargs):
    rss_before = ram_mb()
    tracemalloc.start()
    t0 = time.perf_counter()
    result = fn(*args, **kwargs)
    elapsed = time.perf_counter() - t0
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return result, {
        "stage": label, "time_s": round(elapsed, 4),
        "peak_alloc_mb": round(peak/1e6, 2),
        "rss_before_mb": round(rss_before, 2),
        "rss_after_mb":  round(ram_mb(), 2),
        "rss_delta_mb":  round(ram_mb() - rss_before, 2),
        "sys_used_pct":  system_ram()["percent"],
    }

def make_client(csp):
    return boto3.client("s3",
        endpoint_url          = CSP_ENDPOINTS[csp],
        aws_access_key_id     = CSP_CREDENTIALS[csp]["access_key"],
        aws_secret_access_key = CSP_CREDENTIALS[csp]["secret_key"],
        config=boto3.session.Config(signature_version="s3v4",
                                    max_pool_connections=10))

# ── Pipeline stages ───────────────────────────────────────────────────────────
def stage_generate(size_bytes):
    return os.urandom(size_bytes)

def stage_rs_encode(data):
    pad = (K_DATA - len(data) % K_DATA) % K_DATA
    padded = data + b'\x00' * pad
    chunk = len(padded) // K_DATA
    shards = [padded[i*chunk:(i+1)*chunk] for i in range(K_DATA)]
    enc = zfec.Encoder(K_DATA, RS_N)
    return enc.encode(shards)   # list of 9 raw (unencrypted) shards

def _upload_one_csp(csp, shards, indices, key):
    client = make_client(csp)
    with ThreadPoolExecutor(max_workers=3) as pool:
        futs = {pool.submit(client.put_object,
                            Bucket=BUCKET, Key=f"{key}/shard_{idx}",
                            Body=io.BytesIO(shards[idx]),
                            ContentLength=len(shards[idx])): idx
                for idx in indices}
        for f in as_completed(futs):
            f.result()

def stage_upload(shards, obj_key):
    t0 = time.perf_counter()
    rss_b = ram_mb()
    tracemalloc.start()
    with ThreadPoolExecutor(max_workers=3) as pool:
        futs = {pool.submit(_upload_one_csp, csp, shards, indices, obj_key): csp
                for csp, indices in SHARD_LAYOUT.items()}
        for f in as_completed(futs):
            f.result()
    _, peak_up = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    elapsed = time.perf_counter() - t0
    return elapsed, {
        "stage": "upload", "time_s": round(elapsed, 4),
        "peak_alloc_mb": round(peak_up/1e6, 2),
        "rss_before_mb": round(rss_b, 2),
        "rss_after_mb":  round(ram_mb(), 2),
        "rss_delta_mb":  round(ram_mb() - rss_b, 2),
        "sys_used_pct":  system_ram()["percent"],
        "throughput_mbps": round((FILE_SIZES[0]*1e6 / elapsed), 2),  # overwritten below
    }

# ── Single iteration ──────────────────────────────────────────────────────────
def run_iteration(size_mb, rep):
    size_bytes = size_mb * 1024 * 1024
    obj_key = f"t16/{size_mb}mb/rep{rep}/{secrets.token_hex(4)}"
    record = {"size_mb": size_mb, "rep": rep, "obj_key": obj_key,
              "timestamp": datetime.utcnow().isoformat(),
              "encrypted": False, "stages": {}}

    data, m = stage("generate", stage_generate, size_bytes)
    record["stages"]["generate"] = m

    shards, m = stage("rs_encode", stage_rs_encode, data)
    record["stages"]["rs_encode"] = m
    del data

    # ── NO key derivation, NO AES encrypt, NO Shamir split ──────────────────

    upload_wall, m = stage_upload(shards, obj_key)
    m["throughput_mbps"] = round(size_bytes / 1e6 / upload_wall, 2) if upload_wall > 0 else 0
    record["stages"]["upload"] = m

    record["total_time_s"] = sum(v["time_s"] for v in record["stages"].values())
    print(f"  rep {rep:02d} | {size_mb:4d} MB | "
          f"total {record['total_time_s']:.1f}s | "
          f"upload {upload_wall:.1f}s | "
          f"RAM {record['stages']['upload']['sys_used_pct']}%")
    return record

# ── Main ──────────────────────────────────────────────────────────────────────
def main():
    os.makedirs(os.path.dirname(RESULTS_PATH), exist_ok=True)
    for csp in CSP_ENDPOINTS:
        try:
            c = make_client(csp)
            c.head_bucket(Bucket=BUCKET)
        except Exception:
            try:
                make_client(csp).create_bucket(Bucket=BUCKET)
                print(f"[setup] created bucket '{BUCKET}' on {csp}")
            except Exception as e:
                print(f"[setup] WARNING: {csp}: {e}")

    all_results = []
    print(f"\nT16 Unencrypted Comparison — {len(FILE_SIZES)} sizes × {REPS} reps (no AES, no Shamir)\n")
    for size_mb in FILE_SIZES:
        print(f"\n── {size_mb} MB ───────────────────────────────")
        for rep in range(1, REPS + 1):
            try:
                rec = run_iteration(size_mb, rep)
                all_results.append(rec)
                with open(RESULTS_PATH, "w") as f:
                    json.dump(all_results, f, indent=2)
            except Exception as e:
                print(f"  ERROR rep {rep} {size_mb}MB: {e}")
                traceback.print_exc()
            time.sleep(3)
    print(f"\nDone. {len(all_results)} records → {RESULTS_PATH}")

if __name__ == "__main__":
    main()
