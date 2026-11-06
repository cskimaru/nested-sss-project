"""
T15 — Memory Utilisation & Pipeline Stage Profiling
====================================================
Purpose:
    For each file size, measure:
      (a) how much memory each NSS-EC pipeline stage allocates (tracemalloc)
      (b) how long each stage takes (perf_counter)
      (c) system-level RAM at each stage (psutil)
    Focus: identify which stage dominates memory and time, especially on APAC.

Supervisor context:
    - S3 buffer (64 MB) caused system thrashing → throughput fell
    - All parallel processes share total RAM → need to know each one's footprint
    - APAC throughput gap between S3/S4 may be a pipelining effect
    - Goal: profile every stage so we can fix the balance

Run:
    sudo /home/nkimr25/nss_env/bin/python3 T15_memory_profile.py

Results saved to:
    results/T15_memory_profile_results.json
"""

import os
import sys
import json
import time
import tracemalloc
import traceback
import hashlib
import secrets
import struct
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

import psutil          # pip install psutil  (if not already installed)
import boto3           # already installed in nss_env
import zfec            # already installed
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# ─────────────────────────────────────────────────────────────────────────────
# ADJUST: MinIO endpoints — match your T10/T14 config
# ─────────────────────────────────────────────────────────────────────────────
CSP_ENDPOINTS = {
    "japan": "http://133.16.241.50:9000",   # ← ADJUST if changed
    "apac":  "http://133.16.241.50:9010",   # ← ADJUST if changed
    "us":    "http://133.16.241.50:9020",   # ← ADJUST if changed
}

# ─────────────────────────────────────────────────────────────────────────────
# ADJUST: MinIO credentials
# ─────────────────────────────────────────────────────────────────────────────
MINIO_ACCESS_KEY = "minioadmin"             # ← ADJUST
MINIO_SECRET_KEY = "minioadmin"             # ← ADJUST

# ─────────────────────────────────────────────────────────────────────────────
# ADJUST: Bucket name (must already exist in each MinIO instance)
# ─────────────────────────────────────────────────────────────────────────────
BUCKET = "nss-t15"                          # ← ADJUST — create this bucket first
                                            #   or reuse your existing one

# ─────────────────────────────────────────────────────────────────────────────
# ADJUST: File sizes to test (bytes). Start small to confirm profiling works,
#         then run the full set.
# ─────────────────────────────────────────────────────────────────────────────
FILE_SIZES = [
    100  * 1024 * 1024,   # 100 MB
    300  * 1024 * 1024,   # 300 MB
    500  * 1024 * 1024,   # 500 MB
    800  * 1024 * 1024,   # 800 MB
    1000 * 1024 * 1024,   # 1000 MB
]

# ─────────────────────────────────────────────────────────────────────────────
# ADJUST: Repetitions per file size. 5 is enough for profiling — it adds
#         overhead so keep lower than T10's 30.
# ─────────────────────────────────────────────────────────────────────────────
REPS = 5                                    # ← ADJUST

# ─────────────────────────────────────────────────────────────────────────────
# ADJUST: Output path — keep consistent with your results/ folder in the repo
# ─────────────────────────────────────────────────────────────────────────────
RESULTS_PATH = "/home/nkimr25/nested-sss-project/results/T15_memory_profile_results.json"
# ← ADJUST path if your project lives elsewhere


# ─────────────────────────────────────────────────────────────────────────────
# RS / crypto constants — match T10 v5 exactly, do NOT adjust
# ─────────────────────────────────────────────────────────────────────────────
K_DATA   = 6    # zfec data shards
M_PARITY = 3    # zfec parity shards
N_TOTAL  = 9    # total shards
SHARD_LAYOUT = {
    "japan": [0, 1, 6],
    "apac":  [2, 3, 7],
    "us":    [4, 5, 8],
}

# ─────────────────────────────────────────────────────────────────────────────
# Shamir over GF(p) — same prime as T10 v5
# ─────────────────────────────────────────────────────────────────────────────
PRIME = 2**521 - 1

def _shamir_split(secret_int: int, k: int = 2, n: int = 3) -> list:
    coeffs = [secret_int] + [secrets.randbelow(PRIME) for _ in range(k - 1)]
    shares = []
    for x in range(1, n + 1):
        y = sum(c * pow(x, i, PRIME) for i, c in enumerate(coeffs)) % PRIME
        shares.append((x, y))
    return shares

# ─────────────────────────────────────────────────────────────────────────────
# boto3 client factory
# ─────────────────────────────────────────────────────────────────────────────
def make_client(csp: str):
    return boto3.client(
        "s3",
        endpoint_url=CSP_ENDPOINTS[csp],
        aws_access_key_id=MINIO_ACCESS_KEY,
        aws_secret_access_key=MINIO_SECRET_KEY,
        config=boto3.session.Config(
            signature_version="s3v4",
            max_pool_connections=10,
        ),
    )

# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────
def ram_mb() -> float:
    """Current process RSS in MB."""
    return psutil.Process(os.getpid()).memory_info().rss / (1024 * 1024)

def system_ram() -> dict:
    """System-wide memory snapshot in MB."""
    v = psutil.virtual_memory()
    return {
        "total_mb":     v.total     / 1e6,
        "available_mb": v.available / 1e6,
        "used_mb":      v.used      / 1e6,
        "percent":      v.percent,
    }

def stage(label: str, fn, *args, **kwargs):
    """
    Run fn(*args, **kwargs) while measuring:
      - wall time (perf_counter)
      - tracemalloc peak allocation
      - process RSS before and after
      - system RAM before and after
    Returns (result, metrics_dict).
    """
    sys_before  = system_ram()
    rss_before  = ram_mb()

    tracemalloc.start()
    t0 = time.perf_counter()
    result = fn(*args, **kwargs)
    elapsed = time.perf_counter() - t0
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    rss_after  = ram_mb()
    sys_after  = system_ram()

    metrics = {
        "stage":            label,
        "time_s":           round(elapsed, 4),
        "peak_alloc_mb":    round(peak / 1e6, 2),
        "rss_before_mb":    round(rss_before,  2),
        "rss_after_mb":     round(rss_after,   2),
        "rss_delta_mb":     round(rss_after - rss_before, 2),
        "sys_avail_before": round(sys_before["available_mb"], 1),
        "sys_avail_after":  round(sys_after["available_mb"],  1),
        "sys_used_pct":     sys_after["percent"],
    }
    return result, metrics


# ─────────────────────────────────────────────────────────────────────────────
# Pipeline stages (same logic as T10 v5)
# ─────────────────────────────────────────────────────────────────────────────

def stage_generate(size_bytes: int):
    return os.urandom(size_bytes)

def stage_rs_encode(data: bytes):
    # Pad to multiple of K_DATA
    pad = (K_DATA - len(data) % K_DATA) % K_DATA
    padded = data + b'\x00' * pad
    chunk = len(padded) // K_DATA
    data_shards = [padded[i*chunk:(i+1)*chunk] for i in range(K_DATA)]
    enc = zfec.Encoder(K_DATA, N_TOTAL)
    all_shards = enc.encode(data_shards)
    return all_shards, len(padded)

def stage_key_derive(master_key: bytes):
    keys = []
    for i in range(N_TOTAL):
        hkdf = HKDF(algorithm=SHA256(), length=32, salt=None,
                    info=f"shard-{i}".encode())
        keys.append(hkdf.derive(master_key))
    return keys

def stage_encrypt(shards: list, keys: list):
    encrypted = []
    for i, (shard, key) in enumerate(zip(shards, keys)):
        aes = AESGCM(key)
        nonce = secrets.token_bytes(12)
        ct = aes.encrypt(nonce, shard, None)
        encrypted.append(nonce + ct)
    return encrypted

def stage_shamir(master_key: bytes):
    mk_int = int.from_bytes(master_key, "big") % PRIME
    shares = _shamir_split(mk_int, k=2, n=3)
    return shares

def _upload_one_csp(csp: str, shards: list, indices: list, key: str):
    client = make_client(csp)
    with ThreadPoolExecutor(max_workers=3) as pool:
        futs = {
            pool.submit(
                client.put_object,
                Bucket=BUCKET,
                Key=f"{key}/shard_{idx}",
                Body=shards[idx],
                ContentLength=len(shards[idx]),
            ): idx
            for idx in indices
        }
        for f in as_completed(futs):
            f.result()  # raise on error

def stage_upload(encrypted_shards: list, obj_key: str):
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=3) as pool:
        futs = {
            pool.submit(_upload_one_csp, csp, encrypted_shards, indices, obj_key): csp
            for csp, indices in SHARD_LAYOUT.items()
        }
        csp_times = {}
        for f in as_completed(futs):
            csp = futs[f]
            f.result()
        # individual CSP timing is approximate here; total wall is primary
    return time.perf_counter() - t0


# ─────────────────────────────────────────────────────────────────────────────
# Single iteration — returns all stage metrics
# ─────────────────────────────────────────────────────────────────────────────
def run_iteration(size_bytes: int, rep: int) -> dict:
    label = f"{size_bytes // (1024*1024)}mb"
    obj_key = f"t15/{label}/rep{rep}/{secrets.token_hex(4)}"
    master_key = secrets.token_bytes(32)

    record = {
        "size_bytes": size_bytes,
        "size_label": label,
        "rep":        rep,
        "obj_key":    obj_key,
        "timestamp":  datetime.utcnow().isoformat(),
        "stages":     {},
        "system_ram_start": system_ram(),
    }

    # 1. Generate random data
    data, m = stage("generate", stage_generate, size_bytes)
    record["stages"]["generate"] = m

    # 2. RS encode
    (shards, padded_len), m = stage("rs_encode", stage_rs_encode, data)
    record["stages"]["rs_encode"] = m
    del data   # free raw data before encrypt to see true per-stage memory

    # 3. Key derivation
    keys, m = stage("key_derive", stage_key_derive, master_key)
    record["stages"]["key_derive"] = m

    # 4. AES-256-GCM encrypt
    encrypted, m = stage("aes_encrypt", stage_encrypt, shards, keys)
    record["stages"]["aes_encrypt"] = m
    del shards  # free plaintext shards

    # 5. Shamir split
    shares, m = stage("shamir_split", stage_shamir, master_key)
    record["stages"]["shamir_split"] = m

    # 6. Upload (all CSPs in parallel)
    t0 = time.perf_counter()
    rss_b = ram_mb()
    sys_b = system_ram()
    tracemalloc.start()
    upload_wall = stage_upload(encrypted, obj_key)
    _, peak_up = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    rss_a = ram_mb()
    sys_a = system_ram()

    record["stages"]["upload"] = {
        "stage":            "upload",
        "time_s":           round(upload_wall, 4),
        "peak_alloc_mb":    round(peak_up / 1e6, 2),
        "rss_before_mb":    round(rss_b, 2),
        "rss_after_mb":     round(rss_a, 2),
        "rss_delta_mb":     round(rss_a - rss_b, 2),
        "sys_avail_before": round(sys_b["available_mb"], 1),
        "sys_avail_after":  round(sys_a["available_mb"], 1),
        "sys_used_pct":     sys_a["percent"],
        "throughput_mbps":  round((size_bytes / 1e6) / upload_wall, 2) if upload_wall > 0 else 0,
    }

    record["system_ram_end"] = system_ram()
    record["total_time_s"]   = sum(
        v["time_s"] for v in record["stages"].values()
    )

    # print progress
    print(f"  rep {rep:02d} | {label:7s} | "
          f"total {record['total_time_s']:.1f}s | "
          f"upload {upload_wall:.1f}s | "
          f"RAM used {record['system_ram_end']['percent']}%")

    return record


# ─────────────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────────────
def main():
    os.makedirs(os.path.dirname(RESULTS_PATH), exist_ok=True)

    # Ensure bucket exists in all CSPs
    for csp in CSP_ENDPOINTS:
        try:
            c = make_client(csp)
            c.head_bucket(Bucket=BUCKET)
        except Exception:
            try:
                c.create_bucket(Bucket=BUCKET)
                print(f"[setup] created bucket '{BUCKET}' on {csp}")
            except Exception as e:
                print(f"[setup] WARNING: could not create bucket on {csp}: {e}")

    all_results = []
    total = len(FILE_SIZES) * REPS

    print(f"\nT15 Memory & Profile  —  {len(FILE_SIZES)} sizes × {REPS} reps = {total} iterations")
    print(f"Results → {RESULTS_PATH}\n")

    for size in FILE_SIZES:
        label = f"{size // (1024*1024)} MB"
        print(f"\n── {label} ─────────────────────────────")
        for rep in range(1, REPS + 1):
            try:
                rec = run_iteration(size, rep)
                all_results.append(rec)
                # Save after every iteration so progress survives interruption
                with open(RESULTS_PATH, "w") as f:
                    json.dump(all_results, f, indent=2)
            except Exception as e:
                print(f"  ERROR rep {rep} {label}: {e}")
                traceback.print_exc()

    print(f"\nDone. {len(all_results)} records saved to {RESULTS_PATH}")


if __name__ == "__main__":
    main()