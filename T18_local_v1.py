#!/usr/bin/env python3
"""
T18 — Pipeline Overlap (Stream vs Batch)
=========================================
Purpose:
    Test whether overlapping AES encryption with upload reduces total wall
    time. The supervisor noted that the current pipeline finishes all
    processing then sends — "good pipelining could overlap processing and
    sending."

Two modes compared head-to-head:

  BATCH (current approach — matches T14/T15):
    1. RS encode all 9 shards
    2. AES-256-GCM encrypt ALL 9 shards  (complete)
    3. Upload ALL 9 shards to 3 CSPs     (complete)
    Total wait: encode + encrypt + upload (sequential phases)

  STREAM (pipelined approach):
    1. RS encode all 9 shards            (unchanged — zfec is atomic)
    2. For each shard, AES encrypt then immediately queue for upload.
       Encryption of shard i+1 and upload of shard i run concurrently.
       A producer thread encrypts shards and pushes to a queue;
       a consumer thread pool picks shards up and uploads them.
    Total wait: encode + max(encrypt_pipeline, upload_pipeline)
                (encryption and upload overlap)

Note on RS encode:
    zfec.Encoder.encode() is a single atomic operation — it cannot produce
    shards incrementally. RS encode always completes before the stream phase
    begins in both modes.

Metrics per iteration:
    - Total wall time (perf_counter)
    - RS encode time
    - Encrypt time (or encrypt+queue time in stream mode)
    - Upload time (or upload-consumer time in stream mode)
    - Overlap saving = batch_total - stream_total

Run:
    sudo /home/nkimr25/nss_env/bin/python3 T18_local_v1.py

Results:
    results/T18_local_v1_results.json
"""

import io, os, json, time, traceback, secrets, queue, threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

import psutil, boto3, zfec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes as crypto_hashes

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
BUCKET       = "nss-t18"
RESULTS_PATH = "/home/nkimr25/nested-sss-project/results/T18_local_v1_results.json"

FILE_SIZES_MB = [100, 300, 500, 800, 1000]
REPS          = 5

K_DATA  = 6; RS_N = 9; PRIME = 2**521 - 1
SHARD_LAYOUT = {"japan": [0,1,6], "apac": [2,3,7], "us": [4,5,8]}

# Map: shard index → which CSP it belongs to
SHARD_TO_CSP = {}
for _csp, _idxs in SHARD_LAYOUT.items():
    for _i in _idxs:
        SHARD_TO_CSP[_i] = _csp

# ── Helpers ───────────────────────────────────────────────────────────────────
def make_client(csp):
    return boto3.client("s3",
        endpoint_url          = CSP_ENDPOINTS[csp],
        aws_access_key_id     = CSP_CREDENTIALS[csp]["access_key"],
        aws_secret_access_key = CSP_CREDENTIALS[csp]["secret_key"],
        config=boto3.session.Config(signature_version="s3v4",
                                    max_pool_connections=10))

# pre-build one client per CSP (reuse across shards)
_CLIENTS = {}
def get_client(csp):
    if csp not in _CLIENTS:
        _CLIENTS[csp] = make_client(csp)
    return _CLIENTS[csp]

def rs_encode(data):
    pad    = (K_DATA - len(data) % K_DATA) % K_DATA
    padded = data + b'\x00' * pad
    chunk  = len(padded) // K_DATA
    shards = [padded[i*chunk:(i+1)*chunk] for i in range(K_DATA)]
    return zfec.Encoder(K_DATA, RS_N).encode(shards)

def encrypt_shard(master_key, idx, shard):
    hkdf = HKDF(algorithm=crypto_hashes.SHA256(), length=32, salt=None,
                info=f"shard-{idx}".encode())
    key   = hkdf.derive(master_key)
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key).encrypt(nonce, shard, None)

def upload_shard(obj_key, idx, encrypted):
    csp    = SHARD_TO_CSP[idx]
    client = get_client(csp)
    client.put_object(Bucket=BUCKET,
                      Key=f"{obj_key}/shard_{idx}",
                      Body=io.BytesIO(encrypted),
                      ContentLength=len(encrypted))

# ── BATCH mode (baseline) ─────────────────────────────────────────────────────
def run_batch(shards, master_key, obj_key):
    """Encrypt ALL shards, then upload ALL shards (current T14/T15 approach)."""
    # Phase 1: encrypt all
    t0 = time.perf_counter()
    enc_shards = [encrypt_shard(master_key, i, s) for i, s in enumerate(shards)]
    encrypt_time = time.perf_counter() - t0

    # Phase 2: upload all (inter-CSP parallel, intra-CSP parallel — same as T14 S4)
    t1 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=9) as pool:
        futs = [pool.submit(upload_shard, obj_key, i, enc_shards[i])
                for i in range(RS_N)]
        for f in as_completed(futs):
            f.result()
    upload_time = time.perf_counter() - t1

    return {"encrypt_s": round(encrypt_time, 4),
            "upload_s":  round(upload_time,  4),
            "mode": "batch"}

# ── STREAM mode (pipelined) ───────────────────────────────────────────────────
def run_stream(shards, master_key, obj_key):
    """Encrypt shard i and immediately upload it, overlapping with shard i+1."""
    upload_q = queue.Queue()
    errors   = []
    upload_times = []

    def upload_worker():
        """Consumer: pull (idx, encrypted) from queue and upload."""
        while True:
            item = upload_q.get()
            if item is None:
                break
            idx, enc = item
            t = time.perf_counter()
            try:
                upload_shard(obj_key, idx, enc)
            except Exception as e:
                errors.append(e)
            upload_times.append(time.perf_counter() - t)
            upload_q.task_done()

    # Start upload workers — one per shard slot (9 workers, one per shard)
    # They block on the queue until an encrypted shard arrives.
    workers = []
    for _ in range(RS_N):
        w = threading.Thread(target=upload_worker, daemon=True)
        w.start()
        workers.append(w)

    # Producer: encrypt each shard in order and push to queue immediately
    t0 = time.perf_counter()
    encrypt_times = []
    for i, shard in enumerate(shards):
        te = time.perf_counter()
        enc = encrypt_shard(master_key, i, shard)
        encrypt_times.append(time.perf_counter() - te)
        upload_q.put((i, enc))

    # Signal workers to stop
    for _ in range(RS_N):
        upload_q.put(None)

    # Wait for all uploads to finish
    upload_q.join()
    for w in workers:
        w.join()

    total_stream = time.perf_counter() - t0

    if errors:
        raise errors[0]

    return {
        "encrypt_s":        round(sum(encrypt_times), 4),
        "upload_s":         round(max(upload_times) if upload_times else 0, 4),
        "total_overlap_s":  round(total_stream, 4),
        "mode": "stream",
    }

# ── Single iteration ──────────────────────────────────────────────────────────
def run_iteration(size_mb, rep):
    size_bytes = size_mb * 1024 * 1024
    obj_key    = f"t18/{size_mb}mb/rep{rep}/{secrets.token_hex(4)}"
    master_key = secrets.token_bytes(32)

    data   = os.urandom(size_bytes)
    t_rs0  = time.perf_counter()
    shards = rs_encode(data);  del data
    rs_time = time.perf_counter() - t_rs0

    # ── BATCH ──
    t_batch = time.perf_counter()
    batch_r = run_batch(list(shards), master_key, obj_key + "/batch")
    batch_total = time.perf_counter() - t_batch

    time.sleep(1)   # brief pause between modes

    # ── STREAM ──
    t_stream = time.perf_counter()
    stream_r = run_stream(list(shards), master_key, obj_key + "/stream")
    stream_total = time.perf_counter() - t_stream

    saving_s   = batch_total - stream_total
    saving_pct = saving_s / batch_total * 100 if batch_total > 0 else 0

    record = {
        "size_mb": size_mb, "rep": rep, "timestamp": datetime.utcnow().isoformat(),
        "rs_encode_s":    round(rs_time, 4),
        "batch": {
            **batch_r,
            "total_s": round(batch_total, 4),
        },
        "stream": {
            **stream_r,
            "total_s": round(stream_total, 4),
        },
        "saving_s":   round(saving_s,   3),
        "saving_pct": round(saving_pct, 1),
    }
    sign = "FASTER" if saving_s > 0 else "SLOWER"
    print(f"  rep {rep:02d} | {size_mb:4d}MB | "
          f"batch {batch_total:.1f}s | stream {stream_total:.1f}s | "
          f"{abs(saving_pct):.1f}% {sign}")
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
    total = len(FILE_SIZES_MB) * REPS
    print(f"\nT18 Pipeline Overlap — Batch vs Stream")
    print(f"Each rep runs BATCH then STREAM on the same RS-encoded shards")
    print(f"{len(FILE_SIZES_MB)} sizes × {REPS} reps = {total} iterations\n")

    for size_mb in FILE_SIZES_MB:
        print(f"\n── {size_mb} MB ──────────────────────────────────────")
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

    # Summary
    print("\n── Summary ───────────────────────────────────────────")
    from statistics import mean as smean
    for size_mb in FILE_SIZES_MB:
        recs = [r for r in all_results if r["size_mb"] == size_mb]
        if not recs:
            continue
        b = smean(r["batch"]["total_s"]  for r in recs)
        s = smean(r["stream"]["total_s"] for r in recs)
        sv = smean(r["saving_pct"] for r in recs)
        print(f"  {size_mb:4d}MB | batch {b:.1f}s | stream {s:.1f}s | mean saving {sv:+.1f}%")

    print(f"\nDone. {len(all_results)} records → {RESULTS_PATH}")

if __name__ == "__main__":
    main()
