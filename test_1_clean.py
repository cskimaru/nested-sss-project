#!/usr/bin/env python3
"""
NSS Test 1 — Sequential vs Parallel Performance
================================================
Research: "Implementation and Evaluation of Nested Secret Sharing Scheme
           for Secure Multi-Cloud Data Storage: A Hybrid Approach Combining
           Information-Theoretic and Computational Security"

WHAT THIS TEST PROVES:
  Is NSS practical for real-world use? What is the performance cost of
  adding AES-256-GCM encryption + Shamir Secret Sharing on top of a
  normal file transfer?

THREE LAYERS MEASURED:
  Layer 0 - Raw baseline:    Direct file transfer to MinIO (no NSS)
  Layer 1 - NSS Sequential:  Encrypt + split + one cloud at a time
  Layer 2 - NSS Parallel:    Encrypt + split + all clouds simultaneously

FILE MANAGEMENT:
  - All test data generated fresh in RAM per run (secrets.token_bytes)
  - Local temp files written to /tmp, deleted immediately after use
  - MinIO objects deleted after every single measurement (no accumulation)
  - Results folder wiped clean before each full test run
  - Memory freed immediately after each run (del data)

Run:  sudo ~/nss_env/bin/python3 test_1_clean.py
"""

import sys, os, time, json, hashlib, secrets, statistics
sys.path.insert(0, 'src')

from pathlib import Path
from datetime import datetime
from core.nested_sss import NestedSecretSharing
import boto3
from botocore.client import Config

# ─────────────────────────────────────────────────────────────────────────────
#  CONFIGURATION
# ─────────────────────────────────────────────────────────────────────────────
FILE_SIZES_MB = [100, 200, 300, 400, 500, 600, 700, 800, 900, 1000]
RUNS_PER_SIZE = 30
RESULTS_DIR   = Path("results_comprehensive/test_1_clean")
TMP_DIR       = Path("/tmp/nss_test1")

# All 3 MinIO endpoints for cleanup
CLOUDS = [
    {"endpoint": "http://133.16.241.50:9000", "bucket": "truenas-s3-01",
     "key": "minioadmin-aws",   "secret": "NestedSSS_AWS_2025!"},
    {"endpoint": "http://133.16.241.50:9010", "bucket": "truenas-s3-02",
     "key": "minioadmin-gcp",   "secret": "NestedSSS_GCP_2025!"},
    {"endpoint": "http://133.16.241.50:9020", "bucket": "truenas-s3-03",
     "key": "minioadmin-azure", "secret": "NestedSSS_Azure_2025!"},
]

TMP_DIR.mkdir(parents=True, exist_ok=True)

# ─────────────────────────────────────────────────────────────────────────────
#  MINIO CLIENTS
# ─────────────────────────────────────────────────────────────────────────────
def make_clients():
    clients = []
    for c in CLOUDS:
        clients.append((
            boto3.client('s3',
                endpoint_url=c['endpoint'],
                aws_access_key_id=c['key'],
                aws_secret_access_key=c['secret'],
                config=Config(signature_version='s3v4',
                              connect_timeout=30, read_timeout=300),
                region_name='us-east-1'),
            c['bucket']
        ))
    return clients

S3_CLIENTS = make_clients()

# ─────────────────────────────────────────────────────────────────────────────
#  CLEANUP FUNCTIONS
# ─────────────────────────────────────────────────────────────────────────────

def clean_all_minio():
    """Delete ALL objects from all MinIO buckets — run before test starts."""
    total = 0
    for client, bucket in S3_CLIENTS:
        paginator = client.get_paginator('list_objects_v2')
        for page in paginator.paginate(Bucket=bucket):
            objects = page.get('Contents', [])
            if objects:
                client.delete_objects(
                    Bucket=bucket,
                    Delete={'Objects': [{'Key': o['Key']} for o in objects]}
                )
                total += len(objects)
    print(f"  ✓ MinIO cleaned — {total} objects removed")

def clean_minio_after_run(filename):
    """
    Delete all NSS pieces and meta files for a given filename
    from all 3 MinIO buckets after each measurement.
    Called after every upload+download cycle so no objects accumulate.
    """
    for client, bucket in S3_CLIENTS:
        try:
            paginator = client.get_paginator('list_objects_v2')
            for page in paginator.paginate(Bucket=bucket, Prefix=filename):
                objects = page.get('Contents', [])
                if objects:
                    client.delete_objects(
                        Bucket=bucket,
                        Delete={'Objects': [{'Key': o['Key']} for o in objects]}
                    )
        except Exception:
            pass

def clean_local(*paths):
    """Delete local temp files."""
    for p in paths:
        try:
            if p and Path(p).exists():
                Path(p).unlink()
        except Exception:
            pass

def prepare_results_dir():
    """
    Wipe results directory clean before starting so old results
    from previous test runs do not mix with new ones.
    """
    if RESULTS_DIR.exists():
        for f in RESULTS_DIR.iterdir():
            f.unlink()
        print(f"  ✓ Results dir cleared: {RESULTS_DIR}")
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

# ─────────────────────────────────────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(8 * 1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()

def fmt_time(s):
    h, m = int(s // 3600), int((s % 3600) // 60)
    return f"{h}h {m:02d}m" if h else f"{m}m {int(s%60):02d}s"

# ─────────────────────────────────────────────────────────────────────────────
#  LAYER 0 — RAW BASELINE (no NSS)
# ─────────────────────────────────────────────────────────────────────────────

def measure_raw(data, size_mb, run):
    """Direct S3 PUT/GET — no encryption, no splitting."""
    client, bucket = S3_CLIENTS[0]
    key = f"raw_baseline_r{run}.bin"
    res = {}

    # Upload
    t0 = time.perf_counter()
    client.put_object(Bucket=bucket, Key=key, Body=data)
    res['upload_sec']  = time.perf_counter() - t0
    res['upload_mbps'] = round(size_mb / res['upload_sec'], 2)

    # Download
    t0 = time.perf_counter()
    dl = client.get_object(Bucket=bucket, Key=key)['Body'].read()
    res['download_sec']  = time.perf_counter() - t0
    res['download_mbps'] = round(size_mb / res['download_sec'], 2)

    res['integrity'] = sha256_bytes(dl) == sha256_bytes(data)

    # DELETE from MinIO immediately after measurement
    try:
        client.delete_object(Bucket=bucket, Key=key)
    except Exception:
        pass

    return res

# ─────────────────────────────────────────────────────────────────────────────
#  LAYERS 1 & 2 — NSS SEQUENTIAL / PARALLEL
# ─────────────────────────────────────────────────────────────────────────────

def measure_nss(nss, data, size_mb, run, mode, orig_hash):
    """Full NSS pipeline: AES-256-GCM + Shamir SSS + multi-cloud distribute."""
    src   = TMP_DIR / f"nss_{mode}_{size_mb}mb_r{run}.bin"
    dst   = TMP_DIR / f"nss_{mode}_{size_mb}mb_r{run}_dl.bin"
    fname = src.name
    res   = {}

    try:
        # Write source file to temp
        with open(src, 'wb') as f:
            f.write(data)

        # Upload (encrypt + split + distribute)
        t0 = time.perf_counter()
        ok = nss.upload(str(src), mode=mode)
        res['upload_sec']  = time.perf_counter() - t0
        res['upload_mbps'] = round(size_mb / res['upload_sec'], 2)
        res['upload_ok']   = ok
        if not ok:
            return None

        # Download (retrieve + reconstruct + decrypt)
        t0 = time.perf_counter()
        ok = nss.download(fname, str(dst), mode=mode)
        res['download_sec']  = time.perf_counter() - t0
        res['download_mbps'] = round(size_mb / res['download_sec'], 2)
        res['download_ok']   = ok

        # Integrity — SHA-256 must match original
        res['integrity'] = sha256_file(str(dst)) == orig_hash \
                           if ok and dst.exists() else False
        res['success'] = res['upload_ok'] and res['download_ok'] and res['integrity']

    except Exception as e:
        print(f"      ERROR ({mode}): {e}")
        return None
    finally:
        # Always delete local temp files
        clean_local(str(src), str(dst))
        # Always delete MinIO objects — no accumulation
        clean_minio_after_run(fname)

    return res

# ─────────────────────────────────────────────────────────────────────────────
#  CRYPTO OVERHEAD (isolated — pure CPU, no network)
# ─────────────────────────────────────────────────────────────────────────────

def measure_crypto(data, size_mb):
    """
    Isolates AES-256-GCM and Shamir SSS processing time.
    No network involved — proves overhead is cryptographic not network.
    """
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    res   = {}
    chunk = len(data) // 9
    pieces = [data[i*chunk:(i+1)*chunk] for i in range(9)]

    # AES-256-GCM encrypt (9 pieces)
    keys, enc = [], []
    t0 = time.perf_counter()
    for piece in pieces:
        k = secrets.token_bytes(32)
        n = secrets.token_bytes(12)
        keys.append(k)
        enc.append(n + AESGCM(k).encrypt(n, piece, None))
    res['aes_enc_sec']  = time.perf_counter() - t0
    res['aes_enc_mbps'] = round(size_mb / res['aes_enc_sec'], 1)

    # AES-256-GCM decrypt (9 pieces)
    t0 = time.perf_counter()
    for i, e in enumerate(enc):
        AESGCM(keys[i]).decrypt(e[:12], e[12:], None)
    res['aes_dec_sec']  = time.perf_counter() - t0
    res['aes_dec_mbps'] = round(size_mb / res['aes_dec_sec'], 1)

    # Shamir SSS split + reconstruct
    try:
        from crypto.shamir_sss import ShamirSSS
        master = secrets.token_bytes(32)
        t0 = time.perf_counter()
        shares = ShamirSSS.split(master, n=3, t=2)
        res['shamir_split_ms'] = round((time.perf_counter() - t0) * 1000, 3)
        t0 = time.perf_counter()
        ShamirSSS.reconstruct(shares[:2])
        res['shamir_recon_ms'] = round((time.perf_counter() - t0) * 1000, 3)
    except Exception:
        res['shamir_split_ms'] = None
        res['shamir_recon_ms'] = None

    return res

# ─────────────────────────────────────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────────────────────────────────────

def main():
    t_start = time.time()

    print()
    print("=" * 72)
    print("  NSS TEST 1: Sequential vs Parallel Performance")
    print("  Proving NSS Feasibility & Quantifying Hybrid Security Overhead")
    print("=" * 72)
    print(f"  Sizes:    {FILE_SIZES_MB} MB")
    print(f"  Runs:     {RUNS_PER_SIZE} per size | Modes: raw / sequential / parallel")
    est = len(FILE_SIZES_MB) * RUNS_PER_SIZE * 3 * \
          (sum(FILE_SIZES_MB)/len(FILE_SIZES_MB)/80) / 3600
    print(f"  Est time: ~{est:.1f} hours")
    print(f"  Started:  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print()

    print("  Pre-run cleanup...")
    prepare_results_dir()   # wipe old results
    clean_all_minio()       # wipe all MinIO buckets
    print("  Ready.\n")

    nss         = NestedSecretSharing()
    all_results = []
    total_runs  = len(FILE_SIZES_MB) * RUNS_PER_SIZE
    run_count   = 0

    for mode in ['sequential', 'parallel']:
      print(f"\n{'═'*72}")
      print(f"  MODE: {mode.upper()}")
      print(f"{'═'*72}")
      for size_mb in FILE_SIZES_MB:
        print(f"\n{'━'*72}")
        print(f"  {mode.upper()} | FILE SIZE: {size_mb} MB")
        print(f"{'━'*72}")

        # Crypto overhead — once per size (CPU only, no network)
        print(f"  Isolating crypto overhead (no network)...")
        sample = secrets.token_bytes(size_mb * 1024 * 1024)
        crypto = measure_crypto(sample, size_mb)
        del sample
        print(f"    AES-256-GCM encrypt: {crypto['aes_enc_mbps']:>7.1f} MB/s "
              f"({crypto['aes_enc_sec']*1000:.1f}ms)")
        print(f"    AES-256-GCM decrypt: {crypto['aes_dec_mbps']:>7.1f} MB/s "
              f"({crypto['aes_dec_sec']*1000:.1f}ms)")
        if crypto.get('shamir_split_ms'):
            print(f"    Shamir split:            {crypto['shamir_split_ms']:.3f}ms (negligible)")
            print(f"    Shamir reconstruct:      {crypto['shamir_recon_ms']:.3f}ms (negligible)")

        print(f"\n  {'R':>3} | {'RAW_UP':>7} {'RAW_DN':>7} | "
              f"{'SEQ_UP':>7} {'SEQ_DN':>7} | "
              f"{'PAR_UP':>7} {'PAR_DN':>7} | "
              f"{'SPD':>5} {'OVH':>6} | INT  ETA")
        print(f"  {'-'*72}")


        # Warm ZFS ARC — untimed, not recorded
        print(f"  Warming ZFS ARC for {size_mb} MB...", end="", flush=True)
        wd = secrets.token_bytes(size_mb * 1024 * 1024)
        ws = TMP_DIR / f"warmup_{size_mb}mb.bin"
        wt = TMP_DIR / f"warmup_{size_mb}mb_dl.bin"
        with open(ws, 'wb') as _f: _f.write(wd)
        nss.upload(str(ws), mode='parallel')
        nss.download(ws.name, str(wt), mode='parallel')
        clean_local(str(ws), str(wt))
        clean_minio_after_run(ws.name)
        del wd
        print(" done.")

        for run in range(1, RUNS_PER_SIZE + 1):
            run_count += 1
            elapsed = time.time() - t_start
            eta     = (elapsed / run_count) * (total_runs - run_count) \
                      if run_count > 1 else 0

            # Fresh random data — never reuse between runs
            data      = secrets.token_bytes(size_mb * 1024 * 1024)
            orig_hash = sha256_bytes(data)

            # Layer 0: raw
            raw = measure_raw(data, size_mb, run)

            # Layer 1: NSS sequential
            # MinIO is cleaned inside measure_nss after download
            seq = measure_nss(nss, data, size_mb, run, mode, orig_hash) if mode=='sequential' else None

            # Layer 2: NSS parallel
            # MinIO is cleaned inside measure_nss after download
            par = measure_nss(nss, data, size_mb, run, 'parallel', orig_hash)

            # Free RAM immediately
            del data

            speedup  = round(par['upload_mbps'] / seq['upload_mbps'], 2) \
                       if seq and par else None
            overhead = round((1 - seq['upload_mbps'] / raw['upload_mbps']) * 100, 1) \
                       if raw and seq else None
            integ    = (raw and raw.get('integrity') and
                        seq and seq.get('integrity') and
                        par and par.get('integrity'))

            r, s, p = raw or {}, seq or {}, par or {}
            print(f"  {run:3d} | "
                  f"{r.get('upload_mbps',0):>6.1f} {r.get('download_mbps',0):>6.1f} | "
                  f"{s.get('upload_mbps',0):>6.1f} {s.get('download_mbps',0):>6.1f} | "
                  f"{p.get('upload_mbps',0):>6.1f} {p.get('download_mbps',0):>6.1f} | "
                  f"{str(speedup)+'x':>5} "
                  f"{str(overhead)+'%':>6} | "
                  f"{'✓' if integ else '✗'}  {fmt_time(eta)}")

            record = {
                'size_mb': size_mb, 'run': run,
                'timestamp': datetime.now().isoformat(),
                'crypto': crypto,
                'raw': raw, 'sequential': seq, 'parallel': par,
                'speedup': speedup, 'overhead_pct': overhead,
                'integrity_all': integ,
            }
            all_results.append(record)

            # 30s cooldown — lets ZFS flush dirty buffer before next run
            import time as _t
            _t.sleep(30)

            # Save after every run — never lose data
            with open(RESULTS_DIR / "results.json", 'w') as f:
                json.dump(all_results, f, indent=2)

    # ─────────────────────────────────────────────────────────────────────
    #  FINAL SUMMARY
    # ─────────────────────────────────────────────────────────────────────
    print()
    print("=" * 72)
    print("  TEST 1 COMPLETE")
    print("=" * 72)
    print(f"  Duration: {fmt_time(time.time() - t_start)}")
    print()
    print(f"  {'Size':>6} | {'Raw UP':>7} | {'Seq UP':>7} | "
          f"{'Par UP':>7} | {'Speedup':>7} | {'Overhead':>8} | Integrity")
    print(f"  {'-'*68}")

    for sz in FILE_SIZES_MB:
        recs  = [r for r in all_results if r['size_mb'] == sz]
        raw_u = [r['raw']['upload_mbps'] for r in recs if r.get('raw')]
        seq_u = [r['sequential']['upload_mbps'] for r in recs if r.get('sequential')]
        par_u = [r['parallel']['upload_mbps'] for r in recs if r.get('parallel')]
        sps   = [r['speedup'] for r in recs if r.get('speedup')]
        ohs   = [r['overhead_pct'] for r in recs if r.get('overhead_pct') is not None]
        integ = sum(1 for r in recs if r.get('integrity_all'))
        n     = len(recs)
        print(f"  {sz:>5}MB | {statistics.mean(raw_u):>6.1f}  | "
              f"{statistics.mean(seq_u):>6.1f}  | {statistics.mean(par_u):>6.1f}  | "
              f"{statistics.mean(sps):>6.2f}x | {statistics.mean(ohs):>6.1f}%   | "
              f"{integ}/{n} {'✓' if integ==n else '⚠'}")

    all_raw = [r['raw']['upload_mbps'] for r in all_results if r.get('raw')]
    all_seq = [r['sequential']['upload_mbps'] for r in all_results if r.get('sequential')]
    all_par = [r['parallel']['upload_mbps'] for r in all_results if r.get('parallel')]
    all_sp  = [r['speedup'] for r in all_results if r.get('speedup')]
    all_oh  = [r['overhead_pct'] for r in all_results if r.get('overhead_pct') is not None]
    all_int = sum(1 for r in all_results if r.get('integrity_all'))

    print(f"\n  PAPER FINDINGS:")
    print(f"    Raw transfer mean:       {statistics.mean(all_raw):.1f} MB/s "
          f"(no security, 1 cloud)")
    print(f"    NSS Sequential mean:     {statistics.mean(all_seq):.1f} MB/s "
          f"(AES+SSS+3 clouds sequential)")
    print(f"    NSS Parallel mean:       {statistics.mean(all_par):.1f} MB/s "
          f"(AES+SSS+3 clouds parallel)")
    print(f"    Parallel speedup:        {statistics.mean(all_sp):.2f}x vs sequential")
    print(f"    NSS security overhead:   {statistics.mean(all_oh):.1f}% vs raw transfer")
    print(f"    Integrity:               {all_int}/{len(all_results)} PASSED")
    print(f"\n  Results: {RESULTS_DIR}/results.json")
    print("=" * 72)


if __name__ == "__main__":
    main()
