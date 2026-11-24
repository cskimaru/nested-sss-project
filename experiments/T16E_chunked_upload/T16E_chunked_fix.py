#!/usr/bin/env python3
"""
T16E — Chunked Upload Fix
=========================
PURPOSE
-------
T16D confirmed the stall-RTO mechanism: the RS+AES serialisation stall
(~487 ms for 100 MB) already exceeds TCP_RTO_MIN (200 ms), so the RTO
fires at every tested RTT regardless of rto_min settings.

The root cause cannot be addressed by kernel tuning alone because
RS encode dominates 74% of the stall (360 ms) and is unaffected by any
network parameter.

The correct fix is to split each upload into small chunks so that the
stall before each chunk stays well below TCP_RTO_MIN:

    chunk_stall ≈ total_stall × (chunk_size_MB / file_size_MB)
    4 MB chunk → 487 × (4/100) ≈ 19 ms  <<  200 ms  ✓

Each chunk is independently RS-encoded, AES-encrypted, and uploaded as
a separate PUT to all 9 shards.  Because each chunk starts a fresh TCP
connection with a fresh cwnd, there is no stall-gap to trigger an RTO.

DESIGN
------
  Phase 1 — MONOLITHIC  (baseline, identical to T16D BASELINE, RTT sweep only):
      Encode the whole file at once, then upload.  Stall ~487 ms.

  Phase 2 — CHUNKED  (fix, 4 MB chunks):
      Split file into N 4 MB chunks.  For each chunk: encode → encrypt → upload.
      Per-chunk stall ~19 ms.  No RTO fires.

PREDICTION
----------
  • CHUNKED throughput: flat across 40–60 ms RTT (no cliff)
  • CHUNKED stdev: small (no bimodal)
  • MONOLITHIC throughput: variable bimodal (same as T16D BASELINE)
  • The improvement is visible and statistically significant

RUN
---
  sudo /home/nkimr25/nss_env/bin/python3 T16E_chunked_fix.py

Requires sudo for tc netem.
Saves results to: results/T16E_chunked_results.json
"""

import io, math, os, sys, json, time, tracemalloc, traceback, secrets, subprocess
sys.stdout.reconfigure(line_buffering=True)
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from statistics import mean as smean, stdev as sstdev

import psutil, boto3, zfec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes as crypto_hashes

# ══════════════════════════════════════════════════════════════════════════════
# Configuration  (identical to T16D)
# ══════════════════════════════════════════════════════════════════════════════
SERVER = "133.16.241.50"
CSP_ENDPOINTS = {
    "japan": f"http://{SERVER}:9000",
    "apac":  f"http://{SERVER}:9010",
    "us":    f"http://{SERVER}:9020",
}
CSP_CREDENTIALS = {
    "japan": {"access_key": "minioadmin-aws",   "secret_key": "NestedSSS_AWS_2025!"},
    "apac":  {"access_key": "minioadmin-gcp",   "secret_key": "NestedSSS_GCP_2025!"},
    "us":    {"access_key": "minioadmin-azure",  "secret_key": "NestedSSS_Azure_2025!"},
}
K_DATA  = 6; RS_N = 9
SHARD_LAYOUT = {"japan": [0,1,6], "apac": [2,3,7], "us": [4,5,8]}
SHARD_TO_CSP = {i: csp for csp, idxs in SHARD_LAYOUT.items() for i in idxs}
RESULTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")

# T16E sweep — same range as T16D for direct comparison
E_RTT_SWEEP  = [40, 42, 45, 48, 50, 52, 55, 58, 60]  # ms
E_SIZES_MB   = [100, 500]
E_REPS       = 5
E_RATE_MBIT  = 100
E_JITTER_MS  = 5.0
E_BUCKET     = "nss-t16e"
E_RESULTS    = f"{RESULTS_DIR}/T16E_chunked_results.json"

# Chunk size for the CHUNKED condition
CHUNK_SIZE_MB = 4   # each chunk stall ≈ 487 × (4/100) ≈ 19 ms

# ══════════════════════════════════════════════════════════════════════════════
# Helpers (identical to T16D)
# ══════════════════════════════════════════════════════════════════════════════
def _run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)

def ram_mb():
    return psutil.Process(os.getpid()).memory_info().rss / 1_048_576

def make_client(csp):
    return boto3.client("s3",
        endpoint_url          = CSP_ENDPOINTS[csp],
        aws_access_key_id     = CSP_CREDENTIALS[csp]["access_key"],
        aws_secret_access_key = CSP_CREDENTIALS[csp]["secret_key"],
        config=boto3.session.Config(signature_version="s3v4",
                                    max_pool_connections=10,
                                    connect_timeout=10,
                                    read_timeout=120))

def ensure_bucket(bucket):
    for csp in CSP_ENDPOINTS:
        try:
            make_client(csp).head_bucket(Bucket=bucket)
        except Exception:
            try:
                make_client(csp).create_bucket(Bucket=bucket)
                print(f"  [setup] created '{bucket}' on {csp}")
            except Exception as e:
                print(f"  [setup] WARNING {csp}: {e}")

def rs_encode(data: bytes) -> list:
    pad    = (K_DATA - len(data) % K_DATA) % K_DATA
    padded = data + b'\x00' * pad
    chunk  = len(padded) // K_DATA
    shards = [padded[i*chunk:(i+1)*chunk] for i in range(K_DATA)]
    return zfec.Encoder(K_DATA, RS_N).encode(shards)

def encrypt_shard(master_key: bytes, idx: int, shard: bytes) -> bytes:
    hkdf  = HKDF(algorithm=crypto_hashes.SHA256(), length=32, salt=None,
                 info=f"shard-{idx}".encode())
    key   = hkdf.derive(master_key)
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key).encrypt(nonce, shard, None)

def _put_shard(bucket, obj_key, idx, data, retries=5):
    csp    = SHARD_TO_CSP[idx]
    client = make_client(csp)
    for attempt in range(retries):
        try:
            client.put_object(Bucket=bucket, Key=f"{obj_key}/shard_{idx}",
                              Body=data, ContentLength=len(data))
            return
        except Exception as e:
            if attempt == retries - 1: raise
            time.sleep(2 ** (attempt + 1))

def upload_shards(bucket, obj_key, shards):
    with ThreadPoolExecutor(max_workers=3) as pool:
        futs = [pool.submit(_put_shard, bucket, obj_key, i, shards[i])
                for i in range(RS_N)]
        for f in as_completed(futs): f.result()

def delete_obj(bucket, obj_key, n_chunks=None):
    """Delete all shards for an object (monolithic or chunked) to free storage."""
    for csp in CSP_ENDPOINTS:
        try:
            client = make_client(csp)
            if n_chunks is None:
                # Monolithic: 9 shard keys
                for idx in range(RS_N):
                    client.delete_object(Bucket=bucket, Key=f"{obj_key}/shard_{idx}")
            else:
                # Chunked: n_chunks × 9 shard keys
                for ci in range(n_chunks):
                    for idx in range(RS_N):
                        client.delete_object(Bucket=bucket,
                                             Key=f"{obj_key}/chunk_{ci:04d}/shard_{idx}")
        except Exception:
            pass

# ══════════════════════════════════════════════════════════════════════════════
# tc netem control (identical to T16D)
# ══════════════════════════════════════════════════════════════════════════════
_TC_IFACE = None

def _detect_iface():
    r = _run(["ip", "route", "get", SERVER])
    words = r.stdout.split()
    for i, w in enumerate(words):
        if w == "dev" and i+1 < len(words): return words[i+1]
    return "lo"

def setup_tc(rate_mbit, rtt_ms, jitter_ms):
    global _TC_IFACE
    if _TC_IFACE is None:
        _TC_IFACE = _detect_iface()
    _run(["tc", "qdisc", "del", "dev", _TC_IFACE, "root"])
    for d in ["dport", "sport"]:
        _run(["iptables", "-t", "mangle", "-D", "OUTPUT",
              "-p", "tcp", f"--{d}", "9010", "-j", "MARK", "--set-mark", "10"])
    _run(["iptables", "-t", "mangle", "-A", "OUTPUT",
          "-p", "tcp", "--dport", "9010", "-j", "MARK", "--set-mark", "10"])
    _run(["tc", "qdisc",  "add", "dev", _TC_IFACE, "root", "handle", "1:", "prio"])
    _run(["tc", "qdisc",  "add", "dev", _TC_IFACE, "parent", "1:1",
          "handle", "10:", "netem",
          "rate", f"{rate_mbit}mbit",
          "delay", f"{rtt_ms//2}ms", f"{jitter_ms/2:.1f}ms"])
    _run(["tc", "filter", "add", "dev", _TC_IFACE, "protocol", "ip",
          "handle", "10", "fw", "flowid", "1:1"])

def teardown_tc():
    if _TC_IFACE:
        _run(["tc", "qdisc", "del", "dev", _TC_IFACE, "root"])
    for d in ["dport", "sport"]:
        _run(["iptables", "-t", "mangle", "-D", "OUTPUT",
              "-p", "tcp", f"--{d}", "9010", "-j", "MARK", "--set-mark", "10"])

# ══════════════════════════════════════════════════════════════════════════════
# MONOLITHIC upload (same as T16D BASELINE)
# ══════════════════════════════════════════════════════════════════════════════
def run_monolithic(bucket, obj_key, data: bytes, master_key: bytes) -> dict:
    """Encode + encrypt the whole file at once, then upload."""
    t_total = time.perf_counter()

    t0 = time.perf_counter()
    shards = rs_encode(data)
    rs_s = time.perf_counter() - t0

    t0 = time.perf_counter()
    enc_shards = [encrypt_shard(master_key, i, shards[i]) for i in range(RS_N)]
    aes_s = time.perf_counter() - t0

    stall_ms = (rs_s + aes_s) * 1000

    t0 = time.perf_counter()
    upload_shards(bucket, obj_key, enc_shards)
    upload_s = time.perf_counter() - t0

    total_s = time.perf_counter() - t_total
    tput = (len(data) / 1e6) / total_s

    return {
        "rs_encode_s":   round(rs_s, 4),
        "aes_encrypt_s": round(aes_s, 4),
        "stall_ms":      round(stall_ms, 1),
        "gap_ms":        None,          # filled by caller
        "upload_s":      round(upload_s, 4),
        "total_time_s":  round(total_s, 4),
        "throughput_mbps": round(tput, 2),
    }

# ══════════════════════════════════════════════════════════════════════════════
# CHUNKED upload (the fix)
# ══════════════════════════════════════════════════════════════════════════════
def run_chunked(bucket, obj_key, data: bytes, master_key: bytes,
                chunk_mb: int) -> dict:
    """
    Split data into chunks of chunk_mb MB.
    For each chunk: RS encode → AES encrypt → upload all 9 shard-parts.
    Each chunk has its own independent stall and upload cycle.
    """
    chunk_bytes = chunk_mb * 1024 * 1024
    n_chunks    = (len(data) + chunk_bytes - 1) // chunk_bytes
    chunks      = [data[i*chunk_bytes:(i+1)*chunk_bytes] for i in range(n_chunks)]

    t_total      = time.perf_counter()
    total_rs_s   = 0.0
    total_aes_s  = 0.0
    total_up_s   = 0.0
    per_chunk_stalls = []

    for ci, chunk in enumerate(chunks):
        t0 = time.perf_counter()
        shards = rs_encode(chunk)
        rs_s   = time.perf_counter() - t0
        total_rs_s += rs_s

        t0 = time.perf_counter()
        enc_shards = [encrypt_shard(master_key, i, shards[i]) for i in range(RS_N)]
        aes_s = time.perf_counter() - t0
        total_aes_s += aes_s

        per_chunk_stalls.append((rs_s + aes_s) * 1000)

        t0 = time.perf_counter()
        upload_shards(bucket, f"{obj_key}/chunk_{ci:04d}", enc_shards)
        up_s = time.perf_counter() - t0
        total_up_s += up_s

    total_s = time.perf_counter() - t_total
    tput    = (len(data) / 1e6) / total_s
    avg_chunk_stall = sum(per_chunk_stalls) / len(per_chunk_stalls)
    max_chunk_stall = max(per_chunk_stalls)

    return {
        "n_chunks":           n_chunks,
        "chunk_size_mb":      chunk_mb,
        "rs_encode_s":        round(total_rs_s, 4),
        "aes_encrypt_s":      round(total_aes_s, 4),
        "avg_chunk_stall_ms": round(avg_chunk_stall, 1),
        "max_chunk_stall_ms": round(max_chunk_stall, 1),
        "upload_s":           round(total_up_s, 4),
        "total_time_s":       round(total_s, 4),
        "throughput_mbps":    round(tput, 2),
    }

# ══════════════════════════════════════════════════════════════════════════════
# Main experiment loop
# ══════════════════════════════════════════════════════════════════════════════
def main():
    os.makedirs(RESULTS_DIR, exist_ok=True)
    ensure_bucket(E_BUCKET)
    all_results = []

    total_runs = len(E_RTT_SWEEP) * len(E_SIZES_MB) * E_REPS * 2   # ×2 conditions
    done = 0

    for cond in ["MONOLITHIC", "CHUNKED"]:
        print(f"\n{'='*70}")
        print(f"  PHASE: {cond}")
        print(f"{'='*70}")

        for rtt_ms in E_RTT_SWEEP:
            setup_tc(E_RATE_MBIT, rtt_ms, E_JITTER_MS)
            print(f"\n  RTT={rtt_ms} ms  ({cond})")

            for size_mb in E_SIZES_MB:
                for rep in range(1, E_REPS + 1):
                    data       = secrets.token_bytes(size_mb * 1024 * 1024)
                    master_key = secrets.token_bytes(32)
                    obj_key    = f"t16e_{cond.lower()}_{size_mb}mb_rtt{rtt_ms}_rep{rep}"
                    ts         = datetime.utcnow().isoformat()

                    # Pre-compute n_chunks so cleanup works even on failure
                    _n_chunks = (math.ceil(size_mb * 1024 * 1024 /
                                           (CHUNK_SIZE_MB * 1024 * 1024))
                                 if cond == "CHUNKED" else None)
                    _ok = False
                    try:
                        if cond == "MONOLITHIC":
                            r = run_monolithic(E_BUCKET, obj_key, data, master_key)
                            r["gap_ms"] = round(r["stall_ms"] + rtt_ms, 1)
                        else:
                            r = run_chunked(E_BUCKET, obj_key, data, master_key,
                                            CHUNK_SIZE_MB)

                        rec = {
                            "condition":    cond,
                            "rtt_ms":       rtt_ms,
                            "size_mb":      size_mb,
                            "rep":          rep,
                            "timestamp":    ts,
                            **r,
                        }
                        all_results.append(rec)
                        done += 1
                        _ok = True

                        if cond == "MONOLITHIC":
                            print(f"    {size_mb}MB rep{rep}: "
                                  f"stall={r['stall_ms']:.0f}ms  "
                                  f"tput={r['throughput_mbps']:.2f}MB/s  "
                                  f"({done}/{total_runs})")
                        else:
                            print(f"    {size_mb}MB rep{rep}: "
                                  f"chunk_stall≤{r['max_chunk_stall_ms']:.0f}ms  "
                                  f"tput={r['throughput_mbps']:.2f}MB/s  "
                                  f"({done}/{total_runs})")

                        # Save after every run
                        with open(E_RESULTS, "w") as fh:
                            json.dump(all_results, fh, indent=2)

                    except Exception as ex:
                        print(f"    ERROR rep{rep}: {ex}")
                        traceback.print_exc()
                    finally:
                        # Always delete — success OR partial failure — so drives never fill
                        delete_obj(E_BUCKET, obj_key, _n_chunks)
                        if not _ok:
                            print(f"    [cleanup] freed partial objects for {obj_key}")

    teardown_tc()

    # ── Summary ───────────────────────────────────────────────────────────────
    print(f"\n{'='*70}")
    print("  SUMMARY")
    print(f"{'='*70}")
    for cond in ["MONOLITHIC", "CHUNKED"]:
        for sz in E_SIZES_MB:
            recs = [r for r in all_results
                    if r['condition'] == cond and r['size_mb'] == sz]
            if not recs: continue
            tps = [r['throughput_mbps'] for r in recs]
            print(f"  {cond:12s} {sz}MB  "
                  f"mean={smean(tps):.2f}  stdev={sstdev(tps):.2f}  "
                  f"min={min(tps):.2f}  max={max(tps):.2f}  MB/s")
    print(f"\nResults saved to: {E_RESULTS}")

if __name__ == "__main__":
    if os.geteuid() != 0:
        print("Re-launching with sudo...")
        os.execvp("sudo", ["sudo",
                           "/home/nkimr25/nss_env/bin/python3",
                           os.path.abspath(__file__)] + sys.argv[1:])
    main()
