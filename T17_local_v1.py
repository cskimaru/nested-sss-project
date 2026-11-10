#!/usr/bin/env python3
"""
T17 — RTT Threshold Sweep
==========================
Purpose:
    Determine at what RTT the pipeline performance degrades. Sweep RTT
    values from 2 ms to 250 ms against a fixed 100 Mbit/s link, measuring
    throughput for each RTT.  Answers the supervisor's question: "What is
    the best RTT — is it more than 100 ms or 150 ms?"

Approach:
    - Fix bandwidth at 100 Mbit/s (APAC value from T14)
    - Sweep RTT: 2, 5, 10, 20, 40, 60, 80, 100, 120, 150, 180, 200, 250 ms
    - For each RTT: run 3 reps × 500 MB (above the crypto-threshold where
      upload dominates) and 3 reps × 100 MB (below, where crypto still matters)
    - Measure: total time, upload time, throughput (MB/s), link utilisation %

tc setup:
    Modifies the APAC netem qdisc (port 9010, classid 1:20, handle 20:)
    to change delay between RTT sweep steps. The HTB rate stays at 100 Mbit.
    Japan and US qdiscs are left at their T14 defaults.

Requires:
    - sudo (tc, iptables, sysctl)
    - T14-compatible tc setup already in place, OR this script sets it up fresh.

Run:
    sudo /home/nkimr25/nss_env/bin/python3 T17_local_v1.py

Results:
    results/T17_local_v1_results.json
"""

import io, os, json, time, tracemalloc, traceback, secrets, subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

import psutil, boto3, zfec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes as crypto_hashes

# ── Config ────────────────────────────────────────────────────────────────────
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
BUCKET       = "nss-t17"
RESULTS_PATH = "/home/nkimr25/nested-sss-project/results/T17_local_v1_results.json"

# RTT sweep — one-way delay; tc netem delay = RTT/2
RTT_SWEEP_MS = [2, 5, 10, 20, 40, 60, 80, 100, 120, 150, 180, 200, 250]

# File sizes to test at each RTT point
FILE_SIZES_MB = [100, 500]   # 100 MB: crypto still ~20% of time; 500 MB: upload-dominated
REPS          = 3            # 3 reps per (RTT, size) cell — 13 × 2 × 3 = 78 iterations

# Fixed bandwidth for APAC during sweep (matches T14)
APAC_RATE_MBIT = 100
APAC_JITTER_MS = 5.0        # kept constant throughout sweep

K_DATA  = 6; RS_N = 9; PRIME = 2**521 - 1
SHARD_LAYOUT = {"japan": [0,1,6], "apac": [2,3,7], "us": [4,5,8]}

# ── tc helpers ────────────────────────────────────────────────────────────────
def _run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)

def _detect_iface():
    r = _run(["ip", "route", "get", SERVER])
    words = r.stdout.split()
    for i, w in enumerate(words):
        if w == "dev" and i + 1 < len(words):
            return words[i + 1]
    return "lo"

_IFACE = None

def setup_tc_base():
    """Create HTB root + Japan + APAC + US qdiscs (same as T14)."""
    global _IFACE
    if os.geteuid() != 0:
        print("[tc] Not root — cannot shape network, RTT sweep will reflect true RTT only")
        return False
    _IFACE = _detect_iface()
    _run(["tc", "qdisc", "del", "dev", _IFACE, "root"])
    for port in [9000, 9010, 9020]:
        for d in ["dport", "sport"]:
            _run(["iptables", "-t", "mangle", "-D", "OUTPUT",
                  "-p", "tcp", f"--{d}", str(port),
                  "-j", "MARK", "--set-mark", str(port)])

    _run(["tc", "qdisc", "add", "dev", _IFACE, "root", "handle", "1:", "htb", "default", "99"])
    _run(["tc", "class", "add", "dev", _IFACE, "parent", "1:", "classid", "1:99",
          "htb", "rate", "10gbit"])

    profiles = {
        9000: ("1:10", "10:", 1000, 2,   0.5),   # Japan
        9010: ("1:20", "20:", APAC_RATE_MBIT, RTT_SWEEP_MS[0]//2, APAC_JITTER_MS),  # APAC — will be updated
        9020: ("1:30", "30:", 50,  180, 10.0),   # US
    }
    for port, (cid, hdl, rate, delay, jitter) in profiles.items():
        _run(["tc", "class", "add", "dev", _IFACE, "parent", "1:", "classid", cid,
              "htb", "rate", f"{rate}mbit", "burst", "256k"])
        _run(["tc", "qdisc", "add", "dev", _IFACE, "parent", cid, "handle", hdl,
              "netem", "delay", f"{delay}ms", f"{jitter}ms", "distribution", "normal"])
        _run(["iptables", "-t", "mangle", "-A", "OUTPUT",
              "-p", "tcp", "--dport", str(port), "-j", "MARK", "--set-mark", str(port)])
        _run(["iptables", "-t", "mangle", "-A", "OUTPUT",
              "-p", "tcp", "--sport", str(port), "-j", "MARK", "--set-mark", str(port)])
        _run(["tc", "filter", "add", "dev", _IFACE, "parent", "1:",
              "handle", str(port), "fw", "classid", cid])

    print(f"[tc] HTB+netem active on {_IFACE}")
    return True

def set_apac_rtt(rtt_ms):
    """Update APAC netem delay to rtt_ms/2 one-way (tc change preserves class)."""
    if _IFACE is None:
        return
    one_way = rtt_ms / 2.0
    r = _run(["tc", "qdisc", "change", "dev", _IFACE, "parent", "1:20", "handle", "20:",
              "netem", "delay", f"{one_way}ms", f"{APAC_JITTER_MS}ms",
              "distribution", "normal"])
    if r.returncode != 0:
        print(f"[tc] WARN changing APAC RTT to {rtt_ms}ms: {r.stderr.strip()}")
    else:
        print(f"[tc] APAC RTT set to {rtt_ms} ms (one-way {one_way} ms)")

def teardown_tc():
    if _IFACE is None:
        return
    _run(["tc", "qdisc", "del", "dev", _IFACE, "root"])
    for port in [9000, 9010, 9020]:
        for d in ["dport", "sport"]:
            _run(["iptables", "-t", "mangle", "-D", "OUTPUT",
                  "-p", "tcp", f"--{d}", str(port),
                  "-j", "MARK", "--set-mark", str(port)])
    print("[tc] rules removed")

# ── Pipeline helpers ──────────────────────────────────────────────────────────
def ram_mb():
    return psutil.Process(os.getpid()).memory_info().rss / 1_048_576

def make_client(csp):
    return boto3.client("s3",
        endpoint_url          = CSP_ENDPOINTS[csp],
        aws_access_key_id     = CSP_CREDENTIALS[csp]["access_key"],
        aws_secret_access_key = CSP_CREDENTIALS[csp]["secret_key"],
        config=boto3.session.Config(signature_version="s3v4",
                                    max_pool_connections=10))

def rs_encode(data):
    pad    = (K_DATA - len(data) % K_DATA) % K_DATA
    padded = data + b'\x00' * pad
    chunk  = len(padded) // K_DATA
    shards = [padded[i*chunk:(i+1)*chunk] for i in range(K_DATA)]
    return zfec.Encoder(K_DATA, RS_N).encode(shards)

def aes_encrypt_all(shards, master_key):
    out = []
    for i, shard in enumerate(shards):
        hkdf = HKDF(algorithm=crypto_hashes.SHA256(), length=32, salt=None,
                    info=f"shard-{i}".encode())
        key   = hkdf.derive(master_key)
        nonce = secrets.token_bytes(12)
        out.append(nonce + AESGCM(key).encrypt(nonce, shard, None))
    return out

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

def upload_all(shards, obj_key):
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=3) as pool:
        futs = {pool.submit(_upload_one_csp, csp, shards, indices, obj_key): csp
                for csp, indices in SHARD_LAYOUT.items()}
        for f in as_completed(futs):
            f.result()
    return time.perf_counter() - t0

# ── Single iteration (full NSS-EC pipeline) ───────────────────────────────────
def run_iteration(size_mb, rep, rtt_ms):
    size_bytes = size_mb * 1024 * 1024
    obj_key    = f"t17/{rtt_ms}ms/{size_mb}mb/rep{rep}/{secrets.token_hex(4)}"
    master_key = secrets.token_bytes(32)

    t_start = time.perf_counter()

    data   = os.urandom(size_bytes)
    t_gen  = time.perf_counter() - t_start

    shards = rs_encode(data);  del data
    t_rs   = time.perf_counter() - t_start - t_gen

    enc_shards = aes_encrypt_all(shards, master_key);  del shards
    t_aes      = time.perf_counter() - t_start - t_gen - t_rs

    upload_wall = upload_all(enc_shards, obj_key)
    total_wall  = time.perf_counter() - t_start

    throughput = size_bytes / 1e6 / upload_wall if upload_wall > 0 else 0
    link_util  = min(100.0, throughput / (APAC_RATE_MBIT / 8) * 100)

    record = {
        "rtt_ms": rtt_ms, "size_mb": size_mb, "rep": rep,
        "total_time_s": round(total_wall,  4),
        "generate_s":   round(t_gen,       4),
        "rs_encode_s":  round(t_rs,        4),
        "aes_s":        round(t_aes,       4),
        "upload_s":     round(upload_wall, 4),
        "throughput_mbps":   round(throughput, 2),
        "link_util_pct":     round(link_util,  1),
        "timestamp": datetime.utcnow().isoformat(),
    }
    print(f"  RTT={rtt_ms:3d}ms | {size_mb:4d}MB | rep{rep} | "
          f"upload {upload_wall:.1f}s | {throughput:.1f} MB/s | util {link_util:.0f}%")
    return record

# ── Main ──────────────────────────────────────────────────────────────────────
def main():
    os.makedirs(os.path.dirname(RESULTS_PATH), exist_ok=True)
    tc_ok = setup_tc_base()
    if not tc_ok:
        print("[WARN] tc shaping not active — results will reflect real RTT, not swept values")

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
    total = len(RTT_SWEEP_MS) * len(FILE_SIZES_MB) * REPS
    print(f"\nT17 RTT Threshold Sweep")
    print(f"RTT values: {RTT_SWEEP_MS} ms")
    print(f"File sizes: {FILE_SIZES_MB} MB | Reps: {REPS} | Total iterations: {total}\n")

    try:
        for rtt_ms in RTT_SWEEP_MS:
            if tc_ok:
                set_apac_rtt(rtt_ms)
                time.sleep(1)   # let tc take effect

            print(f"\n── RTT {rtt_ms} ms ─────────────────────────────────")
            for size_mb in FILE_SIZES_MB:
                for rep in range(1, REPS + 1):
                    try:
                        rec = run_iteration(size_mb, rep, rtt_ms)
                        all_results.append(rec)
                        with open(RESULTS_PATH, "w") as f:
                            json.dump(all_results, f, indent=2)
                    except Exception as e:
                        print(f"  ERROR RTT={rtt_ms}ms rep{rep} {size_mb}MB: {e}")
                        traceback.print_exc()
                    time.sleep(2)
    finally:
        teardown_tc()

    print(f"\nDone. {len(all_results)} records → {RESULTS_PATH}")

if __name__ == "__main__":
    main()
