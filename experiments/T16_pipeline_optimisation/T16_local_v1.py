#!/usr/bin/env python3
"""
T16 — Three experiments addressing supervisor meeting action items 3, 4, 5
===========================================================================

PART A — Unencrypted comparison  (action item 5)
    Run the pipeline WITHOUT AES-256-GCM and WITHOUT Shamir splitting.
    Upload raw RS-encoded shards.  Compare vs T15 to isolate crypto
    overhead from raw transfer cost.
    Results: results/T16A_unencrypted_results.json

PART B — RTT threshold sweep  (action item 4)
    Use tc netem to sweep RTT 2→250 ms at fixed 100 Mbit/s bandwidth.
    Find where throughput degrades.  Answers: "What is the best RTT —
    more than 100 ms or 150 ms?"
    Results: results/T16B_rtt_sweep_results.json

PART B2 — Dense RTT investigation around the 40→60 ms transition  (action item 4b)
    The original sweep showed a sharp jump in link utilisation between
    RTT 40 ms (mean 6.1%) and RTT 60 ms (mean 18.0%).  No intermediate
    point was measured.  This part fills that gap with 6 additional points
    (42, 45, 48, 52, 55, 58 ms) plus repeats of 40 and 60 for reference.
    Also records kernel TCP socket buffer state (tcp_wmem / tcp_rmem) so
    the BDP–window relationship can be computed directly from the data.
    Results: results/T16B2_rtt_dense_results.json

    TCP bandwidth-delay product at the transition point:
        BDP = 100 Mbit/s × RTT = e.g. 100e6/8 × 0.040 = 500 KB at 40 ms
        Default Linux tcp_wmem max = 4 MB.  At RTT 40 ms the BDP (500 KB)
        is well inside a single window; at RTT 60 ms (750 KB) TCP cubic
        may cross a slow-start restart boundary if the socket was idle
        between shards.  Recording tcp_wmem lets us verify this.

PART C — Pipeline overlap: batch vs stream  (action item 3)
    Batch (current): encrypt ALL shards → upload ALL shards (sequential).
    Stream (pipelined): encrypt shard i → immediately upload shard i,
      overlapping encryption of shard i+1.  Uses threading.Queue.
    Results: results/T16C_pipeline_overlap_results.json

Run all parts:
    sudo /home/nkimr25/nss_env/bin/python3 T16_local_v1.py

Run one part only (optional):
    sudo /home/nkimr25/nss_env/bin/python3 T16_local_v1.py --part A
    sudo /home/nkimr25/nss_env/bin/python3 T16_local_v1.py --part B
    sudo /home/nkimr25/nss_env/bin/python3 T16_local_v1.py --part B2
    sudo /home/nkimr25/nss_env/bin/python3 T16_local_v1.py --part C

Notes:
    - Parts A and C do NOT require sudo (no tc).
    - Parts B and B2 require sudo (tc netem).
    - Part A uses the same 5 sizes × 5 reps as T15 for direct comparison.
    - Part B sweeps 13 RTT values × 2 file sizes × 3 reps = 78 iterations.
    - Part B2 sweeps 8 RTT values (40–60 ms dense) × 2 sizes × 5 reps = 80 iterations.
    - Part C runs BATCH then STREAM back-to-back for 5 sizes × 5 reps.
    - Each part saves results after every iteration — safe to interrupt.
"""

import io, os, sys, json, time, tracemalloc, traceback, secrets, queue
sys.stdout.reconfigure(line_buffering=True)   # flush every line regardless of pipe/screen
import threading, subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from statistics import mean as smean

import psutil, boto3, zfec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes as crypto_hashes

# ══════════════════════════════════════════════════════════════════════════════
# Shared configuration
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
K_DATA  = 6; RS_N = 9; PRIME = 2**521 - 1
SHARD_LAYOUT = {"japan": [0,1,6], "apac": [2,3,7], "us": [4,5,8]}
SHARD_TO_CSP = {i: csp for csp, idxs in SHARD_LAYOUT.items() for i in idxs}

RESULTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")

# ── Part-specific settings ────────────────────────────────────────────────────
# Part A
A_SIZES_MB   = [100, 300, 500, 800, 1000]
A_REPS       = 5
A_BUCKET     = "nss-t16a"
A_RESULTS    = f"{RESULTS_DIR}/T16A_unencrypted_results.json"

# Part B — original sweep
B_RTT_SWEEP  = [2, 5, 10, 20, 40, 60, 80, 100, 120, 150, 180, 200, 250]  # ms
B_SIZES_MB   = [100, 500]
B_REPS       = 3
B_RATE_MBIT  = 100   # fixed APAC bandwidth during sweep
B_JITTER_MS  = 5.0
B_BUCKET     = "nss-t16b"
B_RESULTS    = f"{RESULTS_DIR}/T16B_rtt_sweep_results.json"

# Part B2 — dense investigation around the 40→60 ms transition
# 40 and 60 ms are repeated here as reference anchors.
B2_RTT_SWEEP = [40, 42, 45, 48, 52, 55, 58, 60]  # ms
B2_SIZES_MB  = [100, 500]
B2_REPS      = 5          # more reps to reduce variance at the boundary
B2_RATE_MBIT = 100        # same fixed 100 Mbit/s APAC link
B2_JITTER_MS = 5.0
B2_BUCKET    = "nss-t16b2"
B2_RESULTS   = f"{RESULTS_DIR}/T16B2_rtt_dense_results.json"

# Part C
C_SIZES_MB   = [100, 300, 500, 800, 1000]
C_REPS       = 5
C_BUCKET     = "nss-t16c"
C_RESULTS    = f"{RESULTS_DIR}/T16C_pipeline_overlap_results.json"

# ══════════════════════════════════════════════════════════════════════════════
# Shared helpers
# ══════════════════════════════════════════════════════════════════════════════
def _run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)

def ram_mb():
    return psutil.Process(os.getpid()).memory_info().rss / 1_048_576

def system_ram_pct():
    return psutil.virtual_memory().percent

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
            c = make_client(csp); c.head_bucket(Bucket=bucket)
        except Exception:
            try:
                make_client(csp).create_bucket(Bucket=bucket)
                print(f"  [setup] created '{bucket}' on {csp}")
            except Exception as e:
                print(f"  [setup] WARNING {csp}: {e}")

def rs_encode(data):
    pad    = (K_DATA - len(data) % K_DATA) % K_DATA
    padded = data + b'\x00' * pad
    chunk  = len(padded) // K_DATA
    shards = [padded[i*chunk:(i+1)*chunk] for i in range(K_DATA)]
    return zfec.Encoder(K_DATA, RS_N).encode(shards)

def encrypt_shard(master_key, idx, shard):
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
            if attempt == retries - 1:
                raise
            # Exponential backoff: 2, 4, 8, 16 seconds
            time.sleep(2 ** (attempt + 1))

def upload_all(bucket, obj_key, shards):
    """Upload all 9 shards to their CSPs in parallel (3 workers to avoid throttling)."""
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=3) as pool:
        futs = [pool.submit(_put_shard, bucket, obj_key, i, shards[i])
                for i in range(RS_N)]
        for f in as_completed(futs):
            f.result()
    return time.perf_counter() - t0

def stage_timer(fn, *args, **kwargs):
    """Run fn, return (result, time_s, peak_alloc_mb, rss_delta_mb)."""
    rss0 = ram_mb()
    tracemalloc.start()
    t0 = time.perf_counter()
    r  = fn(*args, **kwargs)
    t  = time.perf_counter() - t0
    _, peak = tracemalloc.get_traced_memory(); tracemalloc.stop()
    return r, round(t, 4), round(peak/1e6, 2), round(ram_mb()-rss0, 2)

# ══════════════════════════════════════════════════════════════════════════════
# PART A — Unencrypted comparison
# ══════════════════════════════════════════════════════════════════════════════
def run_part_a():
    print("\n" + "═"*60)
    print("PART A — Unencrypted comparison")
    print(f"  {len(A_SIZES_MB)} sizes × {A_REPS} reps = {len(A_SIZES_MB)*A_REPS} iterations")
    print(f"  Pipeline: generate → RS encode → upload (NO AES, NO Shamir)")
    print("═"*60)
    ensure_bucket(A_BUCKET)
    os.makedirs(RESULTS_DIR, exist_ok=True)

    all_results = []
    for size_mb in A_SIZES_MB:
        print(f"\n── {size_mb} MB ───────────────────────────────")
        for rep in range(1, A_REPS + 1):
            try:
                size_bytes = size_mb * 1024 * 1024
                obj_key    = f"t16a/{size_mb}mb/rep{rep}/{secrets.token_hex(4)}"

                data,   t_gen,  alloc_gen,  drss_gen  = stage_timer(os.urandom, size_bytes)
                shards, t_rs,   alloc_rs,   drss_rs   = stage_timer(rs_encode, data);  del data
                # NO encryption, NO Shamir — upload raw shards
                t_up = upload_all(A_BUCKET, obj_key, shards)
                total = t_gen + t_rs + t_up

                record = {
                    "size_mb": size_mb, "rep": rep, "encrypted": False,
                    "timestamp": datetime.utcnow().isoformat(),
                    "total_time_s": round(total, 4),
                    "generate_s":   t_gen,  "generate_alloc_mb":  alloc_gen,  "generate_drss_mb":  drss_gen,
                    "rs_encode_s":  t_rs,   "rs_encode_alloc_mb": alloc_rs,   "rs_encode_drss_mb": drss_rs,
                    "upload_s":     round(t_up, 4),
                    "throughput_mbps": round(size_mb / t_up, 2) if t_up > 0 else 0,
                    "ram_pct": system_ram_pct(),
                }
                all_results.append(record)
                with open(A_RESULTS, "w") as f: json.dump(all_results, f, indent=2)
                print(f"  rep {rep:02d} | {size_mb:4d}MB | total {total:.1f}s | "
                      f"upload {t_up:.1f}s | {record['throughput_mbps']:.1f} MB/s")
            except Exception as e:
                print(f"  ERROR rep {rep} {size_mb}MB: {e}"); traceback.print_exc()
            time.sleep(3)

    print(f"\nPart A done — {len(all_results)} records → {A_RESULTS}")

# ══════════════════════════════════════════════════════════════════════════════
# PART B — RTT threshold sweep
# ══════════════════════════════════════════════════════════════════════════════
_TC_IFACE = None

def _detect_iface():
    r = _run(["ip", "route", "get", SERVER])
    words = r.stdout.split()
    for i, w in enumerate(words):
        if w == "dev" and i+1 < len(words): return words[i+1]
    return "lo"

def setup_tc_htb():
    global _TC_IFACE
    if os.geteuid() != 0: return False
    _TC_IFACE = _detect_iface()
    _run(["tc", "qdisc", "del", "dev", _TC_IFACE, "root"])
    for port in [9000, 9010, 9020]:
        for d in ["dport", "sport"]:
            _run(["iptables", "-t", "mangle", "-D", "OUTPUT",
                  "-p", "tcp", f"--{d}", str(port), "-j", "MARK", "--set-mark", str(port)])

    _run(["tc", "qdisc", "add", "dev", _TC_IFACE, "root", "handle", "1:", "htb", "default", "99"])
    _run(["tc", "class", "add", "dev", _TC_IFACE, "parent", "1:", "classid", "1:99", "htb", "rate", "10gbit"])

    profiles = {
        9000: ("1:10", "10:",   1000,   2,  0.5),   # Japan (unchanged)
        9010: ("1:20", "20:", B_RATE_MBIT, B_RTT_SWEEP[0]//2, B_JITTER_MS),  # APAC — will be swept
        9020: ("1:30", "30:",     50, 180, 10.0),   # US (unchanged)
    }
    for port, (cid, hdl, rate, delay, jitter) in profiles.items():
        _run(["tc", "class", "add", "dev", _TC_IFACE, "parent", "1:", "classid", cid,
              "htb", "rate", f"{rate}mbit", "burst", "256k"])
        _run(["tc", "qdisc", "add", "dev", _TC_IFACE, "parent", cid, "handle", hdl,
              "netem", "delay", f"{delay}ms", f"{jitter}ms", "distribution", "normal"])
        _run(["iptables", "-t", "mangle", "-A", "OUTPUT",
              "-p", "tcp", "--dport", str(port), "-j", "MARK", "--set-mark", str(port)])
        _run(["iptables", "-t", "mangle", "-A", "OUTPUT",
              "-p", "tcp", "--sport", str(port), "-j", "MARK", "--set-mark", str(port)])
        _run(["tc", "filter", "add", "dev", _TC_IFACE, "parent", "1:",
              "handle", str(port), "fw", "classid", cid])

    print(f"[tc] HTB+netem active on {_TC_IFACE}")
    return True

def set_apac_rtt(rtt_ms):
    if _TC_IFACE is None: return
    one_way = rtt_ms / 2.0
    r = _run(["tc", "qdisc", "change", "dev", _TC_IFACE, "parent", "1:20", "handle", "20:",
              "netem", "delay", f"{one_way}ms", f"{B_JITTER_MS}ms", "distribution", "normal"])
    if r.returncode != 0:
        print(f"  [tc] WARN setting RTT {rtt_ms}ms: {r.stderr.strip()}")

def teardown_tc():
    if _TC_IFACE is None: return
    _run(["tc", "qdisc", "del", "dev", _TC_IFACE, "root"])
    for port in [9000, 9010, 9020]:
        for d in ["dport", "sport"]:
            _run(["iptables", "-t", "mangle", "-D", "OUTPUT",
                  "-p", "tcp", f"--{d}", str(port), "-j", "MARK", "--set-mark", str(port)])
    print("[tc] rules removed")

def read_tcp_buffers():
    """Read kernel TCP socket buffer limits from /proc.
    Returns dict with wmem and rmem min/default/max in bytes.
    Used to compute actual BDP vs window size ratio at each RTT.
    """
    out = {}
    for key in ("tcp_wmem", "tcp_rmem"):
        try:
            with open(f"/proc/sys/net/ipv4/{key}") as f:
                vals = [int(x) for x in f.read().split()]
            out[key] = {"min": vals[0], "default": vals[1], "max": vals[2]}
        except Exception:
            out[key] = None
    return out

def run_part_b():
    print("\n" + "═"*60)
    print("PART B — RTT threshold sweep")
    total_iters = len(B_RTT_SWEEP) * len(B_SIZES_MB) * B_REPS
    print(f"  {len(B_RTT_SWEEP)} RTT values × {len(B_SIZES_MB)} sizes × {B_REPS} reps = {total_iters} iterations")
    print(f"  APAC bandwidth fixed at {B_RATE_MBIT} Mbit/s")
    print("═"*60)

    tc_ok = setup_tc_htb()
    if not tc_ok:
        print("[WARN] Not running as root — tc shaping not active")
        print("       Results will reflect real network RTT, not swept values")

    ensure_bucket(B_BUCKET)
    os.makedirs(RESULTS_DIR, exist_ok=True)
    all_results = []

    try:
        for rtt_ms in B_RTT_SWEEP:
            if tc_ok:
                set_apac_rtt(rtt_ms)
                time.sleep(1)
            print(f"\n── RTT {rtt_ms:3d} ms ─────────────────────────────")
            for size_mb in B_SIZES_MB:
                for rep in range(1, B_REPS + 1):
                    try:
                        size_bytes = size_mb * 1024 * 1024
                        obj_key    = f"t16b/{rtt_ms}ms/{size_mb}mb/rep{rep}/{secrets.token_hex(4)}"
                        master_key = secrets.token_bytes(32)

                        data   = os.urandom(size_bytes)
                        shards = rs_encode(data);  del data
                        enc    = [encrypt_shard(master_key, i, s) for i, s in enumerate(shards)]
                        t_up   = upload_all(B_BUCKET, obj_key, enc)
                        tp     = size_mb / t_up if t_up > 0 else 0
                        util   = min(100.0, tp / (B_RATE_MBIT/8) * 100)

                        record = {
                            "rtt_ms": rtt_ms, "size_mb": size_mb, "rep": rep,
                            "upload_s": round(t_up, 4),
                            "throughput_mbps": round(tp, 2),
                            "link_util_pct":   round(util, 1),
                            "timestamp": datetime.utcnow().isoformat(),
                        }
                        all_results.append(record)
                        with open(B_RESULTS, "w") as f: json.dump(all_results, f, indent=2)
                        print(f"  RTT={rtt_ms:3d}ms | {size_mb:4d}MB | rep{rep} | "
                              f"{t_up:.1f}s | {tp:.1f} MB/s | util {util:.0f}%")
                    except Exception as e:
                        print(f"  ERROR RTT={rtt_ms}ms rep{rep} {size_mb}MB: {e}"); traceback.print_exc()
                    time.sleep(2)
    finally:
        teardown_tc()

    print(f"\nPart B done — {len(all_results)} records → {B_RESULTS}")

# ══════════════════════════════════════════════════════════════════════════════
# PART B2 — Dense RTT investigation: 40→60 ms transition
# ══════════════════════════════════════════════════════════════════════════════
def run_part_b2():
    print("\n" + "═"*60)
    print("PART B2 — Dense RTT sweep: 40→60 ms transition")
    total_iters = len(B2_RTT_SWEEP) * len(B2_SIZES_MB) * B2_REPS
    print(f"  {len(B2_RTT_SWEEP)} RTT values × {len(B2_SIZES_MB)} sizes × {B2_REPS} reps = {total_iters} iterations")
    print(f"  APAC bandwidth fixed at {B2_RATE_MBIT} Mbit/s")
    print(f"  Purpose: locate the BDP/window boundary between 40 ms (6% util) and 60 ms (18% util)")
    print("═"*60)

    tc_ok = setup_tc_htb()
    if not tc_ok:
        print("[WARN] Not running as root — tc shaping not active")

    ensure_bucket(B2_BUCKET)
    os.makedirs(RESULTS_DIR, exist_ok=True)

    # Read kernel TCP buffer state once at the start — same for all runs
    tcp_buffers = read_tcp_buffers()
    print(f"  Kernel TCP buffers: wmem_max={tcp_buffers.get('tcp_wmem',{}).get('max') if tcp_buffers.get('tcp_wmem') else 'n/a'} bytes  "
          f"rmem_max={tcp_buffers.get('tcp_rmem',{}).get('max') if tcp_buffers.get('tcp_rmem') else 'n/a'} bytes")

    all_results = []

    try:
        for rtt_ms in B2_RTT_SWEEP:
            if tc_ok:
                # Update only the APAC netem delay; Japan and US stay fixed
                one_way = rtt_ms / 2.0
                r = _run(["tc", "qdisc", "change", "dev", _TC_IFACE,
                          "parent", "1:20", "handle", "20:",
                          "netem", "delay", f"{one_way}ms", f"{B2_JITTER_MS}ms",
                          "distribution", "normal"])
                if r.returncode != 0:
                    print(f"  [tc] WARN setting RTT {rtt_ms}ms: {r.stderr.strip()}")
                time.sleep(1)   # let tc settle

            # Compute expected BDP for this RTT at B2_RATE_MBIT
            bdp_bytes = int((B2_RATE_MBIT * 1e6 / 8) * (rtt_ms / 1000.0))
            wmem_max  = tcp_buffers.get("tcp_wmem", {}).get("max") if tcp_buffers.get("tcp_wmem") else None
            window_ratio = round(wmem_max / bdp_bytes, 2) if wmem_max and bdp_bytes else None

            print(f"\n── RTT {rtt_ms:3d} ms │ BDP={bdp_bytes//1024} KB"
                  f"{f'  wmem_max/BDP={window_ratio}x' if window_ratio else ''} ─────")

            for size_mb in B2_SIZES_MB:
                for rep in range(1, B2_REPS + 1):
                    try:
                        size_bytes = size_mb * 1024 * 1024
                        obj_key    = f"t16b2/{rtt_ms}ms/{size_mb}mb/rep{rep}/{secrets.token_hex(4)}"
                        master_key = secrets.token_bytes(32)

                        data   = os.urandom(size_bytes)
                        shards = rs_encode(data);  del data
                        enc    = [encrypt_shard(master_key, i, s) for i, s in enumerate(shards)]
                        t_up   = upload_all(B2_BUCKET, obj_key, enc)
                        tp     = size_mb / t_up if t_up > 0 else 0
                        util   = min(100.0, tp / (B2_RATE_MBIT / 8) * 100)

                        record = {
                            "rtt_ms":          rtt_ms,
                            "size_mb":         size_mb,
                            "rep":             rep,
                            "upload_s":        round(t_up, 4),
                            "throughput_mbps": round(tp, 2),
                            "link_util_pct":   round(util, 1),
                            "bdp_bytes":       bdp_bytes,
                            "wmem_max_bytes":  wmem_max,
                            "window_ratio":    window_ratio,   # wmem_max / BDP — >1 means window can fill pipe
                            "timestamp":       datetime.utcnow().isoformat(),
                        }
                        all_results.append(record)
                        with open(B2_RESULTS, "w") as f: json.dump(all_results, f, indent=2)
                        print(f"  RTT={rtt_ms:3d}ms | {size_mb:4d}MB | rep{rep} | "
                              f"{t_up:.1f}s | {tp:.1f} MB/s | util {util:.0f}%")
                    except Exception as e:
                        print(f"  ERROR RTT={rtt_ms}ms rep{rep} {size_mb}MB: {e}")
                        traceback.print_exc()
                    time.sleep(2)
    finally:
        teardown_tc()

    # Summary table
    print("\n── Part B2 summary ──────────────────────────────────────────")
    print(f"{'RTT':>6} │ {'BDP(KB)':>7} │ {'ratio':>6} │ {'mean%':>6} │ {'min%':>5} │ {'max%':>5} │ stdev%")
    from collections import defaultdict
    import statistics
    grouped = defaultdict(list)
    for r in all_results:
        grouped[r["rtt_ms"]].append(r["link_util_pct"])
    for rtt in sorted(grouped):
        vals = grouped[rtt]
        bdp  = int((B2_RATE_MBIT * 1e6 / 8) * (rtt / 1000.0)) // 1024
        wrat = round(wmem_max / (bdp * 1024), 2) if wmem_max and bdp else "n/a"
        sd   = round(statistics.stdev(vals), 1) if len(vals) > 1 else 0.0
        print(f"  {rtt:4d} │ {bdp:7d} │ {str(wrat):>6} │ {sum(vals)/len(vals):6.1f} │ "
              f"{min(vals):5.1f} │ {max(vals):5.1f} │ {sd}")

    print(f"\nPart B2 done — {len(all_results)} records → {B2_RESULTS}")

# ══════════════════════════════════════════════════════════════════════════════
# PART C — Pipeline overlap: batch vs stream
# ══════════════════════════════════════════════════════════════════════════════
def _batch_encrypt_upload(shards, master_key, bucket, obj_key):
    """Encrypt ALL shards first, then upload ALL — current T14/T15 approach."""
    t0 = time.perf_counter()
    enc = [encrypt_shard(master_key, i, s) for i, s in enumerate(shards)]
    t_enc = time.perf_counter() - t0
    t_up  = upload_all(bucket, obj_key + "/batch", enc)
    return {"mode": "batch", "encrypt_s": round(t_enc, 4), "upload_s": round(t_up, 4),
            "total_s": round(t_enc + t_up, 4)}

def _stream_encrypt_upload(shards, master_key, bucket, obj_key):
    """Encrypt shard i → immediately queue it for upload, overlap with shard i+1."""
    upload_q  = queue.Queue()
    errors    = []
    up_times  = []

    def worker():
        while True:
            item = upload_q.get()
            if item is None:
                upload_q.task_done()  # must call task_done even for sentinel
                break
            idx, enc = item
            t = time.perf_counter()
            try:
                _put_shard(bucket, obj_key + "/stream", idx, enc)
            except Exception as e:
                errors.append(e)
            up_times.append(time.perf_counter() - t)
            upload_q.task_done()

    workers = [threading.Thread(target=worker, daemon=True) for _ in range(3)]
    for w in workers: w.start()

    t0 = time.perf_counter()
    enc_times = []
    for i, shard in enumerate(shards):
        te  = time.perf_counter()
        enc = encrypt_shard(master_key, i, shard)
        enc_times.append(time.perf_counter() - te)
        upload_q.put((i, enc))

    for _ in range(RS_N): upload_q.put(None)
    upload_q.join()
    for w in workers: w.join()
    total = time.perf_counter() - t0

    if errors: raise errors[0]
    return {"mode": "stream",
            "encrypt_s": round(sum(enc_times), 4),
            "upload_s":  round(max(up_times) if up_times else 0, 4),
            "total_s":   round(total, 4)}

def run_part_c():
    print("\n" + "═"*60)
    print("PART C — Pipeline overlap: batch vs stream")
    print(f"  {len(C_SIZES_MB)} sizes × {C_REPS} reps = {len(C_SIZES_MB)*C_REPS} iterations")
    print(f"  Each rep: BATCH (encrypt all → upload all) vs STREAM (encrypt+upload overlapped)")
    print("═"*60)
    # Clear any leftover tc rules from Part B
    teardown_tc()
    ensure_bucket(C_BUCKET)
    os.makedirs(RESULTS_DIR, exist_ok=True)

    all_results = []
    for size_mb in C_SIZES_MB:
        print(f"\n── {size_mb} MB ───────────────────────────────")
        for rep in range(1, C_REPS + 1):
            try:
                size_bytes = size_mb * 1024 * 1024
                obj_key    = f"t16c/{size_mb}mb/rep{rep}/{secrets.token_hex(4)}"
                master_key = secrets.token_bytes(32)

                data   = os.urandom(size_bytes)
                shards = rs_encode(data);  del data

                batch_r  = _batch_encrypt_upload(list(shards), master_key, C_BUCKET, obj_key)
                time.sleep(1)
                stream_r = _stream_encrypt_upload(list(shards), master_key, C_BUCKET, obj_key)

                saving   = batch_r["total_s"] - stream_r["total_s"]
                saving_p = saving / batch_r["total_s"] * 100 if batch_r["total_s"] > 0 else 0

                record = {
                    "size_mb": size_mb, "rep": rep,
                    "timestamp": datetime.utcnow().isoformat(),
                    "rs_encode_note": "shared — not re-timed here",
                    "batch":  batch_r,
                    "stream": stream_r,
                    "saving_s":   round(saving,   3),
                    "saving_pct": round(saving_p, 1),
                }
                all_results.append(record)
                with open(C_RESULTS, "w") as f: json.dump(all_results, f, indent=2)
                label = "FASTER" if saving > 0 else "SLOWER"
                print(f"  rep {rep:02d} | {size_mb:4d}MB | "
                      f"batch {batch_r['total_s']:.1f}s | stream {stream_r['total_s']:.1f}s | "
                      f"{abs(saving_p):.1f}% {label}")
            except Exception as e:
                print(f"  ERROR rep {rep} {size_mb}MB: {e}"); traceback.print_exc()
            time.sleep(3)

    # Summary
    print("\n── Part C summary ───────────────────────────────")
    for size_mb in C_SIZES_MB:
        recs = [r for r in all_results if r["size_mb"] == size_mb]
        if recs:
            b = smean(r["batch"]["total_s"]  for r in recs)
            s = smean(r["stream"]["total_s"] for r in recs)
            p = smean(r["saving_pct"]        for r in recs)
            print(f"  {size_mb:4d}MB | batch {b:.1f}s | stream {s:.1f}s | mean saving {p:+.1f}%")

    print(f"\nPart C done — {len(all_results)} records → {C_RESULTS}")

# ══════════════════════════════════════════════════════════════════════════════
# Entry point
# ══════════════════════════════════════════════════════════════════════════════
def main():
    part = None
    if "--part" in sys.argv:
        idx  = sys.argv.index("--part")
        part = sys.argv[idx + 1].upper() if idx + 1 < len(sys.argv) else None

    print("T16 — Supervisor meeting action items 3, 4, 5")
    if part:
        print(f"Running Part {part} only")
    else:
        print("Running Parts A, B, C in sequence")

    if part in (None, "A"):  run_part_a()
    if part in (None, "B"):  run_part_b()
    if part in ("B2",):      run_part_b2()
    if part in (None, "C"):  run_part_c()

    print("\n" + "═"*60)
    print("T16 complete.")
    print(f"  Part A  results: {A_RESULTS}")
    print(f"  Part B  results: {B_RESULTS}")
    if part == "B2":
        print(f"  Part B2 results: {B2_RESULTS}")
    print(f"  Part C  results: {C_RESULTS}")

if __name__ == "__main__":
    main()
