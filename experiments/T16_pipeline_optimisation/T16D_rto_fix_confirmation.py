#!/usr/bin/env python3
"""
T16D — RTO Fix Confirmation Experiment
=======================================
PURPOSE
-------
The T16B/B2 results showed a U-shaped RTT-utilisation curve with a performance
cliff at ~50 ms RTT.  The hypothesis is that the serialisation stall
(RS encode + AES encrypt before any upload begins) creates a gap that, when
combined with RTT, exceeds the Linux TCP_RTO_MIN (200 ms), triggering TCP
slow-start and causing the cliff.

If this hypothesis is correct, lowering TCP_RTO_MIN below the stall duration
should eliminate the cliff entirely.

DESIGN
------
Step 1 — Baseline:  Run T16B2 sweep (40→60 ms) under NORMAL kernel settings.
Step 2 — Apply fix:  ip route change default rto_min 25ms
Step 3 — Re-run:     Same 40→60 ms sweep with the fix applied.
Step 4 — Restore:   ip route change default (remove rto_min override).

PREDICTION (stall-RTO theory confirmed if):
  • Utilisation is FLAT across 40–60 ms in the fix run
  • No bimodal distribution in the fix run
  • Cliff at ~50 ms disappears

ALTERNATIVE (theory refuted if):
  • Cliff persists at ~50 ms even with rto_min=25ms
  → bottleneck is TCP window size or MinIO throttling, not stall-RTO

RUN
---
  sudo /home/nkimr25/nss_env/bin/python3 T16D_rto_fix_confirmation.py

Requires sudo (tc netem + ip route modification).
Saves results to: results/T16D_rto_fix_results.json
"""

import io, os, sys, json, time, tracemalloc, traceback, secrets, subprocess
sys.stdout.reconfigure(line_buffering=True)
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from statistics import mean as smean, stdev as sstdev

import psutil, boto3, zfec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes as crypto_hashes

# ══════════════════════════════════════════════════════════════════════════════
# Configuration  (identical to T16B2)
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

# T16D sweep settings — same as B2 for direct comparison
D_RTT_SWEEP  = [40, 42, 45, 48, 50, 52, 55, 58, 60]   # ms  (added 50 ms to B2 set)
D_SIZES_MB   = [100, 500]
D_REPS       = 5
D_RATE_MBIT  = 100
D_JITTER_MS  = 5.0
D_BUCKET     = "nss-t16d"
D_RESULTS    = f"{RESULTS_DIR}/T16D_rto_fix_results.json"

# RTO fix setting
RTO_MIN_FIX_MS = 25   # lower than expected stall (~150 ms) → ACK arrives before timeout

# ══════════════════════════════════════════════════════════════════════════════
# Shared helpers  (copied from T16_ec_pipeline_opt.py)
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
            if attempt == retries - 1: raise
            time.sleep(2 ** (attempt + 1))

def upload_all(bucket, obj_key, shards):
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=3) as pool:
        futs = [pool.submit(_put_shard, bucket, obj_key, i, shards[i])
                for i in range(RS_N)]
        for f in as_completed(futs): f.result()
    return time.perf_counter() - t0

def stage_timer(fn, *args, **kwargs):
    rss0 = ram_mb(); tracemalloc.start()
    t0   = time.perf_counter()
    r    = fn(*args, **kwargs)
    t    = time.perf_counter() - t0
    _, peak = tracemalloc.get_traced_memory(); tracemalloc.stop()
    return r, round(t, 4), round(peak/1e6, 2), round(ram_mb()-rss0, 2)

# ══════════════════════════════════════════════════════════════════════════════
# tc netem control  (identical pattern to T16B2)
# ══════════════════════════════════════════════════════════════════════════════
_TC_IFACE = None

def _detect_iface():
    r = _run(["ip", "route", "get", SERVER])
    words = r.stdout.split()
    for i, w in enumerate(words):
        if w == "dev" and i+1 < len(words): return words[i+1]
    return "lo"

def setup_tc(rate_mbit, rtt_ms, jitter_ms):
    """Apply HTB bandwidth cap + netem delay to APAC port 9010 only."""
    global _TC_IFACE
    if _TC_IFACE is None:
        _TC_IFACE = _detect_iface()

    # Clean slate
    _run(["tc", "qdisc", "del", "dev", _TC_IFACE, "root"])
    for d in ["dport", "sport"]:
        _run(["iptables", "-t", "mangle", "-D", "OUTPUT",
              "-p", "tcp", f"--{d}", "9010", "-j", "MARK", "--set-mark", "9010"])

    # HTB root
    _run(["tc", "qdisc", "add", "dev", _TC_IFACE, "root", "handle", "1:", "htb", "default", "99"])
    _run(["tc", "class", "add", "dev", _TC_IFACE, "parent", "1:", "classid", "1:99",
          "htb", "rate", "10gbit"])
    _run(["tc", "class", "add", "dev", _TC_IFACE, "parent", "1:", "classid", "1:9010",
          "htb", "rate", f"{rate_mbit}mbit"])
    _run(["tc", "qdisc", "add", "dev", _TC_IFACE, "parent", "1:9010", "handle", "9010:",
          "netem", "delay", f"{rtt_ms}ms", f"{jitter_ms}ms", "distribution", "normal"])
    _run(["tc", "filter", "add", "dev", _TC_IFACE, "protocol", "ip", "parent", "1:",
          "prio", "1", "handle", "9010", "fw", "flowid", "1:9010"])

    # iptables marks for APAC port 9010 both directions
    for d in ["dport", "sport"]:
        _run(["iptables", "-t", "mangle", "-A", "OUTPUT",
              "-p", "tcp", f"--{d}", "9010", "-j", "MARK", "--set-mark", "9010"])

def teardown_tc():
    if _TC_IFACE:
        _run(["tc", "qdisc", "del", "dev", _TC_IFACE, "root"])
        for d in ["dport", "sport"]:
            _run(["iptables", "-t", "mangle", "-D", "OUTPUT",
                  "-p", "tcp", f"--{d}", "9010", "-j", "MARK", "--set-mark", "9010"])

# ══════════════════════════════════════════════════════════════════════════════
# ip route rto_min control
# ══════════════════════════════════════════════════════════════════════════════
def get_default_route():
    """Return the default route line so we can restore it."""
    r = _run(["ip", "route", "show", "default"])
    return r.stdout.strip().split('\n')[0] if r.stdout.strip() else None

def apply_rto_min(ms):
    """Lower the TCP minimum RTO on the default route."""
    # Get current default gateway
    r = _run(["ip", "route", "show", "default"])
    if not r.stdout.strip():
        print("  [rto] WARNING: no default route found — cannot apply rto_min")
        return False
    # ip route change default <rest of line> rto_min <ms>ms
    # We rebuild the route with rto_min appended
    base = r.stdout.strip().split('\n')[0]
    # Remove any existing rto_min to avoid duplicates
    parts = base.split()
    # Remove 'rto_min' and the value that follows if present
    new_parts = []
    skip = False
    for p in parts:
        if skip: skip = False; continue
        if p == 'rto_min': skip = True; continue
        new_parts.append(p)
    new_parts += ['rto_min', f'{ms}ms']
    cmd = ['ip', 'route', 'change'] + new_parts
    result = _run(cmd)
    if result.returncode == 0:
        print(f"  [rto] Applied: ip route change {' '.join(new_parts[1:])}")
        return True
    else:
        print(f"  [rto] FAILED: {result.stderr.strip()}")
        print(f"  [rto] CMD was: {' '.join(cmd)}")
        return False

def restore_rto_min():
    """Remove rto_min override from default route."""
    r = _run(["ip", "route", "show", "default"])
    if not r.stdout.strip():
        return
    base = r.stdout.strip().split('\n')[0]
    parts = base.split()
    new_parts = []
    skip = False
    for p in parts:
        if skip: skip = False; continue
        if p == 'rto_min': skip = True; continue
        new_parts.append(p)
    cmd = ['ip', 'route', 'change'] + new_parts
    result = _run(cmd)
    if result.returncode == 0:
        print(f"  [rto] Restored: rto_min removed from default route")
    else:
        print(f"  [rto] Restore FAILED: {result.stderr.strip()} — run manually:")
        print(f"        ip route change {' '.join(new_parts[1:])}")

def read_current_rto_min():
    """Return current rto_min from default route (None if not set)."""
    r = _run(["ip", "route", "show", "default"])
    if not r.stdout.strip(): return None
    parts = r.stdout.strip().split('\n')[0].split()
    for i, p in enumerate(parts):
        if p == 'rto_min' and i+1 < len(parts):
            return parts[i+1]
    return "kernel default (200 ms)"

# ══════════════════════════════════════════════════════════════════════════════
# Core sweep function  (runs for one "condition": BASELINE or FIX)
# ══════════════════════════════════════════════════════════════════════════════
def run_sweep(condition_label, bucket):
    """Run the 40→60 ms RTT sweep; return list of result dicts."""
    ensure_bucket(bucket)
    all_results = []

    for rtt_ms in D_RTT_SWEEP:
        print(f"\n  ── RTT {rtt_ms:3d} ms [{condition_label}] ─────────────────")
        setup_tc(D_RATE_MBIT, rtt_ms, D_JITTER_MS)
        time.sleep(1)   # let tc settle

        for size_mb in D_SIZES_MB:
            tp_list = []
            for rep in range(1, D_REPS + 1):
                try:
                    size_bytes = size_mb * 1024 * 1024
                    obj_key    = f"t16d/{condition_label.lower()}/{rtt_ms}ms/{size_mb}mb/rep{rep}/{secrets.token_hex(4)}"
                    master_key = secrets.token_bytes(32)

                    data,   t_gen,  _, _ = stage_timer(os.urandom, size_bytes)
                    shards, t_rs,   _, _ = stage_timer(rs_encode, data);  del data
                    enc, t_aes, _, _ = stage_timer(
                        lambda s, mk: [encrypt_shard(mk, i, s[i]) for i in range(RS_N)],
                        shards, master_key)
                    del shards

                    t_up = upload_all(bucket, obj_key, enc)
                    del enc

                    total_data_mb = size_mb * RS_N / K_DATA   # actual bytes transferred
                    link_util_pct = round(
                        (size_mb * 8) / (t_up * D_RATE_MBIT) * 100, 2)
                    stall_ms = round((t_rs + t_aes) * 1000, 1)
                    gap_ms   = stall_ms + rtt_ms

                    record = {
                        "condition":      condition_label,
                        "rtt_ms":         rtt_ms,
                        "size_mb":        size_mb,
                        "rep":            rep,
                        "timestamp":      datetime.utcnow().isoformat(),
                        "rs_encode_s":    t_rs,
                        "aes_encrypt_s":  t_aes,
                        "stall_ms":       stall_ms,
                        "gap_ms":         gap_ms,
                        "upload_s":       round(t_up, 4),
                        "total_time_s":   round(t_gen + t_rs + t_aes + t_up, 4),
                        "link_util_pct":  link_util_pct,
                        "throughput_mbps":round(size_mb / t_up, 2) if t_up > 0 else 0,
                    }
                    all_results.append(record)
                    tp_list.append(link_util_pct)

                    print(f"    {size_mb:4d}MB rep{rep} | "
                          f"stall {stall_ms:5.0f}ms gap {gap_ms:5.0f}ms | "
                          f"upload {t_up:.1f}s | util {link_util_pct:.1f}%")
                except Exception as e:
                    print(f"    ERROR {size_mb}MB rep{rep}: {e}"); traceback.print_exc()
                time.sleep(2)

            if tp_list:
                print(f"    → {size_mb}MB mean util: {smean(tp_list):.1f}% "
                      f"(σ={sstdev(tp_list):.1f}%)" if len(tp_list)>1
                      else f"    → {size_mb}MB util: {tp_list[0]:.1f}%")

        teardown_tc()
        time.sleep(2)

    return all_results

# ══════════════════════════════════════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════════════════════════════════════
def main():
    if os.geteuid() != 0:
        print("ERROR: T16D requires root (sudo) for tc and ip route commands.")
        sys.exit(1)

    os.makedirs(RESULTS_DIR, exist_ok=True)
    all_results = []

    print("=" * 70)
    print("T16D — RTO Fix Confirmation Experiment")
    print(f"RTT sweep: {D_RTT_SWEEP}")
    print(f"File sizes: {D_SIZES_MB} MB,  {D_REPS} reps each")
    print(f"RTO fix:   rto_min = {RTO_MIN_FIX_MS} ms  (Linux default = 200 ms)")
    print("=" * 70)

    # ── Phase 1: BASELINE (normal kernel settings) ───────────────────────────
    print("\n" + "─"*70)
    print("PHASE 1 — BASELINE (unmodified kernel, rto_min = kernel default)")
    print(f"Current rto_min: {read_current_rto_min()}")
    print("─"*70)
    baseline = run_sweep("BASELINE", f"{D_BUCKET}-baseline")
    all_results.extend(baseline)
    with open(D_RESULTS, "w") as f: json.dump(all_results, f, indent=2)
    print(f"\nBaseline complete — {len(baseline)} records saved.")

    # ── Apply rto_min fix ────────────────────────────────────────────────────
    print("\n" + "─"*70)
    print(f"APPLYING FIX: rto_min = {RTO_MIN_FIX_MS} ms")
    print("─"*70)
    fix_applied = apply_rto_min(RTO_MIN_FIX_MS)
    if not fix_applied:
        print("WARNING: rto_min fix could not be applied.  Aborting fix phase.")
    else:
        print(f"Confirmed: {read_current_rto_min()}")
        time.sleep(3)   # allow TCP stack to pick up the change

        # ── Phase 2: FIX (rto_min lowered) ──────────────────────────────────
        print("\n" + "─"*70)
        print(f"PHASE 2 — FIX (rto_min = {RTO_MIN_FIX_MS} ms)")
        print("─"*70)
        try:
            fixed = run_sweep("FIX", f"{D_BUCKET}-fix")
            all_results.extend(fixed)
            with open(D_RESULTS, "w") as f: json.dump(all_results, f, indent=2)
            print(f"\nFix phase complete — {len(fixed)} records saved.")
        finally:
            restore_rto_min()
            print(f"Restored: {read_current_rto_min()}")

    # ── Summary ──────────────────────────────────────────────────────────────
    print("\n" + "=" * 70)
    print("T16D SUMMARY")
    print("=" * 70)
    for cond in ["BASELINE", "FIX"]:
        rows = [r for r in all_results if r["condition"] == cond and r["size_mb"] == 100]
        if not rows: continue
        print(f"\n  {cond} (100 MB):")
        print(f"  {'RTT':>5}  {'mean util%':>10}  {'σ':>6}  {'verdict':>30}")
        for rtt in D_RTT_SWEEP:
            pts = [r["link_util_pct"] for r in rows if r["rtt_ms"] == rtt]
            if not pts: continue
            m = smean(pts)
            s = sstdev(pts) if len(pts) > 1 else 0
            verdict = "FAST (no cliff)" if m > 12 else ("SLOW (cliff)" if m < 8 else "BOUNDARY")
            print(f"  {rtt:5d}  {m:10.1f}  {s:6.1f}  {verdict:>30}")

    print(f"\nFull results: {D_RESULTS}")

    # Verdict
    fix_rows_100 = [r for r in all_results if r["condition"]=="FIX" and r["size_mb"]==100]
    if fix_rows_100:
        rtt40 = smean([r["link_util_pct"] for r in fix_rows_100 if r["rtt_ms"]==40])
        rtt50 = smean([r["link_util_pct"] for r in fix_rows_100 if r["rtt_ms"]==50])
        rtt60 = smean([r["link_util_pct"] for r in fix_rows_100 if r["rtt_ms"]==60])
        if abs(rtt40 - rtt60) < 3 and abs(rtt50 - rtt60) < 3:
            print("\n✓ THEORY CONFIRMED: Cliff disappears with rto_min fix applied.")
            print("  Stall-RTO gap is the primary cause of the T16B performance cliff.")
        else:
            print(f"\n✗ THEORY UNCLEAR: cliff persists or only partially removed.")
            print(f"  40ms={rtt40:.1f}%  50ms={rtt50:.1f}%  60ms={rtt60:.1f}%")
            print("  Investigate TCP window sizing or MinIO server-side throttling.")

if __name__ == "__main__":
    main()
