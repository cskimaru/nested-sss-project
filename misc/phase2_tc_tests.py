#!/usr/bin/env python3
"""
NSS Phase 2 — tc Network Simulation Tests
SNPD 2026

Experiments:
  A — Throughput vs Latency       (fixed 500MB, 10 iter)
  B — Throughput vs Packet Loss   (fixed 500MB, 10 iter)
  C — Throughput vs Bandwidth Cap (fixed 500MB, 10 iter)

BEFORE RUNNING:
  1. Find your interface:   ip addr show | grep -E '^[0-9]|inet '
  2. Set IFACE below
  3. Run with: sudo python3 phase2_tc_tests.py
     (sudo needed for tc commands)
"""

import os, sys, time, json, subprocess, hashlib
sys.path.insert(0, 'src')
from core.nested_sss import NestedSecretSharing

# ── SET YOUR NETWORK INTERFACE HERE ──────────────────────────────────────────
IFACE = 'eno1'   # change to your interface (e.g. eth0, enp3s0, eno1)
# ─────────────────────────────────────────────────────────────────────────────

RESULTS = 'results'
os.makedirs(RESULTS, exist_ok=True)
TEST_FILE = '/tmp/nss_tc_test_500mb.bin'
TEST_SIZE_MB = 500

def make_test_file():
    if not os.path.exists(TEST_FILE):
        print(f"  Creating {TEST_SIZE_MB}MB test file...")
        with open(TEST_FILE, 'wb') as f:
            f.write(os.urandom(TEST_SIZE_MB * 1024 * 1024))
    print(f"  Test file ready: {TEST_FILE}")

def tc_reset():
    subprocess.run(['sudo', 'tc', 'qdisc', 'del', 'dev', IFACE, 'root'],
                   capture_output=True)

def tc_set_latency(delay_ms, jitter_ms=5):
    tc_reset()
    if delay_ms == 0:
        return  # no tc = baseline
    subprocess.run([
        'sudo', 'tc', 'qdisc', 'add', 'dev', IFACE, 'root',
        'netem', 'delay', f'{delay_ms}ms', f'{jitter_ms}ms'
    ], check=True)

def tc_set_loss(delay_ms, loss_pct):
    tc_reset()
    cmd = ['sudo', 'tc', 'qdisc', 'add', 'dev', IFACE, 'root',
           'netem', 'delay', f'{delay_ms}ms', '5ms']
    if loss_pct > 0:
        cmd += ['loss', f'{loss_pct}%']
    subprocess.run(cmd, check=True)

def tc_set_bandwidth(rate_mbit):
    tc_reset()
    subprocess.run([
        'sudo', 'tc', 'qdisc', 'add', 'dev', IFACE, 'root',
        'tbf', 'rate', f'{rate_mbit}mbit', 'burst', '10mb', 'latency', '400ms'
    ], check=True)

def run_upload_download(iterations=10):
    nss = NestedSecretSharing()
    up_times, dn_times = [], []
    fname = os.path.basename(TEST_FILE)

    for i in range(iterations):
        # Upload
        t0 = time.perf_counter()
        nss.upload_file(TEST_FILE)
        up_times.append(time.perf_counter() - t0)

        # Download
        t0 = time.perf_counter()
        nss.download_file(fname, '/tmp/nss_tc_download.bin')
        dn_times.append(time.perf_counter() - t0)

        up_mb = TEST_SIZE_MB / up_times[-1]
        dn_mb = TEST_SIZE_MB / dn_times[-1]
        print(f"    iter {i+1:2d}: up={up_mb:.1f} MB/s  dn={dn_mb:.1f} MB/s")

    avg_up = TEST_SIZE_MB / (sum(up_times)/len(up_times))
    avg_dn = TEST_SIZE_MB / (sum(dn_times)/len(dn_times))
    return avg_up, avg_dn, up_times, dn_times


# ═══════════════════════════════════════════════════════════════════════════════
# EXPERIMENT A — Throughput vs Latency
# ═══════════════════════════════════════════════════════════════════════════════
def experiment_A():
    print("\n" + "="*60)
    print("  EXPERIMENT A — Throughput vs Latency")
    print(f"  Interface: {IFACE}  |  File: {TEST_SIZE_MB}MB  |  10 iters/point")
    print("="*60)

    latencies = [0, 10, 20, 30, 50, 80, 100, 150, 200]  # ms
    results = []

    for delay in latencies:
        print(f"\n  Latency: {delay}ms")
        tc_set_latency(delay)
        time.sleep(1)

        avg_up, avg_dn, up_times, dn_times = run_upload_download(iterations=10)
        print(f"  → Upload mean: {avg_up:.2f} MB/s  |  Download mean: {avg_dn:.2f} MB/s")

        results.append(dict(
            latency_ms=delay,
            upload_mbps=round(avg_up, 3),
            download_mbps=round(avg_dn, 3),
            upload_times=[round(t,4) for t in up_times],
            download_times=[round(t,4) for t in dn_times],
        ))

        tc_reset()
        time.sleep(2)

    out = os.path.join(RESULTS, 'phase2_A_latency.json')
    with open(out, 'w') as f: json.dump(results, f, indent=2)
    print(f"\n  Results saved: {out}")
    return results


# ═══════════════════════════════════════════════════════════════════════════════
# EXPERIMENT B — Throughput vs Packet Loss
# ═══════════════════════════════════════════════════════════════════════════════
def experiment_B():
    print("\n" + "="*60)
    print("  EXPERIMENT B — Throughput vs Packet Loss")
    print(f"  Interface: {IFACE}  |  File: {TEST_SIZE_MB}MB  |  10 iters/point")
    print("  Fixed latency: 50ms")
    print("="*60)

    loss_rates = [0, 0.1, 0.5, 1.0, 2.0, 3.0, 5.0]  # %
    results = []

    for loss in loss_rates:
        print(f"\n  Packet loss: {loss}%  (+ 50ms base latency)")
        tc_set_loss(delay_ms=50, loss_pct=loss)
        time.sleep(1)

        avg_up, avg_dn, up_times, dn_times = run_upload_download(iterations=10)
        print(f"  → Upload mean: {avg_up:.2f} MB/s  |  Download mean: {avg_dn:.2f} MB/s")

        results.append(dict(
            loss_pct=loss,
            upload_mbps=round(avg_up, 3),
            download_mbps=round(avg_dn, 3),
            upload_times=[round(t,4) for t in up_times],
            download_times=[round(t,4) for t in dn_times],
        ))

        tc_reset()
        time.sleep(2)

    out = os.path.join(RESULTS, 'phase2_B_packet_loss.json')
    with open(out, 'w') as f: json.dump(results, f, indent=2)
    print(f"\n  Results saved: {out}")
    return results


# ═══════════════════════════════════════════════════════════════════════════════
# EXPERIMENT C — Throughput vs Bandwidth Cap
# ═══════════════════════════════════════════════════════════════════════════════
def experiment_C():
    print("\n" + "="*60)
    print("  EXPERIMENT C — Throughput vs Bandwidth Cap")
    print(f"  Interface: {IFACE}  |  File: {TEST_SIZE_MB}MB  |  10 iters/point")
    print("="*60)

    bandwidths = [1000, 500, 200, 100, 50, 25, 10]  # Mbits/sec
    results = []

    for bw in bandwidths:
        print(f"\n  Bandwidth cap: {bw} Mbit/s  ({bw/8:.1f} MB/s theoretical)")
        tc_set_bandwidth(bw)
        time.sleep(1)

        avg_up, avg_dn, up_times, dn_times = run_upload_download(iterations=10)
        print(f"  → Upload mean: {avg_up:.2f} MB/s  |  Download mean: {avg_dn:.2f} MB/s")

        results.append(dict(
            bandwidth_mbit=bw,
            theoretical_mbps=round(bw/8, 2),
            upload_mbps=round(avg_up, 3),
            download_mbps=round(avg_dn, 3),
            upload_efficiency_pct=round(avg_up/(bw/8)*100, 1),
            upload_times=[round(t,4) for t in up_times],
            download_times=[round(t,4) for t in dn_times],
        ))

        tc_reset()
        time.sleep(2)

    out = os.path.join(RESULTS, 'phase2_C_bandwidth.json')
    with open(out, 'w') as f: json.dump(results, f, indent=2)
    print(f"\n  Results saved: {out}")
    return results


if __name__ == '__main__':
    if os.geteuid() != 0:
        print("ERROR: tc commands require sudo. Run: sudo python3 phase2_tc_tests.py")
        sys.exit(1)

    make_test_file()

    import argparse
    p = argparse.ArgumentParser()
    p.add_argument('--exp', choices=['A','B','C','all'], default='all')
    args = p.parse_args()

    try:
        if args.exp in ('A','all'): experiment_A()
        if args.exp in ('B','all'): experiment_B()
        if args.exp in ('C','all'): experiment_C()
    finally:
        tc_reset()
        print("\n  tc rules cleared.")
