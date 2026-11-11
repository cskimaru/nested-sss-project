#!/usr/bin/env python3
"""
NSS Diagnostic Test - Confirm Upload Variance Root Cause
Run: sudo python3 diagnostic_test.py
(sudo needed for tcpdump and NIC stats)
"""

import sys, os, time, subprocess, json
sys.path.insert(0, 'src')
from core.nested_sss import NestedSecretSharing

RESULTS_DIR = 'results'
os.makedirs(RESULTS_DIR, exist_ok=True)

print("\n" + "="*70)
print("  NSS DIAGNOSTIC TEST — Upload Variance Root Cause Analysis")
print("  Testing 1000MB uploads (5 iterations) with network monitoring")
print("="*70 + "\n")

# Check if running as sudo
if os.geteuid() != 0:
    print("ERROR: This script needs sudo for tcpdump and NIC monitoring")
    print("Run: sudo python3 diagnostic_test.py")
    sys.exit(1)

# ══════════════════════════════════════════════════════════════════════════════
# STEP 1: Capture NIC stats BEFORE test
# ══════════════════════════════════════════════════════════════════════════════
print("\n[STEP 1] Capturing NIC statistics BEFORE test...")
nic_before = subprocess.run(['ip', '-s', 'link', 'show', 'eno1'], 
                            capture_output=True, text=True)
with open(f'{RESULTS_DIR}/nic_stats_before.txt', 'w') as f:
    f.write(nic_before.stdout)
print(f"  ✓ Saved: {RESULTS_DIR}/nic_stats_before.txt")

# Check RX buffer size
ethtool_g = subprocess.run(['ethtool', '-g', 'eno1'], 
                           capture_output=True, text=True)
with open(f'{RESULTS_DIR}/ethtool_buffer_size.txt', 'w') as f:
    f.write(ethtool_g.stdout)
print(f"  ✓ Saved: {RESULTS_DIR}/ethtool_buffer_size.txt")

# ══════════════════════════════════════════════════════════════════════════════
# STEP 2: Start tcpdump in background
# ══════════════════════════════════════════════════════════════════════════════
print("\n[STEP 2] Starting tcpdump packet capture...")
timestamp = time.strftime("%Y%m%d_%H%M%S")
pcap_file = f'{RESULTS_DIR}/tcpdump_{timestamp}.pcap'
tcpdump_proc = subprocess.Popen([
    'tcpdump', '-i', 'eno1', '-w', pcap_file, 
    'host', '133.16.241.50', '-s', '0'
], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
time.sleep(2)  # Let tcpdump initialize
print(f"  ✓ tcpdump capturing to: {pcap_file}")

# ══════════════════════════════════════════════════════════════════════════════
# STEP 3: Run controlled upload test (5x 1000MB parallel)
# ══════════════════════════════════════════════════════════════════════════════
print("\n[STEP 3] Running 5 × 1000MB parallel uploads...")
print("  (This will show variance clearly if problem exists)\n")

nss = NestedSecretSharing()
testfile = '/tmp/diagnostic_1000mb.bin'

# Create test file
print("  Creating 1000MB test file...")
with open(testfile, 'wb') as f:
    f.write(os.urandom(1000 * 1024 * 1024))
print("  ✓ Test file ready\n")

results = []
for i in range(5):
    print(f"  Iteration {i+1}/5...")
    
    # Upload
    t0 = time.perf_counter()
    nss.upload(testfile, mode='parallel')
    up_sec = time.perf_counter() - t0
    up_mbps = 1000 / up_sec
    
    # Download
    dl_path = f'/tmp/diagnostic_dl_{i}.bin'
    t0 = time.perf_counter()
    nss.download(os.path.basename(testfile), dl_path, mode='parallel')
    dn_sec = time.perf_counter() - t0
    dn_mbps = 1000 / dn_sec
    
    result = {
        'iteration': i+1,
        'upload_sec': round(up_sec, 4),
        'upload_mbps': round(up_mbps, 2),
        'download_sec': round(dn_sec, 4),
        'download_mbps': round(dn_mbps, 2),
    }
    results.append(result)
    
    status = "SLOW ❌" if up_mbps < 30 else "NORMAL ✓"
    print(f"    Upload:   {up_mbps:5.1f} MB/s  ({up_sec:.2f}s)  {status}")
    print(f"    Download: {dn_mbps:5.1f} MB/s  ({dn_sec:.2f}s)")
    if i < 4:
        print("  ⏳ ZFS cooldown 90s...", end="", flush=True)
        for _ in range(20): time.sleep(1); print(".", end="", flush=True)
        print(" done\n")
    
    os.remove(dl_path)
    time.sleep(1)  # Brief pause between iterations

print("\n  All iterations complete.")

# Cleanup
os.remove(testfile)

# ══════════════════════════════════════════════════════════════════════════════
# STEP 4: Stop tcpdump
# ══════════════════════════════════════════════════════════════════════════════
print("\n[STEP 4] Stopping tcpdump...")
tcpdump_proc.terminate()
tcpdump_proc.wait()
print(f"  ✓ Packet capture saved: {pcap_file}")

# ══════════════════════════════════════════════════════════════════════════════
# STEP 5: Capture NIC stats AFTER test
# ══════════════════════════════════════════════════════════════════════════════
print("\n[STEP 5] Capturing NIC statistics AFTER test...")
nic_after = subprocess.run(['ip', '-s', 'link', 'show', 'eno1'], 
                           capture_output=True, text=True)
with open(f'{RESULTS_DIR}/nic_stats_after.txt', 'w') as f:
    f.write(nic_after.stdout)
print(f"  ✓ Saved: {RESULTS_DIR}/nic_stats_after.txt")

# ══════════════════════════════════════════════════════════════════════════════
# STEP 6: Analyze tcpdump for TCP issues
# ══════════════════════════════════════════════════════════════════════════════
print("\n[STEP 6] Analyzing packet capture for TCP issues...")

# TCP retransmissions
retrans = subprocess.run(['tcpdump', '-r', pcap_file, '-n', 
                         'tcp[13] & 2 != 0'], 
                        capture_output=True, text=True)
retrans_count = len(retrans.stdout.strip().split('\n')) if retrans.stdout.strip() else 0

# TCP resets
resets = subprocess.run(['tcpdump', '-r', pcap_file, '-n',
                        'tcp[tcpflags] & tcp-rst != 0'],
                       capture_output=True, text=True)
reset_count = len(resets.stdout.strip().split('\n')) if resets.stdout.strip() else 0

# Total packets
total_pkts = subprocess.run(['tcpdump', '-r', pcap_file, '-n'],
                            capture_output=True, text=True)
total_count = len(total_pkts.stdout.strip().split('\n')) if total_pkts.stdout.strip() else 0

print(f"  Total packets:        {total_count}")
print(f"  TCP retransmissions:  {retrans_count}")
print(f"  TCP resets:           {reset_count}")

tcp_analysis = {
    'total_packets': total_count,
    'retransmissions': retrans_count,
    'resets': reset_count,
    'retrans_rate_pct': round((retrans_count/total_count*100), 2) if total_count > 0 else 0
}

# ══════════════════════════════════════════════════════════════════════════════
# STEP 7: Calculate variance and save report
# ══════════════════════════════════════════════════════════════════════════════
print("\n[STEP 7] Generating diagnostic report...\n")

up_speeds = [r['upload_mbps'] for r in results]
dn_speeds = [r['download_mbps'] for r in results]

up_mean = sum(up_speeds) / len(up_speeds)
up_min = min(up_speeds)
up_max = max(up_speeds)
up_range = up_max - up_min

dn_mean = sum(dn_speeds) / len(dn_speeds)
dn_min = min(dn_speeds)
dn_max = max(dn_speeds)

print("="*70)
print("  DIAGNOSTIC SUMMARY")
print("="*70)
print(f"\nUPLOAD PERFORMANCE (1000MB × 5 iterations):")
print(f"  Mean:  {up_mean:.1f} MB/s")
print(f"  Min:   {up_min:.1f} MB/s")
print(f"  Max:   {up_max:.1f} MB/s")
print(f"  Range: {up_range:.1f} MB/s  ({'HIGH VARIANCE ❌' if up_range > 30 else 'Low variance ✓'})")

print(f"\nDOWNLOAD PERFORMANCE:")
print(f"  Mean:  {dn_mean:.1f} MB/s")
print(f"  Range: {dn_max - dn_min:.1f} MB/s")

print(f"\nNETWORK ANALYSIS:")
print(f"  TCP Retransmissions: {retrans_count} ({tcp_analysis['retrans_rate_pct']}%)")
print(f"  TCP Resets:          {reset_count}")

if tcp_analysis['retrans_rate_pct'] > 1.0:
    print(f"  ⚠️  HIGH retransmission rate — network layer dropping packets")
elif retrans_count > 100:
    print(f"  ⚠️  Significant retransmissions detected")
else:
    print(f"  ✓  Retransmission rate normal")

print(f"\nNIC BUFFER STATUS:")
print(f"  Check {RESULTS_DIR}/ethtool_buffer_size.txt for current RX/TX buffer")
print(f"  Compare {RESULTS_DIR}/nic_stats_before.txt vs nic_stats_after.txt for drops")

print(f"\nDIAGNOSIS:")
if up_range > 30:
    print(f"  ❌ CONFIRMED: High upload variance ({up_range:.1f} MB/s range)")
    print(f"     Likely causes:")
    if tcp_analysis['retrans_rate_pct'] > 1.0:
        print(f"       • Network packet loss ({tcp_analysis['retrans_rate_pct']}% retrans rate)")
    print(f"       • MinIO server saturation during multipart uploads")
    print(f"       • ZFS I/O contention (all 3 clouds on same disk)")
    print(f"       • NIC RX buffer overflow")
    print(f"\n  RECOMMENDED FIXES:")
    print(f"       1. Increase NIC RX buffer (ethtool -G eno1 rx 4096)")
    print(f"       2. Tune MinIO connection limits")
    print(f"       3. Add connection pooling to Python client")
else:
    print(f"  ✓ Upload variance is acceptable ({up_range:.1f} MB/s range)")

print("\n" + "="*70)

# Save full report
report = {
    'test_timestamp': timestamp,
    'iterations': results,
    'upload_stats': {
        'mean_mbps': round(up_mean, 2),
        'min_mbps': round(up_min, 2),
        'max_mbps': round(up_max, 2),
        'range_mbps': round(up_range, 2),
    },
    'download_stats': {
        'mean_mbps': round(dn_mean, 2),
        'min_mbps': round(dn_min, 2),
        'max_mbps': round(dn_max, 2),
    },
    'tcp_analysis': tcp_analysis,
    'files_created': {
        'pcap': pcap_file,
        'nic_before': f'{RESULTS_DIR}/nic_stats_before.txt',
        'nic_after': f'{RESULTS_DIR}/nic_stats_after.txt',
        'buffer_info': f'{RESULTS_DIR}/ethtool_buffer_size.txt',
    }
}

report_file = f'{RESULTS_DIR}/diagnostic_report_{timestamp}.json'
with open(report_file, 'w') as f:
    json.dump(report, f, indent=2)

print(f"\n✓ Full report saved: {report_file}")
print(f"✓ All diagnostic files in: {RESULTS_DIR}/")
print("\n")
