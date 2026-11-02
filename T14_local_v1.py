#!/usr/bin/env python3
"""
T14 local v1 — Diagnostic Throughput Proof
Four progressive stages, all applying the FULL NSS-EC pipeline
(RS encode → AES-256-GCM per shard → Shamir SSS master key →
parallel upload to 3 CSPs), varying only the boto3 config and TCP tuning.

Stage S1  iperf3 raw bandwidth baseline
          Measures raw link capacity to MinIO host before and after tc shaping.

Stage S2  Full NSS-EC — default boto3 (no TCP tuning, 8-MB multipart)
          Baseline: reproduces the T10 v4 throughput problem.
          All 3 CSPs upload in parallel. Per-CSP throughput measured
          against each CSP's actual bytes sent.

Stage S3  Full NSS-EC — TCP-tuned (64-MB sysctl buffers, 32-MB multipart,
          sequential intra-CSP shard uploads)
          Shows improvement from TCP + multipart tuning alone.

Stage S4  Full NSS-EC v5 — TCP-tuned + parallel intra-CSP shard uploads
          All T10 v5 optimisations applied. Shows improvement from
          parallelising the 3 shards within each CSP.

NSS-EC pipeline (identical across S2/S3/S4):
  1. RS encode plaintext → 9 shards (k=6, m=3, n=9; any 6 reconstruct)
  2. AES-256-GCM encrypt each shard with HKDF-SHA256 derived key
  3. Shamir SSS split 32-byte master key (k=2, n=3 over GF(M521))
     — share i stored ONLY at CSP i (below k=2 threshold per CSP)
  4. SHARD_LAYOUT: Japan [0,1,6]  APAC [2,3,7]  US [4,5,8]
  5. Upload to all 3 CSPs in parallel (inter-CSP ThreadPoolExecutor)

Results: results/T14_local_v1_results.json
"""

import io, os, sys, time, json, math, secrets, struct, shutil, subprocess
import threading, pathlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from statistics import mean, stdev

# ── dependency check ──────────────────────────────────────────────────────────
for pkg, pip_name in [('boto3', 'boto3'), ('cryptography', 'cryptography')]:
    try:
        __import__(pkg)
    except ImportError:
        subprocess.run([sys.executable, '-m', 'pip', 'install', pip_name,
                        '--quiet', '--break-system-packages'], check=True)
try:
    import zfec
except ImportError:
    subprocess.run([sys.executable, '-m', 'pip', 'install', 'zfec',
                    '--quiet', '--break-system-packages'], check=True)
    import zfec

import boto3
from boto3.s3.transfer import TransferConfig
from botocore.config import Config as BotoConfig
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes as crypto_hashes

# ══════════════════════════════════════════════════════════════════════════════
# Configuration
# ══════════════════════════════════════════════════════════════════════════════
SERVER      = "133.16.241.50"
FILE_SIZES  = [100, 500, 1000]   # MB
REPS        = 5                  # repetitions per (stage, csp, file_size) cell

NET = {
    'Japan': {'delay_ms':   2, 'jitter_ms':  0.5, 'rate_mbit': 1000},
    'APAC':  {'delay_ms':  80, 'jitter_ms':  5.0, 'rate_mbit':  100},
    'US':    {'delay_ms': 180, 'jitter_ms': 10.0, 'rate_mbit':   50},
}

CLOUDS = {
    'Japan': {'endpoint': f'http://{SERVER}:9000', 'port': 9000,
              'access_key': 'minioadmin-aws',   'secret_key': 'NestedSSS_AWS_2025!',
              'bucket': 'truenas-s3-01'},
    'APAC':  {'endpoint': f'http://{SERVER}:9010', 'port': 9010,
              'access_key': 'minioadmin-gcp',   'secret_key': 'NestedSSS_GCP_2025!',
              'bucket': 'truenas-s3-02'},
    'US':    {'endpoint': f'http://{SERVER}:9020', 'port': 9020,
              'access_key': 'minioadmin-azure', 'secret_key': 'NestedSSS_Azure_2025!',
              'bucket': 'truenas-s3-03'},
}
CSP_NAMES = list(CLOUDS.keys())

_PROJ_DIR    = pathlib.Path(__file__).parent
_RESULTS_DIR = _PROJ_DIR / 'results'
_RESULTS_DIR.mkdir(exist_ok=True)
RESULT_FILE  = _RESULTS_DIR / 'T14_local_v1_results.json'

# RS params (same as T10 v5)
RS_K = 6; RS_M = 3; RS_N = 9
P    = 2**521 - 1   # M521

SHARD_LAYOUT = {
    'Japan': {'data': [0, 1], 'parity': [6]},
    'APAC':  {'data': [2, 3], 'parity': [7]},
    'US':    {'data': [4, 5], 'parity': [8]},
}

# boto3 transfer configs for comparison
CFG_DEFAULT = TransferConfig(
    multipart_threshold = 8 * 1024 * 1024,    # boto3 default 8 MB
    multipart_chunksize = 8 * 1024 * 1024,
    max_concurrency     = 10,
    use_threads         = True,
)
CFG_TUNED = TransferConfig(
    multipart_threshold = 32 * 1024 * 1024,   # T10 v5 tuned 32 MB
    multipart_chunksize = 32 * 1024 * 1024,
    max_concurrency     = 8,
    use_threads         = True,
)

# ══════════════════════════════════════════════════════════════════════════════
# Helpers
# ══════════════════════════════════════════════════════════════════════════════
def _run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)

def throughput_mbps(nbytes: int, elapsed_s: float) -> float:
    return 0.0 if elapsed_s <= 0 else (nbytes / 1e6) / elapsed_s

def utilisation_pct(mbps: float, rate_mbit: float) -> float:
    cap_mbps = rate_mbit / 8.0
    return min(100.0, mbps / cap_mbps * 100.0)

def stats(values: list[float]) -> dict:
    if not values:
        return {}
    return {
        'mean':   round(mean(values), 3),
        'min':    round(min(values),  3),
        'max':    round(max(values),  3),
        'stdev':  round(stdev(values) if len(values) > 1 else 0, 3),
        'n':      len(values),
    }

def make_client(csp_name: str, read_timeout: int = 600):
    cfg = CLOUDS[csp_name]
    return boto3.client(
        's3',
        endpoint_url          = cfg['endpoint'],
        aws_access_key_id     = cfg['access_key'],
        aws_secret_access_key = cfg['secret_key'],
        config=BotoConfig(
            retries         = {'max_attempts': 1, 'mode': 'standard'},
            connect_timeout = 10,
            read_timeout    = read_timeout,
        ),
        region_name='us-east-1',
    )

def ensure_bucket(client, bucket: str):
    try:
        client.head_bucket(Bucket=bucket)
    except Exception:
        try:
            client.create_bucket(Bucket=bucket)
        except Exception:
            pass

def delete_object(client, bucket, key):
    try:
        client.delete_object(Bucket=bucket, Key=key)
    except Exception:
        pass

# ══════════════════════════════════════════════════════════════════════════════
# TCP tuning
# ══════════════════════════════════════════════════════════════════════════════
_DEFAULT_TCP_STATE = {}

def read_sysctl(key: str) -> str:
    r = _run(['sysctl', '-n', key])
    return r.stdout.strip() if r.returncode == 0 else ''

def apply_tcp_tuning() -> bool:
    if os.geteuid() != 0:
        print('[tcp] Not root — skipping sysctl tuning')
        return False
    settings = {
        'net.core.rmem_max':           '67108864',
        'net.core.wmem_max':           '67108864',
        'net.ipv4.tcp_rmem':           '4096 87380 67108864',
        'net.ipv4.tcp_wmem':           '4096 65536 67108864',
        'net.ipv4.tcp_window_scaling': '1',
    }
    for key, val in settings.items():
        _DEFAULT_TCP_STATE[key] = read_sysctl(key)
        _run(['sysctl', '-w', f'{key}={val}'])
    print('[tcp] 64-MB buffer tuning applied')
    return True

def restore_tcp_defaults():
    for key, val in _DEFAULT_TCP_STATE.items():
        if val:
            _run(['sysctl', '-w', f'{key}={val}'])
    if _DEFAULT_TCP_STATE:
        print('[tcp] Default TCP settings restored')

# ══════════════════════════════════════════════════════════════════════════════
# tc network shaping (same as T10 v5)
# ══════════════════════════════════════════════════════════════════════════════
_TC_ACTIVE = False

def _detect_iface():
    r = _run(['ip', 'route', 'get', SERVER])
    words = r.stdout.split()
    for i, w in enumerate(words):
        if w == 'dev' and i + 1 < len(words):
            return words[i + 1]
    return 'lo'

def setup_tc():
    global _TC_ACTIVE
    if os.geteuid() != 0 or _run(['which', 'tc']).returncode != 0:
        return False
    iface = _detect_iface()
    _run(['tc', 'qdisc', 'del', 'dev', iface, 'root'])
    for port in [9000, 9010, 9020]:
        for d in ['dport', 'sport']:
            _run(['iptables', '-t', 'mangle', '-D', 'OUTPUT', '-p', 'tcp',
                  f'--{d}', str(port), '-j', 'MARK', '--set-mark', str(port)])
    _run(['tc', 'qdisc', 'add', 'dev', iface, 'root', 'handle', '1:', 'htb', 'default', '99'])
    _run(['tc', 'class', 'add', 'dev', iface, 'parent', '1:', 'classid', '1:99', 'htb', 'rate', '10gbit'])
    profile_map = {9000: ('Japan','1:10','10:'), 9010: ('APAC','1:20','20:'), 9020: ('US','1:30','30:')}
    for port, (csp, cid, hdl) in profile_map.items():
        p = NET[csp]
        _run(['tc', 'class', 'add', 'dev', iface, 'parent', '1:', 'classid', cid,
              'htb', 'rate', f"{p['rate_mbit']}mbit", 'burst', '256k'])
        _run(['tc', 'qdisc', 'add', 'dev', iface, 'parent', cid, 'handle', hdl,
              'netem', 'delay', f"{p['delay_ms']}ms", f"{p['jitter_ms']}ms", 'distribution', 'normal'])
        _run(['iptables', '-t', 'mangle', '-A', 'OUTPUT', '-p', 'tcp',
              '--dport', str(port), '-j', 'MARK', '--set-mark', str(port)])
        _run(['iptables', '-t', 'mangle', '-A', 'OUTPUT', '-p', 'tcp',
              '--sport', str(port), '-j', 'MARK', '--set-mark', str(port)])
        _run(['tc', 'filter', 'add', 'dev', iface, 'parent', '1:', 'handle', str(port), 'fw', 'classid', cid])
    _TC_ACTIVE = True
    print(f'[tc] netem+htb active on {iface}')
    return True

def teardown_tc():
    if not _TC_ACTIVE:
        return
    iface = _detect_iface()
    _run(['tc', 'qdisc', 'del', 'dev', iface, 'root'])
    for port in [9000, 9010, 9020]:
        for d in ['dport', 'sport']:
            _run(['iptables', '-t', 'mangle', '-D', 'OUTPUT', '-p', 'tcp',
                  f'--{d}', str(port), '-j', 'MARK', '--set-mark', str(port)])
    print('[tc] rules removed')

# ══════════════════════════════════════════════════════════════════════════════
# NSS-EC helpers (minimal subset needed for S4)
# ══════════════════════════════════════════════════════════════════════════════
_HDR = 12

def rs_encode(data: bytes) -> list[bytes]:
    enc  = zfec.Encoder(RS_K, RS_N)
    pad  = (RS_K - len(data) % RS_K) % RS_K
    blob = data + b'\x00' * pad
    csz  = len(blob) // RS_K
    chunks = [blob[i * csz:(i + 1) * csz] for i in range(RS_K)]
    header = struct.pack('>QI', len(data), pad)
    return [header + s for s in enc.encode(chunks)]

def derive_key(master_key: bytes, idx: int) -> bytes:
    hkdf = HKDF(algorithm=crypto_hashes.SHA256(), length=32, salt=None,
                info=f'nss-shard-{idx}'.encode())
    return hkdf.derive(master_key)

def aes_encrypt(key: bytes, pt: bytes) -> bytes:
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key).encrypt(nonce, pt, None)

def shamir_split(secret: bytes) -> list[tuple[int, int]]:
    s  = int.from_bytes(secret, 'big') % P
    a1 = secrets.randbelow(P)
    return [(i, (s + a1 * i) % P) for i in range(1, 4)]

# ══════════════════════════════════════════════════════════════════════════════
# Stage S1 — iperf3 baseline (raw link speed)
# ══════════════════════════════════════════════════════════════════════════════
def stage_s1_iperf3() -> dict:
    """
    Run iperf3 to MinIO host to measure raw available bandwidth.
    MinIO host must have iperf3 server running: iperf3 -s
    If iperf3 is not available or server not running, record as 'unavailable'.
    """
    print('\n[S1] iperf3 bandwidth baseline')
    results = {}

    if shutil.which('iperf3') is None:
        print('[S1] iperf3 not found — skipping (install with: apt/yum install iperf3)')
        return {'status': 'unavailable', 'reason': 'iperf3 not installed'}

    # Test without tc (raw link speed)
    for label, duration in [('no_tc_5s', 5), ('no_tc_10s', 10)]:
        r = _run(['iperf3', '-c', SERVER, '-t', str(duration), '-J'], timeout=duration + 10)
        if r.returncode == 0:
            try:
                data = json.loads(r.stdout)
                bps  = data['end']['sum_received']['bits_per_second']
                mbps = bps / 1e6
                results[label] = {'mbps': round(mbps, 2), 'mbit': round(mbps * 8, 2)}
                print(f'  {label}: {mbps:.1f} MB/s ({mbps*8:.1f} Mbit/s)')
            except Exception as e:
                results[label] = {'error': str(e)}
        else:
            results[label] = {'error': r.stderr.strip() or 'iperf3 failed (server not running?)'}
            print(f'  {label}: FAILED — {results[label]["error"][:80]}')

    return results

# ══════════════════════════════════════════════════════════════════════════════
# Stage S2 — Raw boto3 upload with default TCP buffers
# ══════════════════════════════════════════════════════════════════════════════
def _nss_upload(plaintext: bytes, tag: str, transfer_cfg: TransferConfig,
                parallel_intra_csp: bool) -> dict:
    """
    Full NSS-EC upload pipeline — identical research stack for S2, S3, S4.

    1. RS encode → 9 shards  (k=6 data, m=3 parity, n=9 total)
    2. AES-256-GCM encrypt each shard with HKDF-SHA256 derived key
    3. Shamir SSS split 32-byte master key (k=2, n=3 over GF(M521))
       share i stored ONLY at CSP i  (1 share per CSP < k=2 threshold)
    4. Upload to all 3 CSPs in parallel (inter-CSP ThreadPoolExecutor)
       parallel_intra_csp=True  → 3 shards within each CSP also in parallel (v5)
       parallel_intra_csp=False → 3 shards uploaded sequentially (v4 baseline)

    Returns per-CSP dict with actual bytes sent and per-CSP wall time.
    """
    # ── cryptographic preparation ───────────────────────────────────────────
    mk     = secrets.token_bytes(32)          # 256-bit master key
    shares = shamir_split(mk)                 # [(1,v1),(2,v2),(3,v3)]

    shards_raw = rs_encode(plaintext)         # 9 shards
    enc_shards = {
        i: aes_encrypt(derive_key(mk, i), s)  # AES-256-GCM per shard
        for i, s in enumerate(shards_raw)
    }

    per_csp: dict[str, dict] = {}

    def upload_csp(csp_name: str):
        cfg    = CLOUDS[csp_name]
        client = make_client(csp_name, read_timeout=600)
        bucket = cfg['bucket']
        ensure_bucket(client, bucket)
        csp_i  = CSP_NAMES.index(csp_name)
        layout = SHARD_LAYOUT[csp_name]
        shard_indices = layout['data'] + layout['parity']

        total_bytes = 0
        lock = threading.Lock()

        def put_shard(idx: int):
            blob = enc_shards[idx]
            client.upload_fileobj(
                io.BytesIO(blob), bucket, f'{tag}/shard_{idx}',
                Config=transfer_cfg,
            )
            with lock:
                nonlocal total_bytes
                total_bytes += len(blob)

        t_start = time.perf_counter()

        if parallel_intra_csp:
            # v5: upload this CSP's 3 shards concurrently
            with ThreadPoolExecutor(max_workers=3) as inner:
                futs = [inner.submit(put_shard, idx) for idx in shard_indices]
                for f in as_completed(futs):
                    f.result()
        else:
            # baseline: upload shards sequentially (one by one)
            for idx in shard_indices:
                put_shard(idx)

        # Store Shamir share i at CSP i only (security: 1 share < k=2 threshold)
        share_val = shares[csp_i][1].to_bytes(66, 'big')
        client.put_object(Bucket=bucket, Key=f'{tag}/shamir_{csp_i}',
                          Body=share_val)
        total_bytes += len(share_val)

        elapsed = time.perf_counter() - t_start

        # Cleanup
        try:
            resp = client.list_objects_v2(Bucket=bucket, Prefix=f'{tag}/')
            keys = [o['Key'] for o in resp.get('Contents', [])]
            if keys:
                client.delete_objects(Bucket=bucket,
                    Delete={'Objects': [{'Key': k} for k in keys]})
        except Exception:
            pass

        return csp_name, total_bytes, elapsed

    # ── parallel inter-CSP upload ────────────────────────────────────────────
    t_wall = time.perf_counter()
    with ThreadPoolExecutor(max_workers=3) as ex:
        futures = {ex.submit(upload_csp, c): c for c in CSP_NAMES}
        for f in as_completed(futures):
            csp, nbytes, elapsed = f.result()
            mbps = throughput_mbps(nbytes, elapsed)
            per_csp[csp] = {
                'bytes':     nbytes,
                'elapsed_s': round(elapsed, 3),
                'mbps':      round(mbps, 3),
            }

    return {'per_csp': per_csp, 'wall_s': round(time.perf_counter() - t_wall, 3)}


def _run_nss_stage(stage_label: str, file_size_mb: int, reps: int,
                   transfer_cfg: TransferConfig,
                   parallel_intra_csp: bool) -> dict:
    """
    Run `reps` repetitions of the full NSS-EC upload for a given file size,
    collect per-CSP throughput, print results and return summary dict.
    """
    print(f'\n[{stage_label}] Full NSS-EC — {file_size_mb} MB')
    mbps_lists = {c: [] for c in CSP_NAMES}

    for rep in range(reps):
        tag = f't14_{stage_label.lower()}_{file_size_mb}mb_rep{rep}'
        res = _nss_upload(
            secrets.token_bytes(file_size_mb * 1024 * 1024),
            tag, transfer_cfg, parallel_intra_csp,
        )
        per  = res['per_csp']
        wall = res['wall_s']
        print(f'  rep {rep+1}/{reps}: wall={wall:.1f}s  ' +
              '  '.join(
                  f'{c}={per[c]["mbps"]:.1f}MB/s({per[c]["bytes"]/1e6:.0f}MB)'
                  for c in CSP_NAMES))
        for c in CSP_NAMES:
            mbps_lists[c].append(per[c]['mbps'])

    results = {}
    for csp_name in CSP_NAMES:
        cap      = NET[csp_name]['rate_mbit']
        cap_mbps = cap / 8.0
        s        = stats(mbps_lists[csp_name])
        util     = utilisation_pct(s.get('mean', 0), cap)
        n_shards = (len(SHARD_LAYOUT[csp_name]['data'])
                    + len(SHARD_LAYOUT[csp_name]['parity']))
        payload_pct = round(n_shards / RS_N * 100, 1)
        results[csp_name] = {
            'mbps': s, 'cap_mbit': cap,
            'avg_util_pct':       round(util, 1),
            'csp_payload_pct':    payload_pct,
            'parallel_intra_csp': parallel_intra_csp,
        }
        print(f'  {csp_name} AVG: {s.get("mean",0):.2f} MB/s  '
              f'utilisation={util:.1f}%  '
              f'(payload={payload_pct:.0f}% of file  cap={cap_mbps:.0f} MB/s)')
    return results


def stage_s2_raw_boto3(file_size_mb: int, reps: int) -> dict:
    """
    Full NSS-EC with DEFAULT boto3 TransferConfig (8 MB multipart, no TCP tuning).
    Baseline — reproduces T10 v4 throughput problem.
    All 3 CSPs upload in parallel; shards within each CSP are sequential.
    """
    return _run_nss_stage('S2', file_size_mb, reps, CFG_DEFAULT,
                          parallel_intra_csp=False)


def stage_s3_tuned_boto3(file_size_mb: int, reps: int, tcp_tuned: bool) -> dict:
    """
    Full NSS-EC with TCP-tuned 64-MB sysctl buffers + 32-MB multipart.
    Shards within each CSP still sequential — isolates TCP+multipart gain.
    """
    label = 'S3' if tcp_tuned else 'S3(no-tcp)'
    return _run_nss_stage(label, file_size_mb, reps, CFG_TUNED,
                          parallel_intra_csp=False)

# ══════════════════════════════════════════════════════════════════════════════
# Stage S4 — Full NSS-EC v5: TCP-tuned + parallel intra-CSP shard uploads
# ══════════════════════════════════════════════════════════════════════════════
def stage_s4_full_nss(file_size_mb: int, reps: int) -> dict:
    """
    Full NSS-EC v5: all T10 v5 optimisations applied.
    TCP-tuned (64-MB buffers) + 32-MB multipart + parallel intra-CSP shards.
    """
    return _run_nss_stage('S4', file_size_mb, reps, CFG_TUNED,
                          parallel_intra_csp=True)

# ══════════════════════════════════════════════════════════════════════════════
# Comparison summary
# ══════════════════════════════════════════════════════════════════════════════
def print_comparison(all_results: dict):
    print('\n' + '=' * 80)
    print('T14 COMPARISON SUMMARY')
    print('=' * 80)
    print(f'{"Stage":<12}  {"CSP":<8}  {"File":>6}  {"MB/s":>7}  {"Util%":>6}  {"Cap":>5}')
    print('-' * 80)
    for sz in FILE_SIZES:
        k = f'{sz}mb'
        for stage in ['s2', 's3', 's4']:
            if stage not in all_results.get(k, {}):
                continue
            for csp_name in CSP_NAMES:
                cell  = all_results[k][stage].get(csp_name, {})
                mbps  = cell.get('mbps', {}).get('mean', 0)
                util  = cell.get('avg_util_pct', 0)
                cap   = cell.get('cap_mbit', NET[csp_name]['rate_mbit'])
                label = {'s2': 'S2 Default', 's3': 'S3 Tuned', 's4': 'S4 NSS-EC'}[stage]
                print(f'{label:<12}  {csp_name:<8}  {sz:>4} MB  {mbps:>7.2f}  {util:>5.1f}%  {cap:>3} Mb')
        print()

    # Improvement ratio S2 → S3 per CSP
    print('Throughput improvement S2 → S3 (TCP tuning effect):')
    for csp_name in CSP_NAMES:
        s2_vals = []
        s3_vals = []
        for sz in FILE_SIZES:
            k  = f'{sz}mb'
            r2 = all_results.get(k, {}).get('s2', {}).get(csp_name, {})
            r3 = all_results.get(k, {}).get('s3', {}).get(csp_name, {})
            if r2.get('mbps', {}).get('mean') and r3.get('mbps', {}).get('mean'):
                s2_vals.append(r2['mbps']['mean'])
                s3_vals.append(r3['mbps']['mean'])
        if s2_vals and s3_vals:
            ratio = mean(s3_vals) / mean(s2_vals)
            print(f'  {csp_name:<8}: {mean(s2_vals):.2f} → {mean(s3_vals):.2f} MB/s  ({ratio:.1f}x improvement)')

# ══════════════════════════════════════════════════════════════════════════════
# Main
# ══════════════════════════════════════════════════════════════════════════════
def main():
    print('=' * 76)
    print('T14 local v1 — Diagnostic Throughput Proof')
    print('=' * 76)
    print(f'File sizes : {FILE_SIZES} MB')
    print(f'Reps/cell  : {REPS}')
    print(f'Server     : {SERVER}')
    print(f'Results    : {RESULT_FILE}')
    print()

    all_results: dict = {}

    import atexit
    atexit.register(teardown_tc)
    atexit.register(restore_tcp_defaults)

    try:
        # Stage S1: iperf3 baseline (run before tc is applied)
        print('\n══ Stage S1: iperf3 raw bandwidth baseline ══')
        s1 = stage_s1_iperf3()
        all_results['s1_no_tc'] = s1

        # Apply tc network shaping
        if setup_tc():
            print('[network] tc netem+htb bandwidth caps active')
        else:
            print('[network] tc not available — throughput not capped (run as root for accurate test)')

        # S1 again with tc (if iperf3 available)
        if shutil.which('iperf3') and s1.get('status') != 'unavailable':
            print('\n[S1] iperf3 with tc bandwidth caps:')
            s1_tc = stage_s1_iperf3()
            all_results['s1_with_tc'] = s1_tc

        for sz in FILE_SIZES:
            k = f'{sz}mb'
            all_results[k] = {}
            print(f'\n══════════════════════ File size: {sz} MB ══════════════════════')

            # Stage S2: default TCP buffers
            print('\n══ Stage S2: raw boto3 (default 128-KB TCP buffers) ══')
            all_results[k]['s2'] = stage_s2_raw_boto3(sz, REPS)
            RESULT_FILE.write_text(json.dumps(all_results, indent=2))

            # Stage S3: apply TCP tuning, then measure
            print('\n══ Stage S3: TCP-tuned boto3 (64-MB buffers + 32-MB multipart) ══')
            tcp_ok = apply_tcp_tuning()
            all_results[k]['s3'] = stage_s3_tuned_boto3(sz, REPS, tcp_ok)
            RESULT_FILE.write_text(json.dumps(all_results, indent=2))

            # Stage S4: full NSS-EC v5 (TCP tuning remains active from S3)
            print('\n══ Stage S4: full NSS-EC v5 (RS + AES + Shamir + tuned) ══')
            all_results[k]['s4'] = stage_s4_full_nss(sz, REPS)
            RESULT_FILE.write_text(json.dumps(all_results, indent=2))

        print_comparison(all_results)

    except KeyboardInterrupt:
        print('\n[interrupted] Saving partial results...')
        RESULT_FILE.write_text(json.dumps(all_results, indent=2))

    finally:
        teardown_tc()
        restore_tcp_defaults()

    print(f'\nFull results: {RESULT_FILE}')

if __name__ == '__main__':
    main()
