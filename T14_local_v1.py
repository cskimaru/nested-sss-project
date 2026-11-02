#!/usr/bin/env python3
"""
T14 local v1 — Diagnostic Throughput Proof
Four progressive stages prove that TCP buffer tuning (not hardware limits or
the NSS-EC stack) accounts for the throughput improvement from T10 v4 → v5.

Stage S1  Raw TCP baseline via iperf3
          Direct iperf3 measurement of available bandwidth to MinIO host.
          No tc shaping: shows raw link capacity before any restrictions.
          Then WITH tc shaping: confirms bandwidth caps are applied.

Stage S2  Raw boto3 upload (default TCP buffers, single-PUT, no tc tuning)
          Measures boto3 S3 put_object speed with Linux default 128-KB windows.
          Reproduces the T10 v4 throughput problem baseline.

Stage S3  TCP-tuned boto3 upload (sysctl 64-MB buffers, TransferConfig multipart)
          Same boto3 upload but with TCP buffer sysctl applied.
          Expected: significant improvement vs S2 on high-BDP links (APAC, US).

Stage S4  Full NSS-EC v5 upload (RS encode + AES encrypt + Shamir + TCP-tuned)
          One full T10 v5 upload pass with all optimisations.
          Proves full stack with encryption adds minimal overhead vs S3.

Each stage tests all three CSPs (Japan port 9000, APAC port 9010, US port 9020).
File sizes tested: 100 MB, 500 MB, 1 000 MB.
Repetitions per cell: 5 (fast diagnostic, not production 30-rep run).

Expected outcome
  S1 (iperf3, no tc) ≈ link speed (near 1 Gbit Japan, 100 Mbit APAC, 50 Mbit US)
  S1 (iperf3, with tc) ≈ cap speed
  S2 (raw boto3, default buffers) < 40% of cap on APAC/US (TCP starvation)
  S3 (TCP-tuned boto3)            ≥ 82% of cap on all CSPs
  S4 (full NSS-EC tuned)         ≥ 78% of cap (small overhead for RS+AES)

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
def stage_s2_raw_boto3(file_size_mb: int, reps: int) -> dict:
    """
    Upload file_size_mb of random data to each CSP using default boto3 settings.
    No TCP tuning.  Single upload_fileobj call.  Measures raw throughput.
    """
    print(f'\n[S2] Raw boto3 (default TCP buffers) — {file_size_mb} MB')
    results = {}

    for csp_name in CSP_NAMES:
        cfg    = CLOUDS[csp_name]
        client = make_client(csp_name, read_timeout=300)
        bucket = cfg['bucket']
        ensure_bucket(client, bucket)
        cap    = NET[csp_name]['rate_mbit']
        mbps_list = []

        for rep in range(reps):
            data = secrets.token_bytes(file_size_mb * 1024 * 1024)
            key  = f't14_s2_{file_size_mb}mb_rep{rep}'
            t0   = time.perf_counter()
            client.upload_fileobj(io.BytesIO(data), bucket, key, Config=CFG_DEFAULT)
            elapsed = time.perf_counter() - t0
            mbps = throughput_mbps(len(data), elapsed)
            util = utilisation_pct(mbps, cap)
            mbps_list.append(mbps)
            delete_object(client, bucket, key)
            print(f'  {csp_name} rep {rep+1}/{reps}: {mbps:.2f} MB/s ({util:.1f}% of {cap} Mbit cap)')

        s = stats(mbps_list)
        avg_util = utilisation_pct(s.get('mean', 0), cap)
        results[csp_name] = {
            'mbps': s, 'cap_mbit': cap,
            'avg_util_pct': round(avg_util, 1),
        }
        print(f'  {csp_name} AVG: {s.get("mean", 0):.2f} MB/s  utilisation={avg_util:.1f}%')

    return results

# ══════════════════════════════════════════════════════════════════════════════
# Stage S3 — TCP-tuned boto3 upload
# ══════════════════════════════════════════════════════════════════════════════
def stage_s3_tuned_boto3(file_size_mb: int, reps: int, tcp_tuned: bool) -> dict:
    """
    Same as S2 but with TCP sysctl buffers raised and TransferConfig multipart.
    tcp_tuned tells the caller whether tuning was successfully applied.
    """
    label = 'TCP-tuned boto3' if tcp_tuned else 'boto3 (TCP tuning skipped — not root)'
    print(f'\n[S3] {label} — {file_size_mb} MB')
    results = {}

    for csp_name in CSP_NAMES:
        cfg    = CLOUDS[csp_name]
        client = make_client(csp_name, read_timeout=600)
        bucket = cfg['bucket']
        ensure_bucket(client, bucket)
        cap    = NET[csp_name]['rate_mbit']
        mbps_list = []

        for rep in range(reps):
            data = secrets.token_bytes(file_size_mb * 1024 * 1024)
            key  = f't14_s3_{file_size_mb}mb_rep{rep}'
            t0   = time.perf_counter()
            client.upload_fileobj(io.BytesIO(data), bucket, key, Config=CFG_TUNED)
            elapsed = time.perf_counter() - t0
            mbps = throughput_mbps(len(data), elapsed)
            util = utilisation_pct(mbps, cap)
            mbps_list.append(mbps)
            delete_object(client, bucket, key)
            print(f'  {csp_name} rep {rep+1}/{reps}: {mbps:.2f} MB/s ({util:.1f}% of {cap} Mbit cap)')

        s = stats(mbps_list)
        avg_util = utilisation_pct(s.get('mean', 0), cap)
        results[csp_name] = {
            'mbps': s, 'cap_mbit': cap,
            'avg_util_pct': round(avg_util, 1),
            'tcp_tuned':    tcp_tuned,
        }
        print(f'  {csp_name} AVG: {s.get("mean", 0):.2f} MB/s  utilisation={avg_util:.1f}%')

    return results

# ══════════════════════════════════════════════════════════════════════════════
# Stage S4 — Full NSS-EC v5 upload (TCP-tuned)
# ══════════════════════════════════════════════════════════════════════════════
def _full_nss_upload(plaintext: bytes, tag: str) -> dict:
    """Minimal T10 v5 upload: RS encode + AES + Shamir (share i at CSP i) + parallel intra-CSP."""
    mk     = secrets.token_bytes(32)
    shares = shamir_split(mk)

    shards_raw = rs_encode(plaintext)
    enc_shards: dict[int, bytes] = {
        i: aes_encrypt(derive_key(mk, i), s) for i, s in enumerate(shards_raw)
    }

    per_csp: dict[str, dict] = {}

    def upload_csp(csp_name: str):
        cfg    = CLOUDS[csp_name]
        client = make_client(csp_name)
        bucket = cfg['bucket']
        csp_i  = CSP_NAMES.index(csp_name)
        layout = SHARD_LAYOUT[csp_name]
        lock   = threading.Lock()
        total  = [0]
        t_csp0 = time.perf_counter()

        def put_shard(idx):
            blob = enc_shards[idx]
            key  = f'{tag}/shard_{idx}'
            client.upload_fileobj(io.BytesIO(blob), bucket, key, Config=CFG_TUNED)
            with lock:
                total[0] += len(blob)

        with ThreadPoolExecutor(max_workers=3) as inner:
            futs = [inner.submit(put_shard, idx)
                    for idx in layout['data'] + layout['parity']]
            for f in as_completed(futs):
                f.result()

        # Upload own Shamir share
        share_val = shares[csp_i][1].to_bytes(66, 'big')
        client.put_object(Bucket=bucket, Key=f'{tag}/shamir_{csp_i}', Body=share_val)
        total[0] += len(share_val)

        elapsed = time.perf_counter() - t_csp0
        return csp_name, total[0], elapsed

    t_wall0 = time.perf_counter()
    csp_results = {}
    with ThreadPoolExecutor(max_workers=3) as ex:
        futures = {ex.submit(upload_csp, c): c for c in CSP_NAMES}
        for f in as_completed(futures):
            csp, nbytes, elapsed = f.result()
            csp_results[csp] = {
                'bytes': nbytes,
                'elapsed_s': round(elapsed, 3),
                'mbps': round(throughput_mbps(nbytes, elapsed), 3),
            }
    wall_s = time.perf_counter() - t_wall0

    # Cleanup
    def del_csp(csp_name):
        cfg    = CLOUDS[csp_name]
        client = make_client(csp_name)
        try:
            resp = client.list_objects_v2(Bucket=cfg['bucket'], Prefix=f'{tag}/')
            keys = [o['Key'] for o in resp.get('Contents', [])]
            if keys:
                client.delete_objects(Bucket=cfg['bucket'],
                    Delete={'Objects': [{'Key': k} for k in keys]})
        except Exception:
            pass
    threads = [threading.Thread(target=del_csp, args=(c,)) for c in CSP_NAMES]
    for t in threads: t.start()
    for t in threads: t.join()

    return {'per_csp': csp_results, 'wall_s': round(wall_s, 3)}

def stage_s4_full_nss(file_size_mb: int, reps: int) -> dict:
    """Full NSS-EC v5 upload: RS + AES + Shamir + parallel intra-CSP + TCP-tuned."""
    print(f'\n[S4] Full NSS-EC v5 (tuned) — {file_size_mb} MB')
    wall_list = {c: [] for c in CSP_NAMES}

    for rep in range(reps):
        data = secrets.token_bytes(file_size_mb * 1024 * 1024)
        tag  = f't14_s4_{file_size_mb}mb_rep{rep}'
        res  = _full_nss_upload(data, tag)
        wall = res['wall_s']
        per  = res['per_csp']
        print(f'  rep {rep+1}/{reps}: wall={wall:.1f}s  '
              + '  '.join(
                  f'{c}={per[c]["mbps"]:.1f}MB/s({per[c]["bytes"]/1e6:.0f}MB)'
                  for c in CSP_NAMES))
        for c in CSP_NAMES:
            wall_list[c].append(per[c]['mbps'])

    results = {}
    for csp_name in CSP_NAMES:
        cap      = NET[csp_name]['rate_mbit']
        cap_mbps = cap / 8.0
        s        = stats(wall_list[csp_name])
        util     = utilisation_pct(s.get('mean', 0), cap)
        # Each CSP holds 3 of 9 shards → ~33% of file bytes
        csp_share_pct = round(100.0 * (len(SHARD_LAYOUT[csp_name]['data'])
                                       + len(SHARD_LAYOUT[csp_name]['parity']))
                              / RS_N, 1)
        results[csp_name] = {
            'mbps': s, 'cap_mbit': cap,
            'avg_util_pct': round(util, 1),
            'csp_data_share_pct': csp_share_pct,
        }
        print(f'  {csp_name} AVG: {s.get("mean",0):.2f} MB/s  '
              f'utilisation={util:.1f}%  '
              f'(CSP payload={csp_share_pct:.0f}% of file; cap={cap_mbps:.0f} MB/s)')

    return results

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
