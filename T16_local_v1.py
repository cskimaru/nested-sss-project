#!/usr/bin/env python3
"""
T16 local v1 — Pipeline Stage Profiling + Memory + Unencrypted Comparison

Addresses supervisor meeting comments (2020-11-04):
  1. Per-stage timing  — time each of: RS encode, AES encrypt (all 9 shards),
                         Shamir split, upload per CSP (wall and upload-only)
  2. Memory per stage  — peak RSS (psutil) before/after each step; total
                         concurrent peak RSS during inter-CSP phase
  3. Unencrypted baseline — raw RS shards, no AES/Shamir; isolates crypto overhead
  4. APAC S3→S4 gap   — per-stage breakdown reveals CPU-bound vs network-bound

Experiment design:
  For each file size in FILE_SIZES, run REPS repetitions of:
    Mode A: Full pipeline   (RS + AES + Shamir + upload, TCP-tuned = S3 config)
    Mode B: Unencrypted     (RS only → upload raw shards, no AES/Shamir)
  Both modes use the same TCP-tuned boto3 config (32 MB multipart) and tc shaping.

Results: results/T16_local_v1_results.json
"""

import io, os, sys, time, json, secrets, struct, shutil, subprocess
import threading, pathlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from statistics import mean, stdev

# ── dependency check ──────────────────────────────────────────────────────────
for pkg, pip_name in [('boto3','boto3'), ('cryptography','cryptography'), ('psutil','psutil')]:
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
import psutil
from boto3.s3.transfer import TransferConfig
from botocore.config import Config as BotoConfig
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes as crypto_hashes

# ══════════════════════════════════════════════════════════════════════════════
# Configuration
# ══════════════════════════════════════════════════════════════════════════════
SERVER     = "133.16.241.50"
FILE_SIZES = [100, 500, 1000]   # MB
REPS       = 3                  # repetitions per cell (3 reps × 2 modes × 3 sizes = 18 runs)

NET = {
    'Japan': {'delay_ms':   2, 'jitter_ms':  0.5, 'rate_mbit': 1000},
    'APAC':  {'delay_ms':  80, 'jitter_ms':  5.0, 'rate_mbit':  100},
    'US':    {'delay_ms': 180, 'jitter_ms': 10.0, 'rate_mbit':   50},
}

CLOUDS = {
    'Japan': {'endpoint': f'http://{SERVER}:9000', 'port': 9000,
              'access_key': 'minioadmin-aws',   'secret_key': 'NestedSSS_AWS_2025!',
              'bucket': 'truenas-t16'},
    'APAC':  {'endpoint': f'http://{SERVER}:9010', 'port': 9010,
              'access_key': 'minioadmin-gcp',   'secret_key': 'NestedSSS_GCP_2025!',
              'bucket': 'truenas-t16'},
    'US':    {'endpoint': f'http://{SERVER}:9020', 'port': 9020,
              'access_key': 'minioadmin-azure', 'secret_key': 'NestedSSS_Azure_2025!',
              'bucket': 'truenas-t16'},
}
CSP_NAMES = list(CLOUDS.keys())

_PROJ_DIR    = pathlib.Path(__file__).parent
_RESULTS_DIR = _PROJ_DIR / 'results'
_RESULTS_DIR.mkdir(exist_ok=True)
RESULT_FILE  = _RESULTS_DIR / 'T16_local_v1_results.json'

# RS params (identical to T14)
RS_K = 6; RS_M = 3; RS_N = 9
P    = 2**521 - 1   # M521 prime for Shamir GF

SHARD_LAYOUT = {
    'Japan': [0, 1, 6],
    'APAC':  [2, 3, 7],
    'US':    [4, 5, 8],
}

# TCP-tuned boto3 config (S3/S4 from T14)
CFG_TUNED = TransferConfig(
    multipart_threshold = 32 * 1024 * 1024,
    multipart_chunksize = 32 * 1024 * 1024,
    max_concurrency     = 8,
    use_threads         = True,
)

# ══════════════════════════════════════════════════════════════════════════════
# Memory helpers
# ══════════════════════════════════════════════════════════════════════════════
_proc = psutil.Process(os.getpid())

def rss_mb() -> float:
    """Current process RSS in MB."""
    return _proc.memory_info().rss / 1e6

def rss_snapshot() -> dict:
    """RSS + VMS for this process."""
    mi = _proc.memory_info()
    return {'rss_mb': round(mi.rss / 1e6, 1), 'vms_mb': round(mi.vms / 1e6, 1)}

class MemoryWatcher:
    """Sample peak RSS continuously from a background thread."""
    def __init__(self):
        self.peak_mb = rss_mb()
        self._stop = threading.Event()

    def start(self):
        def _sample():
            while not self._stop.is_set():
                v = rss_mb()
                if v > self.peak_mb:
                    self.peak_mb = v
                time.sleep(0.05)
        threading.Thread(target=_sample, daemon=True).start()

    def stop(self):
        self._stop.set()

# ══════════════════════════════════════════════════════════════════════════════
# Helpers
# ══════════════════════════════════════════════════════════════════════════════
def _run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)

def throughput_mbps(nbytes, elapsed_s):
    return 0.0 if elapsed_s <= 0 else (nbytes / 1e6) / elapsed_s

def stats(values):
    if not values:
        return {}
    return {
        'mean':  round(mean(values), 3),
        'min':   round(min(values),  3),
        'max':   round(max(values),  3),
        'stdev': round(stdev(values) if len(values) > 1 else 0, 3),
        'n':     len(values),
    }

def make_client(csp_name, read_timeout=600):
    cfg = CLOUDS[csp_name]
    return boto3.client(
        's3',
        endpoint_url          = cfg['endpoint'],
        aws_access_key_id     = cfg['access_key'],
        aws_secret_access_key = cfg['secret_key'],
        config=BotoConfig(
            retries={'max_attempts': 1, 'mode': 'standard'},
            connect_timeout=10, read_timeout=read_timeout,
        ),
        region_name='us-east-1',
    )

def ensure_bucket(client, bucket):
    try:
        client.head_bucket(Bucket=bucket)
    except Exception:
        try:
            client.create_bucket(Bucket=bucket)
        except Exception:
            pass

def cleanup_tag(client, bucket, tag):
    try:
        resp = client.list_objects_v2(Bucket=bucket, Prefix=f'{tag}/')
        keys = [o['Key'] for o in resp.get('Contents', [])]
        if keys:
            client.delete_objects(Bucket=bucket,
                Delete={'Objects': [{'Key': k} for k in keys]})
    except Exception:
        pass

# ══════════════════════════════════════════════════════════════════════════════
# Cryptographic pipeline steps
# ══════════════════════════════════════════════════════════════════════════════
def rs_encode(data: bytes) -> list:
    enc = zfec.Encoder(RS_K, RS_N)
    pad = (RS_K - len(data) % RS_K) % RS_K
    blob = data + b'\x00' * pad
    csz = len(blob) // RS_K
    chunks = [blob[i * csz:(i + 1) * csz] for i in range(RS_K)]
    header = struct.pack('>QI', len(data), pad)
    return [header + s for s in enc.encode(chunks)]

def derive_key(master_key, idx):
    hkdf = HKDF(algorithm=crypto_hashes.SHA256(), length=32, salt=None,
                info=f'nss-shard-{idx}'.encode())
    return hkdf.derive(master_key)

def aes_encrypt(key, pt):
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key).encrypt(nonce, pt, None)

def shamir_split(secret):
    s = int.from_bytes(secret, 'big') % P
    a1 = secrets.randbelow(P)
    return [(i, (s + a1 * i) % P) for i in range(1, 4)]

# ══════════════════════════════════════════════════════════════════════════════
# Instrumented pipeline
# ══════════════════════════════════════════════════════════════════════════════
def run_pipeline(plaintext: bytes, tag: str, encrypted: bool) -> dict:
    """
    Run one full upload — encrypted or unencrypted — with per-stage timing
    and memory measurement.

    Returns timing_s, memory_mb dicts covering each stage.
    """
    result = {
        'encrypted': encrypted,
        'plaintext_mb': len(plaintext) / 1e6,
        'timing_s': {},
        'memory_mb': {},
    }

    # ── Stage 1: RS encode ───────────────────────────────────────────────────
    mem_before = rss_snapshot()
    t0 = time.perf_counter()
    shards_raw = rs_encode(plaintext)
    t_rs = time.perf_counter() - t0
    mem_after = rss_snapshot()

    result['timing_s']['rs_encode'] = round(t_rs, 4)
    result['memory_mb']['rs_before'] = mem_before['rss_mb']
    result['memory_mb']['rs_after']  = mem_after['rss_mb']
    result['memory_mb']['rs_delta']  = round(mem_after['rss_mb'] - mem_before['rss_mb'], 1)
    result['memory_mb']['rs_vms_after'] = mem_after['vms_mb']

    shard_bytes_per_shard = len(shards_raw[0])
    result['shard_bytes_each'] = shard_bytes_per_shard

    if encrypted:
        # ── Stage 2: AES-256-GCM encrypt all 9 shards ───────────────────────
        mk = secrets.token_bytes(32)
        mem_before = rss_snapshot()
        t0 = time.perf_counter()
        enc_shards = {
            i: aes_encrypt(derive_key(mk, i), s)
            for i, s in enumerate(shards_raw)
        }
        t_aes = time.perf_counter() - t0
        mem_after = rss_snapshot()

        result['timing_s']['aes_encrypt'] = round(t_aes, 4)
        result['memory_mb']['aes_before'] = mem_before['rss_mb']
        result['memory_mb']['aes_after']  = mem_after['rss_mb']
        result['memory_mb']['aes_delta']  = round(mem_after['rss_mb'] - mem_before['rss_mb'], 1)

        # ── Stage 3: Shamir split ────────────────────────────────────────────
        mem_before = rss_snapshot()
        t0 = time.perf_counter()
        shares = shamir_split(mk)
        t_sh = time.perf_counter() - t0
        mem_after = rss_snapshot()

        result['timing_s']['shamir_split'] = round(t_sh, 4)
        result['memory_mb']['shamir_before'] = mem_before['rss_mb']
        result['memory_mb']['shamir_after']  = mem_after['rss_mb']
        result['memory_mb']['shamir_delta']  = round(mem_after['rss_mb'] - mem_before['rss_mb'], 1)

        upload_data = enc_shards   # dict[int → bytes]
    else:
        # Unencrypted: no AES, no Shamir; upload raw RS shards
        mk, shares = None, None
        enc_shards = None
        upload_data = {i: shards_raw[i] for i in range(RS_N)}

        result['timing_s']['aes_encrypt']  = None   # not performed
        result['timing_s']['shamir_split'] = None
        result['memory_mb']['aes_delta']   = None
        result['memory_mb']['shamir_delta'] = None

    # ── Stage 4: Upload to all 3 CSPs (inter-CSP parallel) ──────────────────
    per_csp = {}
    upload_lock = threading.Lock()

    # Start memory watcher for the concurrent upload phase
    watcher = MemoryWatcher()
    watcher.start()

    mem_pre_upload = rss_mb()
    t_upload_start = time.perf_counter()

    def upload_csp(csp_name):
        cfg    = CLOUDS[csp_name]
        client = make_client(csp_name, read_timeout=600)
        ensure_bucket(client, cfg['bucket'])
        shard_indices = SHARD_LAYOUT[csp_name]

        total_bytes = 0
        t_csp_start = time.perf_counter()

        # Parallel intra-CSP shard uploads
        def put_shard(idx):
            blob = upload_data[idx]
            client.upload_fileobj(
                io.BytesIO(blob), cfg['bucket'], f'{tag}/shard_{idx}',
                Config=CFG_TUNED,
            )
            return len(blob)

        with ThreadPoolExecutor(max_workers=3) as inner:
            futs = [inner.submit(put_shard, idx) for idx in shard_indices]
            for f in as_completed(futs):
                total_bytes += f.result()

        # Store Shamir share (encrypted mode only)
        if encrypted and shares:
            csp_i = CSP_NAMES.index(csp_name)
            share_val = shares[csp_i][1].to_bytes(66, 'big')
            client.put_object(Bucket=cfg['bucket'], Key=f'{tag}/shamir_{csp_i}',
                              Body=share_val)
            total_bytes += len(share_val)

        elapsed = time.perf_counter() - t_csp_start
        mbps = throughput_mbps(total_bytes, elapsed)

        # Cleanup
        cleanup_tag(client, cfg['bucket'], tag)

        return csp_name, total_bytes, elapsed, mbps

    t_wall_start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=3) as ex:
        futs = {ex.submit(upload_csp, c): c for c in CSP_NAMES}
        for f in as_completed(futs):
            csp, nbytes, elapsed, mbps = f.result()
            per_csp[csp] = {
                'bytes': nbytes,
                'elapsed_s': round(elapsed, 3),
                'mbps': round(mbps, 3),
                'util_pct': round(mbps / (NET[csp]['rate_mbit'] / 8) * 100, 1),
            }

    t_upload_total = time.perf_counter() - t_wall_start

    watcher.stop()

    result['timing_s']['upload_wall'] = round(t_upload_total, 3)
    result['timing_s']['total_pipeline'] = round(
        t_rs
        + (result['timing_s']['aes_encrypt'] or 0)
        + (result['timing_s']['shamir_split'] or 0)
        + t_upload_total, 3
    )

    result['memory_mb']['pre_upload_rss']  = round(mem_pre_upload, 1)
    result['memory_mb']['peak_upload_rss'] = round(watcher.peak_mb, 1)
    result['memory_mb']['upload_delta']    = round(watcher.peak_mb - mem_pre_upload, 1)

    result['per_csp'] = per_csp
    return result


# ══════════════════════════════════════════════════════════════════════════════
# TCP tuning (same as T14)
# ══════════════════════════════════════════════════════════════════════════════
_DEFAULT_TCP = {}

def apply_tcp_tuning():
    if os.geteuid() != 0:
        print('[tcp] Not root — skipping sysctl')
        return False
    settings = {
        'net.core.rmem_max':           '67108864',
        'net.core.wmem_max':           '67108864',
        'net.ipv4.tcp_rmem':           '4096 87380 67108864',
        'net.ipv4.tcp_wmem':           '4096 65536 67108864',
        'net.ipv4.tcp_window_scaling': '1',
    }
    for k, v in settings.items():
        r = _run(['sysctl', '-n', k])
        _DEFAULT_TCP[k] = r.stdout.strip()
        _run(['sysctl', '-w', f'{k}={v}'])
    print('[tcp] 64-MB buffers applied')
    return True

def restore_tcp():
    for k, v in _DEFAULT_TCP.items():
        if v:
            _run(['sysctl', '-w', f'{k}={v}'])
    if _DEFAULT_TCP:
        print('[tcp] defaults restored')

# ══════════════════════════════════════════════════════════════════════════════
# tc shaping (same as T14)
# ══════════════════════════════════════════════════════════════════════════════
_TC_ACTIVE = False

def _iface():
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
    iface = _iface()
    _run(['tc', 'qdisc', 'del', 'dev', iface, 'root'])
    for port in [9000, 9010, 9020]:
        for d in ['dport', 'sport']:
            _run(['iptables', '-t', 'mangle', '-D', 'OUTPUT', '-p', 'tcp',
                  f'--{d}', str(port), '-j', 'MARK', '--set-mark', str(port)])
    _run(['tc', 'qdisc', 'add', 'dev', iface, 'root', 'handle', '1:', 'htb', 'default', '99'])
    _run(['tc', 'class', 'add', 'dev', iface, 'parent', '1:', 'classid', '1:99', 'htb', 'rate', '10gbit'])
    for port, (csp, cid, hdl) in {9000:('Japan','1:10','10:'), 9010:('APAC','1:20','20:'), 9020:('US','1:30','30:')}.items():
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
    global _TC_ACTIVE
    if not _TC_ACTIVE:
        return
    iface = _iface()
    _run(['tc', 'qdisc', 'del', 'dev', iface, 'root'])
    for port in [9000, 9010, 9020]:
        for d in ['dport', 'sport']:
            _run(['iptables', '-t', 'mangle', '-D', 'OUTPUT', '-p', 'tcp',
                  f'--{d}', str(port), '-j', 'MARK', '--set-mark', str(port)])
    _TC_ACTIVE = False
    print('[tc] rules removed')

# ══════════════════════════════════════════════════════════════════════════════
# Run one cell: mode × file_size × reps
# ══════════════════════════════════════════════════════════════════════════════
def run_cell(mode: str, file_size_mb: int, reps: int) -> dict:
    encrypted = (mode == 'encrypted')
    label = 'ENCRYPTED' if encrypted else 'UNENCRYPTED'
    print(f'\n[T16] {label} — {file_size_mb} MB — {reps} reps')

    rep_results = []
    for rep in range(reps):
        plaintext = secrets.token_bytes(file_size_mb * 1024 * 1024)
        tag = f't16_{mode}_{file_size_mb}mb_r{rep}'
        print(f'  rep {rep+1}/{reps}  rss={rss_mb():.0f} MB', end='  ', flush=True)

        r = run_pipeline(plaintext, tag, encrypted)
        rep_results.append(r)

        t_rs  = r['timing_s']['rs_encode']
        t_aes = r['timing_s']['aes_encrypt']
        t_sh  = r['timing_s']['shamir_split']
        t_up  = r['timing_s']['upload_wall']
        t_tot = r['timing_s']['total_pipeline']
        pk    = r['memory_mb']['peak_upload_rss']

        def fmt_csp(csp):
            d = r['per_csp'].get(csp, {})
            return f"{d.get('mbps',0):.1f}MB/s"

        timing_str = f"rs={t_rs:.3f}s"
        if t_aes:
            timing_str += f" aes={t_aes:.3f}s sh={t_sh:.4f}s"
        timing_str += f" up={t_up:.1f}s tot={t_tot:.1f}s"
        print(f"{timing_str}  "
              f"Jap={fmt_csp('Japan')} APAC={fmt_csp('APAC')} US={fmt_csp('US')}  "
              f"peakRSS={pk:.0f}MB")

    # Aggregate across reps
    def agg_timing(key):
        vals = [r['timing_s'][key] for r in rep_results if r['timing_s'].get(key) is not None]
        return stats(vals) if vals else None

    def agg_memory(key):
        vals = [r['memory_mb'][key] for r in rep_results if r['memory_mb'].get(key) is not None]
        return stats(vals) if vals else None

    def agg_csp(csp, key):
        vals = [r['per_csp'][csp][key] for r in rep_results if csp in r['per_csp']]
        return stats(vals) if vals else None

    per_csp_agg = {}
    for csp in CSP_NAMES:
        per_csp_agg[csp] = {
            'mbps':     agg_csp(csp, 'mbps'),
            'elapsed_s': agg_csp(csp, 'elapsed_s'),
            'util_pct': agg_csp(csp, 'util_pct'),
            'cap_mbit': NET[csp]['rate_mbit'],
        }

    timing_agg = {
        'rs_encode':      agg_timing('rs_encode'),
        'aes_encrypt':    agg_timing('aes_encrypt'),
        'shamir_split':   agg_timing('shamir_split'),
        'upload_wall':    agg_timing('upload_wall'),
        'total_pipeline': agg_timing('total_pipeline'),
    }

    memory_agg = {
        'rs_delta_mb':      agg_memory('rs_delta'),
        'aes_delta_mb':     agg_memory('aes_delta'),
        'shamir_delta_mb':  agg_memory('shamir_delta'),
        'upload_delta_mb':  agg_memory('upload_delta'),
        'peak_upload_rss':  agg_memory('peak_upload_rss'),
        'rs_before_rss':    agg_memory('rs_before'),
    }

    # Crypto fraction of total wall time
    if encrypted:
        crypto_times = [
            (r['timing_s']['rs_encode'] or 0)
            + (r['timing_s']['aes_encrypt'] or 0)
            + (r['timing_s']['shamir_split'] or 0)
            for r in rep_results
        ]
        total_times = [r['timing_s']['total_pipeline'] for r in rep_results]
        crypto_pct = [c / t * 100 for c, t in zip(crypto_times, total_times) if t > 0]
        timing_agg['crypto_pct_of_total'] = stats(crypto_pct) if crypto_pct else None
    else:
        timing_agg['crypto_pct_of_total'] = None

    return {
        'mode': mode,
        'file_size_mb': file_size_mb,
        'reps': reps,
        'timing_s': timing_agg,
        'memory_mb': memory_agg,
        'per_csp': per_csp_agg,
        'raw_reps': rep_results,
    }


# ══════════════════════════════════════════════════════════════════════════════
# Summary printer
# ══════════════════════════════════════════════════════════════════════════════
def print_summary(all_results: dict):
    print('\n' + '=' * 90)
    print('T16 SUMMARY')
    print('=' * 90)

    for sz in FILE_SIZES:
        k = f'{sz}mb'
        enc_cell = all_results.get(k, {}).get('encrypted')
        raw_cell = all_results.get(k, {}).get('unencrypted')
        if not enc_cell or not raw_cell:
            continue

        print(f'\n── {sz} MB ─────────────────────────────────────────────────────')

        # Stage timing comparison
        def t(cell, key):
            v = cell['timing_s'].get(key)
            if v is None or v is None:
                return '  N/A   '
            m = v.get('mean')
            if m is None:
                return '  N/A   '
            return f'{m:7.3f}s'

        print('  Stage timing (mean over reps):')
        print(f'    RS encode  : enc={t(enc_cell,"rs_encode")}  raw={t(raw_cell,"rs_encode")}')
        print(f'    AES encrypt: enc={t(enc_cell,"aes_encrypt")}  raw=  N/A   ')
        print(f'    Shamir     : enc={t(enc_cell,"shamir_split")}  raw=  N/A   ')
        print(f'    Upload wall: enc={t(enc_cell,"upload_wall")}  raw={t(raw_cell,"upload_wall")}')
        print(f'    TOTAL      : enc={t(enc_cell,"total_pipeline")}  raw={t(raw_cell,"total_pipeline")}')
        cp = enc_cell['timing_s'].get('crypto_pct_of_total')
        if cp and cp.get('mean') is not None:
            print(f'    Crypto % of total: {cp["mean"]:.1f}%')

        # Memory
        print('  Memory (mean peak RSS during upload phase):')
        enc_pk = enc_cell['memory_mb'].get('peak_upload_rss', {})
        raw_pk = raw_cell['memory_mb'].get('peak_upload_rss', {})
        print(f'    Encrypted   peak RSS: {enc_pk.get("mean","?")} MB')
        print(f'    Unencrypted peak RSS: {raw_pk.get("mean","?")} MB')
        enc_rs = enc_cell['memory_mb'].get('rs_before_rss', {})
        print(f'    RSS before RS encode: {enc_rs.get("mean","?")} MB')

        # Throughput
        print('  Throughput (mean MB/s):')
        for csp in CSP_NAMES:
            enc_mbps = enc_cell['per_csp'][csp]['mbps'].get('mean', 0)
            raw_mbps = raw_cell['per_csp'][csp]['mbps'].get('mean', 0)
            if enc_mbps and raw_mbps:
                overhead_pct = (raw_mbps - enc_mbps) / raw_mbps * 100
                print(f'    {csp:<6}: enc={enc_mbps:.2f}  raw={raw_mbps:.2f}  '
                      f'crypto overhead={overhead_pct:.1f}%')


# ══════════════════════════════════════════════════════════════════════════════
# Main
# ══════════════════════════════════════════════════════════════════════════════
def main():
    print('=' * 80)
    print('T16 local v1 — Pipeline Stage Profiling + Memory + Unencrypted Comparison')
    print('=' * 80)
    print(f'Sizes: {FILE_SIZES} MB    Reps: {REPS}    Server: {SERVER}')
    print(f'Results: {RESULT_FILE}')
    print()

    all_results: dict = {}

    import atexit
    atexit.register(teardown_tc)
    atexit.register(restore_tcp)

    try:
        # Apply TCP tuning (S3-equivalent) and tc shaping
        apply_tcp_tuning()
        if setup_tc():
            print('[network] tc netem+htb bandwidth caps active')
        else:
            print('[network] tc not available — results will not reflect CSP RTT/cap')

        for sz in FILE_SIZES:
            k = f'{sz}mb'
            all_results[k] = {}
            print(f'\n{"=" * 20} File size: {sz} MB {"=" * 20}')

            # Mode A: Full encrypted pipeline
            all_results[k]['encrypted'] = run_cell('encrypted', sz, REPS)
            RESULT_FILE.write_text(json.dumps(all_results, indent=2))

            # Mode B: Unencrypted (raw RS shards)
            all_results[k]['unencrypted'] = run_cell('unencrypted', sz, REPS)
            RESULT_FILE.write_text(json.dumps(all_results, indent=2))

        print_summary(all_results)

    except KeyboardInterrupt:
        print('\n[interrupted] saving partial results...')
        RESULT_FILE.write_text(json.dumps(all_results, indent=2))

    finally:
        teardown_tc()
        restore_tcp()

    print(f'\nResults saved: {RESULT_FILE}')


if __name__ == '__main__':
    main()
