#!/usr/bin/env python3
"""
T10 local v5 — Data Availability via Reed-Solomon Erasure Coding
V5 adds: TCP buffer tuning, boto3 multipart TransferConfig, parallel intra-CSP
shard uploads, IFB ingress shaping.  All v4 correctness fixes are carried over.

V4 fixes carried over
  - Shamir shares: share i stored at CSP i only (1 share/CSP, below k=2 threshold)
  - ifb0 ingress bandwidth shaping (download direction rate-limited)
  - Stale-registry download (contacts offline CSP first; passive detection)
  - Security audit per iteration (shares_held, can_rebuild_master_key, can_decrypt_alone)
  - Results saved to project results/ directory

V5 throughput improvements
  - apply_tcp_tuning(): sysctl rmem/wmem/tcp_rmem/tcp_wmem to 64 MB — fixes BDP starvation
    on US (180 ms RTT needs 2.25 MB window vs Linux default 128 KB)
  - TransferConfig: multipart_threshold=32 MB, multipart_chunksize=32 MB,
    max_concurrency=8 — keeps the wire busy for large shards
  - Parallel intra-CSP shard uploads: all 3 shards per CSP uploaded concurrently
    instead of sequentially → Japan bottleneck reduced from 3 × latency to 1 × latency

Tiers
  Japan (CSP-J)  port 9000   2 ms  ±0.5 ms  1 000 Mbit/s
  APAC  (CSP-A)  port 9010  80 ms  ±5.0 ms    100 Mbit/s
  US    (CSP-U)  port 9020 180 ms ±10.0 ms     50 Mbit/s

RS codec: zfec k=6 m=3 n=9 — any 6 of 9 shards reconstruct
  CSP-J: data[0,1] + parity[6]
  CSP-A: data[2,3] + parity[7]
  CSP-U: data[4,5] + parity[8]
"""

import io, os, sys, time, json, math, signal, hashlib, secrets, struct, random
import threading, subprocess, pathlib, shutil, socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from statistics import mean, stdev, median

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
SERVER         = "133.16.241.50"
ITERATIONS     = 30              # per file size (10 per offline-CSP scenario)
FILE_SIZES     = list(range(100, 1001, 100))
BG_HC_INTERVAL = 5.0
HC_TIMEOUT     = 10.0

RS_K = 6
RS_M = 3
RS_N = 9  # = RS_K + RS_M

SHARD_LAYOUT = {
    'Japan': {'data': [0, 1], 'parity': [6]},
    'APAC':  {'data': [2, 3], 'parity': [7]},
    'US':    {'data': [4, 5], 'parity': [8]},
}
SHARD_HOME = {}
for _csp, _layout in SHARD_LAYOUT.items():
    for _i in _layout['data'] + _layout['parity']:
        SHARD_HOME[_i] = _csp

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

CSP_NAMES       = list(CLOUDS.keys())
ERASURE_ROTATION = [CSP_NAMES[i % 3] for i in range(ITERATIONS)]

# Results directory in project folder
_PROJ_DIR   = pathlib.Path(__file__).parent
_RESULTS_DIR = _PROJ_DIR / 'results'
_RESULTS_DIR.mkdir(exist_ok=True)
RESULT_FILE = _RESULTS_DIR / 'T10_local_v5_results.json'

PCAP_DIR = pathlib.Path('/tmp/t10v5_pcap')
PCAP_DIR.mkdir(exist_ok=True)

P = 2**521 - 1  # Mersenne prime M521

# V5: boto3 multipart transfer config — large chunks keep the pipe full
TRANSFER_CFG = TransferConfig(
    multipart_threshold  = 32 * 1024 * 1024,   # 32 MB
    multipart_chunksize  = 32 * 1024 * 1024,   # 32 MB parts
    max_concurrency      = 8,
    use_threads          = True,
)

# ══════════════════════════════════════════════════════════════════════════════
# V5: TCP buffer tuning — fix bandwidth-delay product starvation
# ══════════════════════════════════════════════════════════════════════════════
def apply_tcp_tuning():
    """
    Raise TCP socket buffers to 64 MB so high-BDP paths can fill their windows.
    Without this, Linux defaults of 128 KB cause severe starvation on US
    (6.25 MB/s × 360 ms RTT = 2.25 MB required window).
    """
    if os.geteuid() != 0:
        print('[tcp] Not root — skipping TCP buffer tuning (run as root for best results)')
        return
    settings = {
        'net.core.rmem_max':             '67108864',
        'net.core.wmem_max':             '67108864',
        'net.ipv4.tcp_rmem':             '4096 87380 67108864',
        'net.ipv4.tcp_wmem':             '4096 65536 67108864',
        'net.ipv4.tcp_window_scaling':   '1',
        'net.ipv4.tcp_congestion_control': 'cubic',
    }
    for key, val in settings.items():
        r = _run(['sysctl', '-w', f'{key}={val}'])
        if r.returncode != 0:
            print(f'[tcp] Warning: sysctl {key} failed: {r.stderr.strip()}')
    print('[tcp] TCP buffer tuning applied (64 MB rmem/wmem)')


# ══════════════════════════════════════════════════════════════════════════════
# Network latency control
# ══════════════════════════════════════════════════════════════════════════════
_TC_ACTIVE   = False
_IPFW_ACTIVE = False

def _run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)

def _detect_interface():
    r = _run(['ip', 'route', 'get', SERVER])
    words = r.stdout.split()
    for i, w in enumerate(words):
        if w == 'dev' and i + 1 < len(words):
            return words[i + 1]
    return 'lo'

def setup_tc_netem():
    """Apply egress latency + bandwidth shaping via tc htb+netem."""
    global _TC_ACTIVE
    if os.geteuid() != 0:
        return False
    if _run(['which', 'tc']).returncode != 0:
        return False
    if _run(['which', 'iptables']).returncode != 0:
        return False

    iface = _detect_interface()
    print(f'[tc] Applying netem+htb (egress) on {iface}')

    _run(['tc', 'qdisc', 'del', 'dev', iface, 'root'])
    for port in [9000, 9010, 9020]:
        for d in ['dport', 'sport']:
            _run(['iptables', '-t', 'mangle', '-D', 'OUTPUT', '-p', 'tcp',
                  f'--{d}', str(port), '-j', 'MARK', '--set-mark', str(port)])

    _run(['tc', 'qdisc', 'add', 'dev', iface, 'root', 'handle', '1:', 'htb',
          'default', '99'], check=True)
    _run(['tc', 'class', 'add', 'dev', iface, 'parent', '1:', 'classid', '1:99',
          'htb', 'rate', '10gbit'])

    profile_map = {
        9000: ('Japan', '1:10', '10:'),
        9010: ('APAC',  '1:20', '20:'),
        9020: ('US',    '1:30', '30:'),
    }
    for port, (csp, classid, handle) in profile_map.items():
        p    = NET[csp]
        rate  = f"{p['rate_mbit']}mbit"
        delay = f"{p['delay_ms']}ms"
        jit   = f"{p['jitter_ms']}ms"
        mark  = port

        _run(['tc', 'class', 'add', 'dev', iface, 'parent', '1:', 'classid', classid,
              'htb', 'rate', rate, 'burst', '256k'])
        _run(['tc', 'qdisc', 'add', 'dev', iface, 'parent', classid, 'handle', handle,
              'netem', 'delay', delay, jit, 'distribution', 'normal'])
        _run(['iptables', '-t', 'mangle', '-A', 'OUTPUT', '-p', 'tcp',
              '--dport', str(port), '-j', 'MARK', '--set-mark', str(mark)])
        _run(['iptables', '-t', 'mangle', '-A', 'OUTPUT', '-p', 'tcp',
              '--sport', str(port), '-j', 'MARK', '--set-mark', str(mark)])
        _run(['tc', 'filter', 'add', 'dev', iface, 'parent', '1:',
              'handle', str(mark), 'fw', 'classid', classid])

    _TC_ACTIVE = True
    print('[tc] egress netem+htb rules active')
    return True


def setup_ifb_ingress():
    """
    V4/V5: IFB ingress shaping — caps download bandwidth so the experiments
    see symmetric rate limits in both directions.
    Requires: Linux, iproute2, iptables, modprobe ifb.
    """
    if os.geteuid() != 0:
        return False

    iface = _detect_interface()
    print(f'[tc] Setting up ifb0 ingress shaping on {iface}')

    # Load IFB kernel module and bring device up
    _run(['modprobe', 'ifb', 'numifbs=1'])
    r = _run(['ip', 'link', 'set', 'dev', 'ifb0', 'up'])
    if r.returncode != 0:
        print(f'[tc] ifb0 not available: {r.stderr.strip()}')
        return False

    # Mark incoming packets by source port (MinIO → client, sport = MinIO port)
    for port in [9000, 9010, 9020]:
        _run(['iptables', '-t', 'mangle', '-D', 'PREROUTING', '-p', 'tcp',
              '--sport', str(port), '-j', 'MARK', '--set-mark', str(port)])
        _run(['iptables', '-t', 'mangle', '-A', 'PREROUTING', '-p', 'tcp',
              '--sport', str(port), '-j', 'MARK', '--set-mark', str(port)])

    # Ingress handle on real interface → redirect all IP traffic to ifb0
    _run(['tc', 'qdisc', 'del', 'dev', iface, 'ingress'])
    _run(['tc', 'qdisc', 'add', 'dev', iface, 'handle', 'ffff:', 'ingress'])
    _run(['tc', 'filter', 'add', 'dev', iface, 'parent', 'ffff:', 'protocol', 'ip',
          'u32', 'match', 'u32', '0', '0',
          'action', 'mirred', 'egress', 'redirect', 'dev', 'ifb0'])

    # HTB root on ifb0
    _run(['tc', 'qdisc', 'del', 'dev', 'ifb0', 'root'])
    _run(['tc', 'qdisc', 'add', 'dev', 'ifb0', 'root', 'handle', '2:', 'htb', 'default', '99'])
    _run(['tc', 'class', 'add', 'dev', 'ifb0', 'parent', '2:', 'classid', '2:99', 'htb', 'rate', '10gbit'])

    profile_map = {
        9000: ('Japan', '2:10', '20:'),
        9010: ('APAC',  '2:20', '22:'),
        9020: ('US',    '2:30', '23:'),
    }
    for port, (csp, classid, handle) in profile_map.items():
        p     = NET[csp]
        rate  = f"{p['rate_mbit']}mbit"
        delay = f"{p['delay_ms']}ms"
        jit   = f"{p['jitter_ms']}ms"
        mark  = port

        _run(['tc', 'class', 'add', 'dev', 'ifb0', 'parent', '2:', 'classid', classid,
              'htb', 'rate', rate, 'burst', '256k'])
        _run(['tc', 'qdisc', 'add', 'dev', 'ifb0', 'parent', classid, 'handle', handle,
              'netem', 'delay', delay, jit, 'distribution', 'normal'])
        _run(['tc', 'filter', 'add', 'dev', 'ifb0', 'parent', '2:',
              'handle', str(mark), 'fw', 'classid', classid])

    print('[tc] ifb0 ingress shaping active (download direction rate-limited)')
    return True


def setup_ipfw_dummynet():
    """FreeBSD / TrueNAS CORE fallback."""
    global _IPFW_ACTIVE
    if os.geteuid() != 0 or _run(['which', 'ipfw']).returncode != 0:
        return False
    print('[ipfw] Applying dummynet pipes')
    _run(['ipfw', '-q', 'flush'])
    _run(['ipfw', '-q', 'pipe', 'flush'])
    for port, (csp, pipe_id) in {9000: ('Japan', 1), 9010: ('APAC', 2), 9020: ('US', 3)}.items():
        p = NET[csp]
        _run(['ipfw', 'pipe', str(pipe_id), 'config',
              'delay', f"{p['delay_ms']}ms", 'bw', f"{p['rate_mbit']}Mbit/s"])
        _run(['ipfw', 'add', str(100 + pipe_id), 'pipe', str(pipe_id),
              'tcp', 'from', 'any', 'to', 'any', str(port)])
        _run(['ipfw', 'add', str(200 + pipe_id), 'pipe', str(pipe_id),
              'tcp', 'from', 'any', str(port), 'to', 'any'])
    _IPFW_ACTIVE = True
    print('[ipfw] dummynet pipes active')
    return True


def teardown_network():
    if _TC_ACTIVE:
        iface = _detect_interface()
        _run(['tc', 'qdisc', 'del', 'dev', iface, 'root'])
        _run(['tc', 'qdisc', 'del', 'dev', iface, 'ingress'])
        _run(['tc', 'qdisc', 'del', 'dev', 'ifb0', 'root'])
        for port in [9000, 9010, 9020]:
            for d in ['dport', 'sport']:
                _run(['iptables', '-t', 'mangle', '-D', 'OUTPUT', '-p', 'tcp',
                      f'--{d}', str(port), '-j', 'MARK', '--set-mark', str(port)])
            _run(['iptables', '-t', 'mangle', '-D', 'PREROUTING', '-p', 'tcp',
                  '--sport', str(port), '-j', 'MARK', '--set-mark', str(port)])
        print('[tc] rules removed')
    if _IPFW_ACTIVE:
        _run(['ipfw', '-q', 'flush'])
        _run(['ipfw', '-q', 'pipe', 'flush'])
        print('[ipfw] rules removed')


_PYTHON_LATENCY = False

def _inject_latency(csp_name):
    p     = NET[csp_name]
    delay = max(0.0, random.gauss(p['delay_ms'] / 1000.0, p['jitter_ms'] / 1000.0))
    time.sleep(delay)
    return delay * 1000.0

# ══════════════════════════════════════════════════════════════════════════════
# Cryptography helpers
# ══════════════════════════════════════════════════════════════════════════════
def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()

def derive_key(master_key: bytes, shard_index: int) -> bytes:
    hkdf = HKDF(algorithm=crypto_hashes.SHA256(), length=32, salt=None,
                info=f'nss-shard-{shard_index}'.encode())
    return hkdf.derive(master_key)

def aes_encrypt(key: bytes, plaintext: bytes):
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, None)

def aes_decrypt(key: bytes, blob: bytes):
    return AESGCM(key).decrypt(blob[:12], blob[12:], None)

# ── Shamir secret sharing over GF(M521) ──────────────────────────────────────
def shamir_split(secret: bytes) -> list[tuple[int, int]]:
    """k=2, n=3 — any 2 of 3 shares reconstruct."""
    s  = int.from_bytes(secret, 'big') % P
    a1 = secrets.randbelow(P)
    poly = lambda x: (s + a1 * x) % P
    return [(i, poly(i)) for i in range(1, 4)]

def shamir_reconstruct(shares: list[tuple[int, int]]) -> bytes:
    """Lagrange interpolation at x=0 using exactly 2 shares."""
    (x0, y0), (x1, y1) = shares[0], shares[1]
    num = (-x1 * y0 + x0 * y1) % P
    den = (x0 - x1) % P
    val = (num * pow(den, P - 2, P)) % P
    return val.to_bytes(32, 'big')

# ══════════════════════════════════════════════════════════════════════════════
# Reed-Solomon (zfec k=6, n=9)
# ══════════════════════════════════════════════════════════════════════════════
_HDR = 12  # struct.calcsize('>QI')

def rs_encode(data: bytes) -> list[bytes]:
    enc  = zfec.Encoder(RS_K, RS_N)
    pad  = (RS_K - len(data) % RS_K) % RS_K
    blob = data + b'\x00' * pad
    csz  = len(blob) // RS_K
    chunks = [blob[i * csz:(i + 1) * csz] for i in range(RS_K)]
    shards = enc.encode(chunks)
    header = struct.pack('>QI', len(data), pad)
    return [header + s for s in shards]

def rs_decode(available: dict[int, bytes]) -> bytes:
    if len(available) < RS_K:
        raise ValueError(f'RS decode needs {RS_K} shards, got {len(available)}')
    pairs   = sorted(available.items())[:RS_K]
    indices = [p[0] for p in pairs]
    shards  = [p[1][_HDR:] for p in pairs]
    orig_len, pad = struct.unpack('>QI', pairs[0][1][:_HDR])
    chunks = zfec.Decoder(RS_K, RS_N).decode(shards, indices)
    return b''.join(chunks)[:orig_len]

# ══════════════════════════════════════════════════════════════════════════════
# S3 client factory — V5: larger read_timeout for multipart large files
# ══════════════════════════════════════════════════════════════════════════════
def make_client(csp_name: str, cfg: dict):
    return boto3.client(
        's3',
        endpoint_url          = cfg['endpoint'],
        aws_access_key_id     = cfg['access_key'],
        aws_secret_access_key = cfg['secret_key'],
        config=BotoConfig(
            retries         = {'max_attempts': 1, 'mode': 'standard'},
            connect_timeout = HC_TIMEOUT,
            read_timeout    = 600,   # V5: allow long reads for large shards
        ),
        region_name='us-east-1',
    )

def throughput_mbps(nbytes: int, elapsed_ms: float) -> float:
    return 0.0 if elapsed_ms <= 0 else (nbytes / 1e6) / (elapsed_ms / 1000.0)

def perf_stats(samples: list[float], total_bytes: int,
               wall_ms: float | None = None) -> dict:
    """
    wall_ms: actual elapsed wall-clock time in ms for this CSP's upload.
             When shards run in parallel, wall_ms = max(shard_RTTs) not sum.
             If None, falls back to sum(samples) for backward compatibility.
    """
    if not samples:
        return {'mean_ms': 0, 'throughput_mbps': 0, 'samples': 0}
    elapsed_ms = wall_ms if wall_ms is not None else sum(samples)
    return {
        'mean_ms':         round(mean(samples), 2),
        'min_ms':          round(min(samples), 2),
        'max_ms':          round(max(samples), 2),
        'throughput_mbps': round(throughput_mbps(total_bytes, elapsed_ms), 3),
        'samples':         len(samples),
    }

# ══════════════════════════════════════════════════════════════════════════════
# tcpdump capture
# ══════════════════════════════════════════════════════════════════════════════
class PcapCapture:
    def __init__(self, csp_name, port, pcap_file):
        self.csp_name  = csp_name
        self.port      = port
        self.pcap_file = pcap_file
        self.stats     = {'captured': None, 'dropped': None}
        self._proc     = None
        self._has      = shutil.which('tcpdump') is not None

    def __enter__(self):
        if not self._has:
            return self
        out = self.pcap_file or '/dev/null'
        self._proc = subprocess.Popen(
            ['tcpdump', '-i', 'any', '-s', '0', '-w', out, '-n', f'port {self.port}'],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        time.sleep(0.15)
        return self

    def __exit__(self, *_):
        if self._proc is None:
            return
        self._proc.send_signal(signal.SIGINT)
        try:
            _, stderr = self._proc.communicate(timeout=8)
            text = stderr.decode('utf-8', errors='replace')
            cap = drp = 0
            for line in text.splitlines():
                if 'captured' in line:
                    try: cap = int(line.split()[0])
                    except: pass
                if 'dropped' in line:
                    try: drp = int(line.split()[0])
                    except: pass
            self.stats = {'captured': cap, 'dropped': drp}
        except subprocess.TimeoutExpired:
            self._proc.kill(); self._proc.communicate()

# ══════════════════════════════════════════════════════════════════════════════
# Background Health Registry
# ══════════════════════════════════════════════════════════════════════════════
class HealthRegistry:
    def __init__(self, live_cfg: dict):
        self._cfg      = live_cfg
        self._lock     = threading.Lock()
        self._status   = {c: True  for c in live_cfg}
        self._latency  = {c: 0.0   for c in live_cfg}
        self._detect   = {c: None  for c in live_cfg}   # detection time (epoch)
        self._source   = {c: None  for c in live_cfg}   # 'probe' or 'passive'
        self._ready    = threading.Event()
        self._stop_evt = threading.Event()
        self._thread   = threading.Thread(target=self._loop, daemon=True)

    def start(self):
        self._thread.start()
        self._ready.wait(timeout=30)

    def stop(self):
        self._stop_evt.set()
        self._thread.join(timeout=10)

    def read(self):
        with self._lock:
            return dict(self._status), dict(self._latency)

    def online_csps(self):
        return [c for c, ok in self.read()[0].items() if ok]

    def mark_offline_passive(self, csp_name: str):
        """Called mid-transfer when a connection attempt fails — passive detection."""
        with self._lock:
            if self._status[csp_name]:
                self._status[csp_name] = False
                self._detect[csp_name] = time.time()
                self._source[csp_name] = 'passive'

    def detection_info(self, csp_name: str):
        with self._lock:
            return self._detect.get(csp_name), self._source.get(csp_name)

    def _probe_one(self, cname: str):
        ep  = self._cfg[cname]['endpoint']
        bkt = self._cfg[cname]['bucket']
        t0  = time.perf_counter()
        try:
            import urllib.request
            urllib.request.urlopen(
                urllib.request.Request(f'{ep}/{bkt}', method='HEAD'),
                timeout=HC_TIMEOUT)
            ok = True
        except Exception:
            ok = False
        lat = (time.perf_counter() - t0) * 1000
        with self._lock:
            prev = self._status[cname]
            self._status[cname]  = ok
            self._latency[cname] = lat
            if prev and not ok and self._detect[cname] is None:
                self._detect[cname] = time.time()
                self._source[cname] = 'probe'

    def _sweep(self):
        threads = [threading.Thread(target=self._probe_one, args=(c,)) for c in self._cfg]
        for t in threads: t.start()
        for t in threads: t.join()

    def _loop(self):
        self._sweep()
        self._ready.set()
        while not self._stop_evt.wait(timeout=BG_HC_INTERVAL):
            self._sweep()

# ══════════════════════════════════════════════════════════════════════════════
# Live config helpers
# ══════════════════════════════════════════════════════════════════════════════
def build_live_cfg():
    return {c: dict(CLOUDS[c]) for c in CSP_NAMES}

def block_csp(name, live_cfg):
    live_cfg[name]['endpoint'] = 'http://0.0.0.0:1'

def unblock_csp(name, live_cfg):
    live_cfg[name]['endpoint'] = CLOUDS[name]['endpoint']

# ══════════════════════════════════════════════════════════════════════════════
# V5 Upload — fixed Shamir placement + parallel intra-CSP shard uploads
# ══════════════════════════════════════════════════════════════════════════════
def nss_rs_upload(plaintext: bytes, iteration_id: str, live_cfg: dict,
                  pcap_save: bool = False):
    """
    1. SHA-256 pre-hash
    2. Fresh 32-byte master key; Shamir-split into 3 shares
       V4/V5 fix: share i stored at CSP i only (1 share per CSP)
    3. RS-encode → 9 shards; AES-256-GCM encrypt each shard
    4. V5: upload each CSP's 3 shards in parallel (inner ThreadPool) using multipart

    Returns (pre_hash, manifest, upload_metrics, wall_ms)
    """
    pre_hash = sha256(plaintext)
    mk       = secrets.token_bytes(32)
    shares   = shamir_split(mk)   # [(1,v1),(2,v2),(3,v3)]

    # RS encode + encrypt all shards before starting upload threads
    rs_shards = rs_encode(plaintext)
    encrypted_shards: dict[int, bytes] = {
        i: aes_encrypt(derive_key(mk, i), s) for i, s in enumerate(rs_shards)
    }

    manifest = {
        'iter': iteration_id, 'pre_hash': pre_hash.hex(),
        'n_shards': RS_N, 'k': RS_K,
        'shard_home': SHARD_HOME,
        'shamir_share_at': {CSP_NAMES[i]: i for i in range(3)},
    }
    upload_metrics: dict[str, dict] = {}

    def upload_csp(csp_name: str):
        cfg    = live_cfg[csp_name]
        client = make_client(csp_name, cfg)
        bucket = cfg['bucket']
        layout = SHARD_LAYOUT[csp_name]
        csp_i  = CSP_NAMES.index(csp_name)
        port   = CLOUDS[csp_name]['port']
        pcap_f = str(PCAP_DIR / f'{iteration_id}_{csp_name}_upload.pcap') \
                 if pcap_save else None
        samples     = []
        total_bytes = 0
        lock        = threading.Lock()

        # V5: upload all 3 shards for this CSP in parallel
        def put_shard(idx: int):
            blob = encrypted_shards[idx]
            key  = f'{iteration_id}/shard_{idx}'
            if _PYTHON_LATENCY:
                _inject_latency(csp_name)
            t0 = time.perf_counter()
            client.upload_fileobj(
                io.BytesIO(blob), bucket, key,
                Config=TRANSFER_CFG,
            )
            rtt = (time.perf_counter() - t0) * 1000
            with lock:
                samples.append(rtt)
                nonlocal total_bytes
                total_bytes += len(blob)

        with PcapCapture(csp_name, port, pcap_f) as cap:
            shard_indices = layout['data'] + layout['parity']

            # V5: parallel shard uploads — measure actual wall time (not sum of RTTs)
            t_csp_start = time.perf_counter()
            with ThreadPoolExecutor(max_workers=3) as inner:
                futs = [inner.submit(put_shard, idx) for idx in shard_indices]
                for f in as_completed(futs):
                    f.result()  # propagate exceptions

            # V4/V5 fix: store share i at CSP i only (not cross-stored)
            share_val = shares[csp_i][1].to_bytes(66, 'big')
            share_key = f'{iteration_id}/shamir_share_{csp_i}'
            t0 = time.perf_counter()
            client.put_object(Bucket=bucket, Key=share_key, Body=share_val)
            samples.append((time.perf_counter() - t0) * 1000)
            total_bytes += len(share_val)
            csp_wall_ms = (time.perf_counter() - t_csp_start) * 1000

        pcap_stats = cap.stats
        # Pass actual wall time so parallel shard RTTs are not double-counted
        return csp_name, perf_stats(samples, total_bytes, wall_ms=csp_wall_ms), pcap_stats

    t_wall_0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=3) as ex:
        futures = {ex.submit(upload_csp, c): c for c in CSP_NAMES}
        for f in as_completed(futures):
            csp, metrics, pcap = f.result()
            upload_metrics[csp] = {**metrics, 'pcap': pcap}
    wall_ms = (time.perf_counter() - t_wall_0) * 1000

    return pre_hash, manifest, upload_metrics, wall_ms

# ══════════════════════════════════════════════════════════════════════════════
# Download — normal, stale-registry, and degraded modes
# ══════════════════════════════════════════════════════════════════════════════
def _fetch_csp_shards(csp_name: str, indices: list[int], iteration_id: str,
                      live_cfg: dict, registry=None) -> tuple[dict, list]:
    """Download shards from one CSP; return ({idx: bytes}, samples)."""
    cfg    = live_cfg[csp_name]
    client = make_client(csp_name, cfg)
    bucket = cfg['bucket']
    result = {}
    samples = []
    for idx in indices:
        key = f'{iteration_id}/shard_{idx}'
        t0  = time.perf_counter()
        try:
            resp = client.get_object(Bucket=bucket, Key=key)
            data = resp['Body'].read()
            samples.append((time.perf_counter() - t0) * 1000)
            result[idx] = data
        except Exception:
            if registry is not None:
                registry.mark_offline_passive(csp_name)
            raise
    return result, samples

def _fetch_shamir_share_direct(csp_name: str, csp_i: int, iteration_id: str,
                               live_cfg: dict) -> int:
    """V4/V5: fetch share i directly from CSP i (not cross-stored)."""
    cfg    = live_cfg[csp_name]
    client = make_client(csp_name, cfg)
    key    = f'{iteration_id}/shamir_share_{csp_i}'
    resp   = client.get_object(Bucket=cfg['bucket'], Key=key)
    return int.from_bytes(resp['Body'].read(), 'big')

def nss_rs_download(iteration_id: str, live_cfg: dict, registry: HealthRegistry,
                    pcap_save: bool = False, mode: str = 'normal'):
    """
    Download and reconstruct from online CSPs.
    mode='normal'  — use registry to know online CSPs
    mode='stale'   — try all CSPs; expect offline_csp to fail (passive detection)
    mode='degraded'— registry has already updated; skip confirmed offline CSP
    Returns (plaintext, dl_metrics, wall_ms, detection_source)
    """
    online = registry.online_csps()
    if mode == 'stale':
        # Start as if all CSPs are online — stale view
        csps_to_try = list(CSP_NAMES)
    else:
        csps_to_try = online

    if len(csps_to_try) < 2:
        raise RuntimeError(f'Download mode={mode}: only {len(csps_to_try)} CSP(s) — need ≥ 2')

    # Determine which shards to fetch (RS_K=6 shards from available CSPs)
    reachable = {}
    for csp in csps_to_try:
        for idx in SHARD_LAYOUT[csp]['data'] + SHARD_LAYOUT[csp]['parity']:
            reachable[idx] = csp
    chosen = dict(list(reachable.items())[:RS_K])

    by_csp: dict[str, list[int]] = {}
    for idx, csp in chosen.items():
        by_csp.setdefault(csp, []).append(idx)

    all_enc_shards: dict[int, bytes] = {}
    dl_metrics:     dict[str, dict]  = {}
    detection_source = None

    t_wall_0 = time.perf_counter()

    def fetch_csp(csp_name, indices):
        shards, samples = _fetch_csp_shards(
            csp_name, indices, iteration_id, live_cfg, registry)
        total = sum(len(v) for v in shards.values())
        return csp_name, shards, perf_stats(samples, total)

    completed_csps = []
    with ThreadPoolExecutor(max_workers=3) as ex:
        futures = {ex.submit(fetch_csp, c, idxs): c for c, idxs in by_csp.items()}
        for f in as_completed(futures):
            csp = futures[f]
            try:
                csp, shards, metrics = f.result()
                all_enc_shards.update(shards)
                dl_metrics[csp] = metrics
                completed_csps.append(csp)
            except Exception:
                # Passive detection: remove failed CSP and retry with others
                failed_csp = csp
                if mode == 'stale':
                    detection_source = 'passive'
                # Fall back to unused CSPs
                for alt_csp in CSP_NAMES:
                    if alt_csp in completed_csps or alt_csp == failed_csp:
                        continue
                    try:
                        indices = [SHARD_LAYOUT[alt_csp]['data'] + SHARD_LAYOUT[alt_csp]['parity']][0]
                        # Only fetch enough to reach RS_K shards total
                        needed = RS_K - len(all_enc_shards)
                        indices = indices[:needed]
                        if not indices:
                            break
                        shards, samples = _fetch_csp_shards(
                            alt_csp, indices, iteration_id, live_cfg, None)
                        total = sum(len(v) for v in shards.values())
                        all_enc_shards.update(shards)
                        dl_metrics[alt_csp] = perf_stats(samples, total)
                        completed_csps.append(alt_csp)
                    except Exception:
                        pass

    # Reconstruct master key: V4/V5 — fetch share from each of 2 online CSPs
    final_online = registry.online_csps()
    shares_vals  = []
    for csp_i, csp_name in enumerate(CSP_NAMES):
        if csp_name in final_online and len(shares_vals) < 2:
            try:
                val = _fetch_shamir_share_direct(csp_name, csp_i, iteration_id, live_cfg)
                shares_vals.append((csp_i + 1, val))
            except Exception:
                pass

    if len(shares_vals) < 2:
        raise RuntimeError('Could not retrieve 2 Shamir shares for reconstruction')

    mk = shamir_reconstruct(shares_vals)

    # Decrypt shards
    plain_shards: dict[int, bytes] = {}
    for idx, enc_blob in all_enc_shards.items():
        key = derive_key(mk, idx)
        plain_shards[idx] = aes_decrypt(key, enc_blob)

    plaintext = rs_decode(plain_shards)
    wall_ms   = (time.perf_counter() - t_wall_0) * 1000

    return plaintext, dl_metrics, wall_ms, detection_source

# ══════════════════════════════════════════════════════════════════════════════
# Cleanup
# ══════════════════════════════════════════════════════════════════════════════
def cleanup_objects(iteration_id: str, live_cfg: dict):
    def del_csp(csp_name):
        try:
            cfg    = live_cfg[csp_name]
            client = make_client(csp_name, cfg)
            bucket = cfg['bucket']
            resp   = client.list_objects_v2(Bucket=bucket, Prefix=iteration_id + '/')
            keys   = [o['Key'] for o in resp.get('Contents', [])]
            if keys:
                client.delete_objects(
                    Bucket=bucket,
                    Delete={'Objects': [{'Key': k} for k in keys]})
        except Exception:
            pass
    threads = [threading.Thread(target=del_csp, args=(c,)) for c in CSP_NAMES]
    for t in threads: t.start()
    for t in threads: t.join()

# ══════════════════════════════════════════════════════════════════════════════
# Security audit (per V4 requirement)
# ══════════════════════════════════════════════════════════════════════════════
def security_audit(iteration_id: str, live_cfg: dict) -> dict:
    """
    Verify per-CSP security properties:
      shares_held          : exactly 1 (the CSP's own share)
      can_rebuild_master_key: False (1 share < k=2 threshold)
      can_decrypt_alone    : False (no master key → no shard keys)
    """
    audit = {}
    for csp_i, csp_name in enumerate(CSP_NAMES):
        cfg    = live_cfg[csp_name]
        client = make_client(csp_name, cfg)
        bucket = cfg['bucket']
        try:
            # Count share objects belonging to this CSP
            resp   = client.list_objects_v2(Bucket=bucket, Prefix=f'{iteration_id}/shamir_share_{csp_i}')
            held   = len(resp.get('Contents', []))
            # Other CSPs' shares should NOT be here
            resp2  = client.list_objects_v2(Bucket=bucket, Prefix=f'{iteration_id}/shamir_share_')
            all_sh = [o['Key'] for o in resp2.get('Contents', [])]
            foreign = [k for k in all_sh if not k.endswith(f'shamir_share_{csp_i}')]
        except Exception:
            held    = -1
            foreign = []

        audit[csp_name] = {
            'shares_held':            held,
            'foreign_shares':         len(foreign),
            'can_rebuild_master_key': held >= 2,   # False when held=1
            'can_decrypt_alone':      held >= 2,   # False when held=1
            'pass':                   held == 1 and len(foreign) == 0,
        }
    return audit

# ══════════════════════════════════════════════════════════════════════════════
# Single iteration
# ══════════════════════════════════════════════════════════════════════════════
def run_iteration(file_size_mb: int, iter_num: int, offline_csp: str,
                  save_pcap: bool = False):
    """
    Steps:
      1.  Generate random plaintext
      2.  Build per-iteration live config; start HealthRegistry
      3.  Upload (RS+AES+Shamir, parallel intra-CSP)
      4.  Normal download (all 3 CSPs) → integrity check
      5.  Security audit (verify 1 share per CSP)
      6.  Block offline_csp endpoint in live_cfg
      7.  Stale-registry download (contacts offline_csp first → passive detection)
      8.  Wait for registry to detect offline_csp via probe
      9.  Degraded download (2 remaining CSPs)
     10.  Restore endpoint; measure registry recovery time
     11.  Stop registry; cleanup objects; return result
    """
    iter_id  = f'it{iter_num:03d}_{file_size_mb}mb'
    print(f'  iter {iter_num:>3d}  {file_size_mb:>4d} MB  offline={offline_csp}',
          end='', flush=True)

    plaintext = secrets.token_bytes(file_size_mb * 1024 * 1024)
    live_cfg  = build_live_cfg()

    # Step 2: HealthRegistry
    reg = HealthRegistry(live_cfg)
    reg.start()

    # Step 3: Upload
    t_up0 = time.perf_counter()
    pre_hash, manifest, up_metrics, up_wall = nss_rs_upload(
        plaintext, iter_id, live_cfg, pcap_save=save_pcap)
    up_wall = (time.perf_counter() - t_up0) * 1000

    # Step 4: Normal download
    t_ndl0 = time.perf_counter()
    dl_plain, dl_metrics_norm, ndl_wall, _ = nss_rs_download(
        iter_id, live_cfg, reg, pcap_save=save_pcap, mode='normal')
    ndl_wall = (time.perf_counter() - t_ndl0) * 1000
    integrity_normal = (sha256(dl_plain) == pre_hash)

    # Step 5: Security audit
    audit = security_audit(iter_id, live_cfg)

    # Step 6: Block offline_csp
    t_block = time.time()
    block_csp(offline_csp, live_cfg)
    reg._cfg[offline_csp]['endpoint'] = 'http://0.0.0.0:1'

    # Step 7: Stale-registry download — contacts offline_csp first
    t_stl0 = time.perf_counter()
    try:
        stl_plain, dl_metrics_stl, stl_wall, det_source = nss_rs_download(
            iter_id, live_cfg, reg, pcap_save=False, mode='stale')
        integrity_stale = (sha256(stl_plain) == pre_hash)
    except Exception as e:
        stl_plain = None
        stl_wall  = (time.perf_counter() - t_stl0) * 1000
        integrity_stale = False
        det_source = 'passive'
        dl_metrics_stl = {}

    # Detection latency (from block to first registry update)
    det_time, det_source_reg = reg.detection_info(offline_csp)
    if det_source_reg is not None:
        det_source = det_source_reg
    if det_time is not None:
        det_ms = max(0.0, (det_time - t_block) * 1000)
    else:
        det_ms = None   # not yet detected

    # Step 8: Wait for registry probe to confirm
    wait_deadline = time.time() + BG_HC_INTERVAL * 2 + 2.0
    while time.time() < wait_deadline:
        time.sleep(0.5)
        if offline_csp not in reg.online_csps():
            break

    # Step 9: Degraded download
    t_dgr0 = time.perf_counter()
    dgr_plain, dl_metrics_dgr, dgr_wall, _ = nss_rs_download(
        iter_id, live_cfg, reg, pcap_save=False, mode='degraded')
    dgr_wall = (time.perf_counter() - t_dgr0) * 1000
    integrity_degraded = (sha256(dgr_plain) == pre_hash)

    # Step 10: Restore + recovery time
    unblock_csp(offline_csp, live_cfg)
    reg._cfg[offline_csp]['endpoint'] = CLOUDS[offline_csp]['endpoint']
    t_restore = time.time()
    rec_deadline = t_restore + BG_HC_INTERVAL * 3
    rec_ms = None
    while time.time() < rec_deadline:
        time.sleep(0.5)
        if offline_csp in reg.online_csps():
            rec_ms = (time.time() - t_restore) * 1000
            break

    # Step 11
    reg.stop()

    # Throughput per CSP (upload wall time → per-provider MB/s)
    shard_mb = file_size_mb / RS_K
    jp_mbps = round(up_metrics.get('Japan', {}).get('throughput_mbps', 0), 2)
    ap_mbps = round(up_metrics.get('APAC',  {}).get('throughput_mbps', 0), 2)
    us_mbps = round(up_metrics.get('US',    {}).get('throughput_mbps', 0), 2)

    audit_pass = all(v['pass'] for v in audit.values())
    ok = integrity_normal and integrity_stale and integrity_degraded and audit_pass

    result = {
        # Report-compatible flat fields
        'sz':    file_size_mb,
        'it':    iter_num,
        'off':   offline_csp,
        'up':    round(up_wall   / 1000, 2),
        'ndl':   round(ndl_wall  / 1000, 2),
        'stl':   round(stl_wall  / 1000, 2) if stl_wall else None,
        'dgr':   round(dgr_wall  / 1000, 2),
        'det':   round(det_ms, 1) if det_ms is not None else None,
        'rec':   round(rec_ms, 1) if rec_ms  is not None else None,
        'by':    det_source or 'unknown',
        'jp':    jp_mbps,
        'ap':    ap_mbps,
        'us':    us_mbps,
        'ok':    ok,
        # Detailed fields
        'integrity': {
            'normal':   integrity_normal,
            'stale':    integrity_stale,
            'degraded': integrity_degraded,
        },
        'security_audit': audit,
        'upload_metrics': up_metrics,
        'dl_metrics_normal':   dl_metrics_norm,
        'dl_metrics_stale':    dl_metrics_stl,
        'dl_metrics_degraded': dl_metrics_dgr,
        'storage': {
            'ratio':       round((RS_N / RS_K), 4),  # 1.5
            'overhead_pct': round(((RS_N / RS_K) - 1) * 100, 2),
        },
        'network_mode': ('tc_netem' if _TC_ACTIVE
                         else 'ipfw_dummynet' if _IPFW_ACTIVE
                         else 'python_latency'),
    }

    cleanup_objects(iter_id, live_cfg)

    mark = '✓' if ok else '✗'
    print(f'  up={up_wall/1000:>6.1f}s  ndl={ndl_wall/1000:>5.1f}s  '
          f'stl={stl_wall/1000:>5.1f}s  dgr={dgr_wall/1000:>5.1f}s  '
          f'J={jp_mbps:>5.1f}MB/s  A={ap_mbps:>5.1f}MB/s  U={us_mbps:>5.1f}MB/s  {mark}')
    return result

# ══════════════════════════════════════════════════════════════════════════════
# Main
# ══════════════════════════════════════════════════════════════════════════════
def main():
    global _PYTHON_LATENCY

    print('=' * 76)
    print('T10 local v5 — Reed-Solomon Erasure Coding with Throughput Optimisations')
    print('=' * 76)
    print(f'RS codec   : zfec k={RS_K} m={RS_M} n={RS_N}')
    print(f'CSPs       : {", ".join(CSP_NAMES)}')
    print(f'Network    : Japan {NET["Japan"]["delay_ms"]} ms / {NET["Japan"]["rate_mbit"]} Mbit')
    print(f'             APAC  {NET["APAC"]["delay_ms"]} ms / {NET["APAC"]["rate_mbit"]} Mbit')
    print(f'             US    {NET["US"]["delay_ms"]} ms / {NET["US"]["rate_mbit"]} Mbit')
    print(f'Results    : {RESULT_FILE}')
    print()

    # V5: TCP buffer tuning first (root required for sysctl)
    apply_tcp_tuning()

    # Set up network shaping
    if setup_tc_netem():
        setup_ifb_ingress()
        print('[network] tc netem+htb (egress) + ifb0 (ingress) active')
    elif setup_ipfw_dummynet():
        print('[network] ipfw dummynet active (FreeBSD)')
    else:
        _PYTHON_LATENCY = True
        print('[network] Python-level latency (no root/tc/ipfw)')
        print('          Note: bandwidth throttling not active in this mode.')

    import atexit
    atexit.register(teardown_network)

    all_results: dict[str, list] = {}

    try:
        for file_size_mb in FILE_SIZES:
            key = f'{file_size_mb}mb'
            all_results[key] = []
            print(f'\n── File size: {file_size_mb} MB ────────────────────────────────────────')

            for i in range(ITERATIONS):
                offline_csp = ERASURE_ROTATION[i]
                save_pcap   = (i == 0)
                result = run_iteration(file_size_mb, i + 1, offline_csp, save_pcap)
                all_results[key].append(result)

            RESULT_FILE.write_text(json.dumps(all_results, indent=2))
            print(f'  checkpoint → {RESULT_FILE}')

    except KeyboardInterrupt:
        print('\n[interrupted] Saving partial results...')
        RESULT_FILE.write_text(json.dumps(all_results, indent=2))

    finally:
        teardown_network()

    # Summary
    print('\n' + '=' * 76)
    print('SUMMARY')
    print('=' * 76)
    print(f'{"Size":>8}  {"Up (s)":>8}  {"Ndl (s)":>8}  {"Stl (s)":>8}  '
          f'{"Dgr (s)":>8}  {"J MB/s":>7}  {"A MB/s":>7}  {"U MB/s":>7}  {"OK":>6}')
    print('-' * 76)
    for sz in FILE_SIZES:
        rows = all_results.get(f'{sz}mb', [])
        if not rows:
            continue
        avg_up  = mean(r['up']  for r in rows)
        avg_ndl = mean(r['ndl'] for r in rows)
        avg_stl = mean(r['stl'] or 0 for r in rows)
        avg_dgr = mean(r['dgr'] for r in rows)
        avg_jp  = mean(r['jp']  for r in rows)
        avg_ap  = mean(r['ap']  for r in rows)
        avg_us  = mean(r['us']  for r in rows)
        ok      = sum(1 for r in rows if r['ok'])
        print(f'{sz:>6} MB  {avg_up:>8.1f}  {avg_ndl:>8.1f}  {avg_stl:>8.1f}  '
              f'{avg_dgr:>8.1f}  {avg_jp:>7.2f}  {avg_ap:>7.2f}  {avg_us:>7.2f}  '
              f'{ok:>3}/{len(rows)}')

    print(f'\nFull results: {RESULT_FILE}')
    print(f'pcap files  : {PCAP_DIR}')

if __name__ == '__main__':
    main()
