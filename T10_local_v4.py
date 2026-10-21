#!/usr/bin/env python3
"""
T10 local v4 — Data Availability via Reed-Solomon Erasure Coding
(v3 plus the original NSS key rotation, one share per CSP and realistic client behaviour)

Run:  sudo python3 T10_local_v4.py                 (30 iterations per size)
      sudo python3 T10_local_v4.py --iterations 9  (shorter run)
Three geographic tiers with controlled latency, jitter, and bandwidth.

Tiers
  Japan (CSP-J)   port 9000  2 ms   ±0.5 ms   1 Gbit/s  (same-region)
  APAC  (CSP-A)   port 9010  80 ms  ±5 ms     100 Mbit/s (Singapore-class)
  US    (CSP-U)   port 9020  180 ms ±10 ms    50 Mbit/s  (US East-class)

RS codec: zfec k=6 m=3 n=9  (any 2 of 3 CSPs → 6 shards → full reconstruction)
  CSP-J: data shards [0, 1] + parity shard [6]
  CSP-A: data shards [2, 3] + parity shard [7]
  CSP-U: data shards [4, 5] + parity shard [8]

Realistic client behaviour:
  long-lived health registry (background probes every BG_HC_INTERVAL s plus
  passive failure reports), so upload and download read a ready snapshot;
  upload pre-flight refuses placement when a CSP is down; download fails over
  to parity shards if a CSP dies mid-transfer; upload and download bandwidth
  both shaped (tc egress + IFB ingress); AES-GCM AAD binds shards to file/index.

Keys (original NSS design):
  independent random AES-256-GCM key per shard; MK = XOR of all 9 keys;
  MK Shamir-split (k=2, n=3), one share per CSP; each shard key stored at the
  two CSPs that do NOT hold that shard, never at the shard's own CSP.

Network control priority:
  1. tc netem + htb via iptables fw marks  (Linux, requires root + iproute2)
  2. ipfw dummynet pipes                   (FreeBSD / TrueNAS CORE, requires root)
  3. Python-level propagation delay + jitter (always works, no bandwidth throttle)

Capture:
  tcpdump -i any -s 0 -w <pcap>  per CSP per iteration
  Packets captured vs dropped reported from tcpdump stderr.
"""

import os, sys, time, json, math, signal, hashlib, secrets, struct, random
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
    _ZFEC = True
except ImportError:
    subprocess.run([sys.executable, '-m', 'pip', 'install', 'zfec',
                    '--quiet', '--break-system-packages'], check=True)
    import zfec
    _ZFEC = True

import boto3
from botocore.config import Config as BotoConfig
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes as crypto_hashes

# ══════════════════════════════════════════════════════════════════════════════
# Configuration
# ══════════════════════════════════════════════════════════════════════════════
SERVER       = "133.16.241.50"
ITERATIONS   = 30            # per file size, override with --iterations N
FILE_SIZES   = list(range(100, 1001, 100))   # MB: 100,200,...,1000
BG_HC_INTERVAL = 5.0        # seconds between health-check sweeps
HC_TIMEOUT     = 10.0       # per-probe timeout

# Outage simulation. A blocked CSP's endpoint is replaced with this address.
# 'http://0.0.0.0:1' gives an immediate connection refusal. A non-routable
# address such as 'http://10.255.255.1:9000' instead makes requests hang until
# HC_TIMEOUT, which is closer to a provider that silently stops responding.
BLOCK_ENDPOINT = 'http://0.0.0.0:1'

# Also measure a download that starts right after the outage, before the
# registry has noticed it (stale registry). The client then discovers the
# failure itself, reports it to the registry and fails over to the other CSPs.
MEASURE_STALE_FAILOVER = True

# Reed-Solomon: k=6 data shards, m=3 parity shards, n=9 total
# Any k=6 available shards are enough to reconstruct the original k data shards.
RS_K = 6
RS_M = 3
RS_N = 9   # = RS_K + RS_M

# Which shards live on which CSP: 2 data + 1 parity each
SHARD_LAYOUT = {
    'Japan': {'data': [0, 1], 'parity': [6]},
    'APAC':  {'data': [2, 3], 'parity': [7]},
    'US':    {'data': [4, 5], 'parity': [8]},
}
# Flat mapping: shard_index → CSP name
SHARD_HOME = {}
for _csp, _layout in SHARD_LAYOUT.items():
    for _i in _layout['data'] + _layout['parity']:
        SHARD_HOME[_i] = _csp

# Network profiles (delay = one-way propagation; jitter = Gaussian σ)
NET = {
    'Japan': {'delay_ms':   2, 'jitter_ms': 0.5,  'rate_mbit': 1000},
    'APAC':  {'delay_ms':  80, 'jitter_ms': 5.0,  'rate_mbit':  100},
    'US':    {'delay_ms': 180, 'jitter_ms': 10.0, 'rate_mbit':   50},
}

CLOUDS = {
    'Japan': {'endpoint': f'http://{SERVER}:9000', 'port': 9000,
              'access_key': 'minioadmin-aws', 'secret_key': 'NestedSSS_AWS_2025!',
              'bucket': 'truenas-s3-01'},
    'APAC':  {'endpoint': f'http://{SERVER}:9010', 'port': 9010,
              'access_key': 'minioadmin-gcp', 'secret_key': 'NestedSSS_GCP_2025!',
              'bucket': 'truenas-s3-02'},
    'US':    {'endpoint': f'http://{SERVER}:9020', 'port': 9020,
              'access_key': 'minioadmin-azure', 'secret_key': 'NestedSSS_Azure_2025!',
              'bucket': 'truenas-s3-03'},
}

CSP_NAMES = list(CLOUDS.keys())               # ['Japan', 'APAC', 'US']
def offline_csp_for(i: int) -> str:
    """CSP taken offline in iteration i, rotating Japan, APAC, US."""
    return CSP_NAMES[i % 3]

# Shamir threshold for the master key (k=2 of n=3)
SHAMIR_K = 2

# Key scheme (original NSS design, src/core/nested_sss.py):
#   * each of the 9 shards gets its own independent random AES-256 key K_i
#   * master key MK = K_0 XOR K_1 XOR ... XOR K_8
#   * MK is split with Shamir (k=2, n=3); each CSP stores exactly ONE share
#   * key rotation: K_i is NEVER stored at the CSP that stores shard i
#
# Because the K_i are independent, MK cannot regenerate them; MK is used to
# verify that the recovered keys are the complete, untampered key set.
# For Reed-Solomon recovery to work with any one CSP offline, every key the
# two surviving CSPs need must still be reachable. With one copy per key that
# is impossible (whichever CSP holds it may be the one that is offline), so
# each K_i is stored at BOTH CSPs that do not hold shard i. That is the only
# placement that keeps every key off its shard's CSP and survives any outage.
def key_holders(shard_idx: int) -> list[str]:
    """CSPs that store the key for shard_idx: every CSP except its owner."""
    return [c for c in CSP_NAMES if c != SHARD_HOME[shard_idx]]

PCAP_DIR  = pathlib.Path('/tmp/t10v4_pcap')
PCAP_DIR.mkdir(exist_ok=True)
# Results go next to the script (not /tmp, which is cleared on reboot)
RESULT_DIR  = pathlib.Path(__file__).resolve().parent / 'results'
RESULT_DIR.mkdir(exist_ok=True)
RESULT_FILE = RESULT_DIR / 'T10_local_v4_results.json'

P = 2**521 - 1   # Mersenne prime M521 — larger than any 256-bit secret, no truncation

# ══════════════════════════════════════════════════════════════════════════════
# Network latency control
# ══════════════════════════════════════════════════════════════════════════════
_TC_ACTIVE    = False
_IPFW_ACTIVE  = False

def _run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)

def _detect_interface():
    """Return the network interface used to reach SERVER."""
    r = _run(['ip', 'route', 'get', SERVER])
    for i, w in enumerate(r.stdout.split()):
        if w == 'dev' and i + 1 < len(r.stdout.split()):
            return r.stdout.split()[i + 1]
    return 'lo'

def setup_tc_netem():
    """
    Apply per-port latency + bandwidth shaping using tc htb + netem.
    Requires: Linux, iproute2, iptables, root privileges.
    Returns True on success.
    """
    global _TC_ACTIVE
    if os.geteuid() != 0:
        return False
    if _run(['which', 'tc']).returncode != 0:
        return False
    if _run(['which', 'iptables']).returncode != 0:
        return False

    iface = _detect_interface()
    print(f'[tc] Applying netem+htb on interface {iface}')

    # Clean slate
    _run(['tc', 'qdisc', 'del', 'dev', iface, 'root'])
    for chain in ['OUTPUT']:
        for port in [9000, 9010, 9020]:
            _run(['iptables', '-t', 'mangle', '-D', chain, '-p', 'tcp',
                  '--dport', str(port), '-j', 'MARK', '--set-mark', str(port)])
            _run(['iptables', '-t', 'mangle', '-D', chain, '-p', 'tcp',
                  '--sport', str(port), '-j', 'MARK', '--set-mark', str(port)])

    # htb root
    _run(['tc', 'qdisc', 'add', 'dev', iface, 'root', 'handle', '1:', 'htb',
          'default', '99'], check=True)
    _run(['tc', 'class', 'add', 'dev', iface, 'parent', '1:', 'classid', '1:99',
          'htb', 'rate', '10gbit'])

    profile_map = {9000: ('Japan', '1:10', '10:'), 9010: ('APAC', '1:20', '20:'), 9020: ('US', '1:30', '30:')}
    for port, (csp, classid, handle) in profile_map.items():
        p     = NET[csp]
        rate  = f"{p['rate_mbit']}mbit"
        delay = f"{p['delay_ms']}ms"
        jit   = f"{p['jitter_ms']}ms"
        mark  = port   # reuse port number as fw mark

        # htb class (bandwidth cap)
        _run(['tc', 'class', 'add', 'dev', iface, 'parent', '1:',
              'classid', classid, 'htb', 'rate', rate, 'burst', '64k'])
        # netem leaf (delay + jitter with normal distribution)
        _run(['tc', 'qdisc', 'add', 'dev', iface, 'parent', classid,
              'handle', handle, 'netem', 'delay', delay, jit, 'distribution', 'normal'])
        # iptables marks: both directions (client→MinIO and MinIO→client)
        _run(['iptables', '-t', 'mangle', '-A', 'OUTPUT', '-p', 'tcp',
              '--dport', str(port), '-j', 'MARK', '--set-mark', str(mark)])
        _run(['iptables', '-t', 'mangle', '-A', 'OUTPUT', '-p', 'tcp',
              '--sport', str(port), '-j', 'MARK', '--set-mark', str(mark)])
        # tc filter matching fw mark
        _run(['tc', 'filter', 'add', 'dev', iface, 'parent', '1:',
              'handle', str(mark), 'fw', 'classid', classid])

    _TC_ACTIVE = True
    print('[tc] netem+htb rules active (upload direction)')
    setup_tc_ingress(iface)
    return True

_TC_INGRESS = False
IFB_DEV = 'ifb0'

def setup_tc_ingress(iface: str) -> bool:
    """
    Cap DOWNLOAD bandwidth per CSP as well. Egress rules only shape traffic the
    client sends, so without this, data coming back from MinIO is not limited.
    Incoming packets are redirected to an IFB device and shaped there by source
    port. Delay is applied once on egress, so the RTT stays as configured.
    """
    global _TC_INGRESS
    _run(['modprobe', 'ifb'])
    if _run(['ip', 'link', 'show', IFB_DEV]).returncode != 0:
        if _run(['ip', 'link', 'add', IFB_DEV, 'type', 'ifb']).returncode != 0:
            print('[tc] ingress shaping unavailable (no ifb), downloads NOT bandwidth capped')
            return False
    _run(['ip', 'link', 'set', IFB_DEV, 'up'])
    _run(['tc', 'qdisc', 'del', 'dev', iface, 'ingress'])
    _run(['tc', 'qdisc', 'del', 'dev', IFB_DEV, 'root'])
    steps = [
        ['tc', 'qdisc', 'add', 'dev', iface, 'handle', 'ffff:', 'ingress'],
        ['tc', 'filter', 'add', 'dev', iface, 'parent', 'ffff:', 'protocol', 'ip',
         'u32', 'match', 'u32', '0', '0', 'action', 'mirred', 'egress',
         'redirect', 'dev', IFB_DEV],
        ['tc', 'qdisc', 'add', 'dev', IFB_DEV, 'root', 'handle', '1:', 'htb', 'default', '99'],
        ['tc', 'class', 'add', 'dev', IFB_DEV, 'parent', '1:', 'classid', '1:99',
         'htb', 'rate', '10gbit'],
    ]
    for port, (csp, classid) in {9000: ('Japan', '1:10'), 9010: ('APAC', '1:20'),
                                 9020: ('US', '1:30')}.items():
        rate = f"{NET[csp]['rate_mbit']}mbit"
        steps.append(['tc', 'class', 'add', 'dev', IFB_DEV, 'parent', '1:',
                      'classid', classid, 'htb', 'rate', rate, 'burst', '64k'])
        steps.append(['tc', 'filter', 'add', 'dev', IFB_DEV, 'parent', '1:',
                      'protocol', 'ip', 'prio', '1', 'u32',
                      'match', 'ip', 'sport', str(port), '0xffff', 'flowid', classid])
    for cmd in steps:
        r = _run(cmd)
        if r.returncode != 0:
            print(f'[tc] ingress shaping failed at: {" ".join(cmd)}')
            print(f'     {r.stderr.strip()}')
            print('[tc] downloads NOT bandwidth capped')
            _run(['tc', 'qdisc', 'del', 'dev', iface, 'ingress'])
            return False
    _TC_INGRESS = True
    print('[tc] ingress shaping active (download direction)')
    return True

def setup_ipfw_dummynet():
    """
    Apply per-port latency + bandwidth using ipfw dummynet (FreeBSD / TrueNAS CORE).
    Returns True on success.
    """
    global _IPFW_ACTIVE
    if os.geteuid() != 0:
        return False
    if _run(['which', 'ipfw']).returncode != 0:
        return False

    print('[ipfw] Applying dummynet pipes')
    _run(['ipfw', '-q', 'flush'])
    _run(['ipfw', '-q', 'pipe', 'flush'])

    pipe_map = {9000: ('Japan', 1), 9010: ('APAC', 2), 9020: ('US', 3)}
    for port, (csp, pipe_id) in pipe_map.items():
        p = NET[csp]
        _run(['ipfw', 'pipe', str(pipe_id), 'config',
              'delay', f"{p['delay_ms']}ms",
              'bw', f"{p['rate_mbit']}Mbit/s"])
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
        if _TC_INGRESS:
            _run(['tc', 'qdisc', 'del', 'dev', IFB_DEV, 'root'])
        for port in [9000, 9010, 9020]:
            for direction in ['dport', 'sport']:
                _run(['iptables', '-t', 'mangle', '-D', 'OUTPUT', '-p', 'tcp',
                      f'--{direction}', str(port), '-j', 'MARK', '--set-mark', str(port)])
        print('[tc] rules removed')
    if _IPFW_ACTIVE:
        _run(['ipfw', '-q', 'flush'])
        _run(['ipfw', '-q', 'pipe', 'flush'])
        print('[ipfw] rules removed')

# Python-level latency injector (fallback when tc/ipfw unavailable)
_PYTHON_LATENCY = False

def _inject_latency(csp_name):
    """Sleep to simulate one-way propagation delay with Gaussian jitter."""
    p   = NET[csp_name]
    d   = p['delay_ms'] / 1000.0
    j   = p['jitter_ms'] / 1000.0
    delay = max(0.0, random.gauss(d, j))
    time.sleep(delay)
    return delay * 1000.0  # ms

# ══════════════════════════════════════════════════════════════════════════════
# Cryptography helpers
# ══════════════════════════════════════════════════════════════════════════════
def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()

def xor_keys(keys: list[bytes]) -> bytes:
    """Master key MK = K_0 XOR K_1 XOR ... XOR K_8 (original NSS design)."""
    out = bytearray(32)
    for k in keys:
        for j in range(32):
            out[j] ^= k[j]
    return bytes(out)

def aes_encrypt(key: bytes, plaintext: bytes, aad: bytes):
    """AES-256-GCM. aad binds the ciphertext to its file id and shard index."""
    nonce = secrets.token_bytes(12)
    ct    = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce + ct

def aes_decrypt(key: bytes, blob: bytes, aad: bytes):
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad)

def shard_aad(iteration_id: str, idx: int) -> bytes:
    return f'{iteration_id}:shard:{idx}'.encode()

# ── Shamir secret sharing over GF(p) ─────────────────────────────────────────
def _pow_mod(base, exp, mod):
    return pow(base, exp, mod)

def shamir_split(secret: bytes) -> list[tuple[int,int]]:
    """Split 32-byte secret into 3 shares; any 2 reconstruct (k=2, n=3)."""
    s  = int.from_bytes(secret, 'big') % P
    a1 = secrets.randbelow(P)
    poly = lambda x: (s + a1 * x) % P
    return [(i, poly(i)) for i in range(1, 4)]

def shamir_reconstruct(shares: list[tuple[int,int]]) -> bytes:
    """Lagrange interpolation at x=0 over GF(P)."""
    x_vals = [s[0] for s in shares[:2]]
    y_vals = [s[1] for s in shares[:2]]
    x0, y0 = x_vals[0], y_vals[0]
    x1, y1 = x_vals[1], y_vals[1]
    num  = (-x1 * y0 + x0 * y1) % P
    den  = (x0 - x1) % P
    val  = (num * pow(den, P - 2, P)) % P
    return val.to_bytes(32, 'big')  # secret was 32 bytes; M521>2^256 guarantees val<2^256

# ══════════════════════════════════════════════════════════════════════════════
# Reed-Solomon erasure coding  (zfec k=6, n=9)
# ══════════════════════════════════════════════════════════════════════════════
def rs_encode(data: bytes) -> list[bytes]:
    """
    Encode `data` into RS_N=9 equal-length shards using GF(2^8) RS codes.
    Any RS_K=6 shards are sufficient to decode.
    """
    enc = zfec.Encoder(RS_K, RS_N)
    # Pad data so it is divisible into RS_K equal chunks
    pad  = (RS_K - len(data) % RS_K) % RS_K
    blob = data + b'\x00' * pad
    chunk_size = len(blob) // RS_K
    chunks = [blob[i * chunk_size:(i + 1) * chunk_size] for i in range(RS_K)]
    shards = enc.encode(chunks)   # list of RS_N bytes objects
    # Embed original length + pad in each shard header (8 bytes)
    # Header: 8-byte original length (Q) + 4-byte pad length (I) = 12 bytes total
    header = struct.pack('>QI', len(data), pad)
    return [header + s for s in shards]

_HDR = 12  # struct.calcsize('>QI') = 12 bytes

def rs_decode(available: dict[int, bytes]) -> bytes:
    """
    Decode from available shards.  `available` maps shard_index → shard_bytes.
    Requires at least RS_K=6 entries.
    """
    if len(available) < RS_K:
        raise ValueError(f'RS decode needs {RS_K} shards, got {len(available)}')
    # Use first RS_K available shards
    pairs   = sorted(available.items())[:RS_K]
    indices = [p[0] for p in pairs]
    shards  = [p[1][_HDR:] for p in pairs]   # strip 12-byte header
    # Recover original length + pad from any shard header
    orig_len, pad = struct.unpack('>QI', pairs[0][1][:_HDR])
    dec    = zfec.Decoder(RS_K, RS_N)
    chunks = dec.decode(shards, indices)
    blob   = b''.join(chunks)
    return blob[:orig_len]   # strip padding

# ══════════════════════════════════════════════════════════════════════════════
# S3 client factory with latency injection wrapper
# ══════════════════════════════════════════════════════════════════════════════
def make_client(csp_name: str, cfg: dict):
    return boto3.client(
        's3',
        endpoint_url      = cfg['endpoint'],
        aws_access_key_id = cfg['access_key'],
        aws_secret_access_key = cfg['secret_key'],
        config = BotoConfig(
            retries           = {'max_attempts': 1, 'mode': 'standard'},
            connect_timeout   = HC_TIMEOUT,
            read_timeout      = 120,
        ),
        region_name = 'us-east-1',
    )

def _timed_put(client, bucket, key, body, csp_name, latency_samples):
    """Upload one object; inject Python-level latency; record sample."""
    injected = 0.0
    if _PYTHON_LATENCY:
        injected = _inject_latency(csp_name)
    t0    = time.perf_counter()
    client.put_object(Bucket=bucket, Key=key, Body=body)
    rtt   = (time.perf_counter() - t0) * 1000 + injected
    latency_samples.append(rtt)
    return len(body), rtt

def _timed_get(client, bucket, key, csp_name, latency_samples):
    """Download one object; inject Python-level latency; record sample."""
    injected = 0.0
    if _PYTHON_LATENCY:
        injected = _inject_latency(csp_name)
    t0   = time.perf_counter()
    resp = client.get_object(Bucket=bucket, Key=key)
    data = resp['Body'].read()
    rtt  = (time.perf_counter() - t0) * 1000 + injected
    latency_samples.append(rtt)
    return data, rtt

# ══════════════════════════════════════════════════════════════════════════════
# tcpdump capture
# ══════════════════════════════════════════════════════════════════════════════
class PcapCapture:
    """
    Runs tcpdump in background during a test section.
    Usage:
        with PcapCapture('Japan', port=9000, pcap_file='/tmp/x.pcap') as cap:
            ... transfer ...
        stats = cap.stats   # {'captured': N, 'dropped': M, 'file': path}
    """

    def __init__(self, csp_name: str, port: int, pcap_file: str | None):
        self.csp_name  = csp_name
        self.port      = port
        self.pcap_file = pcap_file
        self.stats     = {'captured': None, 'dropped': None, 'file': pcap_file}
        self._proc     = None
        self._has_tcpdump = shutil.which('tcpdump') is not None

    def __enter__(self):
        if not self._has_tcpdump:
            return self
        output = self.pcap_file or '/dev/null'
        cmd = [
            'tcpdump', '-i', 'any',
            '-s', '0',          # full packet capture (snaplen = max)
            '-w', output,
            '-n',               # no hostname resolution
            f'port {self.port}',
        ]
        self._proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        time.sleep(0.15)   # let tcpdump initialise
        return self

    def __exit__(self, *_):
        if self._proc is None:
            return
        self._proc.send_signal(signal.SIGINT)
        try:
            _, stderr = self._proc.communicate(timeout=8)
            self._parse_stats(stderr.decode('utf-8', errors='replace'))
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self._proc.communicate()

    def _parse_stats(self, stderr: str):
        """Extract captured/dropped counts from tcpdump summary."""
        captured = dropped = 0
        for line in stderr.splitlines():
            line = line.strip()
            # "N packets captured"
            if 'captured' in line:
                try:
                    captured = int(line.split()[0])
                except ValueError:
                    pass
            # "N packets dropped by kernel"  or  "N dropped"
            if 'dropped' in line:
                try:
                    dropped = int(line.split()[0])
                except ValueError:
                    pass
        self.stats = {
            'captured': captured,
            'dropped':  dropped,
            'file':     self.pcap_file,
        }

# ══════════════════════════════════════════════════════════════════════════════
# Throughput + jitter helpers
# ══════════════════════════════════════════════════════════════════════════════
def throughput_mbps(bytes_transferred: int, elapsed_ms: float) -> float:
    if elapsed_ms <= 0:
        return 0.0
    return (bytes_transferred / 1e6) / (elapsed_ms / 1000.0)

def jitter_ms(latency_samples: list[float]) -> float:
    """Jitter = standard deviation of per-request RTTs (RFC 3550 definition)."""
    if len(latency_samples) < 2:
        return 0.0
    return stdev(latency_samples)

def perf_stats(latency_samples: list[float], total_bytes: int):
    """Return dict with mean, median, min, max, jitter, throughput."""
    if not latency_samples:
        return {}
    total_ms = sum(latency_samples)
    return {
        'mean_ms':       round(mean(latency_samples), 2),
        'median_ms':     round(median(latency_samples), 2),
        'min_ms':        round(min(latency_samples), 2),
        'max_ms':        round(max(latency_samples), 2),
        'jitter_ms':     round(jitter_ms(latency_samples), 2),
        'throughput_mbps': round(throughput_mbps(total_bytes, total_ms), 2),
        'samples':       len(latency_samples),
    }

# ══════════════════════════════════════════════════════════════════════════════
# Background Health Registry
# ══════════════════════════════════════════════════════════════════════════════
class HealthRegistry:
    """
    Long-lived background view of which CSPs are reachable, as a real client
    library would keep it. Upload and download read the latest snapshot
    instantly instead of probing at request time.

    Two signals update it:
      active   a sweep probes every CSP every BG_HC_INTERVAL seconds
      passive  a failed transfer calls report_failure(), which marks the CSP
               offline at once; the next successful probe brings it back
    Any HTTP response (including 403 for an unauthenticated probe) counts as
    online. Only connection errors and timeouts count as offline.
    """
    def __init__(self, live_cfg: dict):
        self._cfg      = live_cfg
        self._lock     = threading.Lock()
        self._status   = {c: True for c in live_cfg}
        self._latency  = {c: 0.0  for c in live_cfg}
        self._checked  = {c: 0.0  for c in live_cfg}     # time of last probe
        self._changed  = {c: time.time() for c in live_cfg}
        self._source   = {c: 'probe' for c in live_cfg}  # what set the status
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

    def snapshot_age_ms(self) -> float:
        """How old the oldest probe result in the snapshot is."""
        with self._lock:
            return (time.time() - min(self._checked.values())) * 1000

    def status_info(self, cname: str) -> dict:
        with self._lock:
            return {'online': self._status[cname], 'source': self._source[cname],
                    'changed_at': self._changed[cname]}

    def report_failure(self, cname: str):
        """Passive signal from a failed transfer: mark offline immediately."""
        with self._lock:
            if self._status[cname]:
                self._status[cname]  = False
                self._changed[cname] = time.time()
                self._source[cname]  = 'passive'

    def wait_until(self, cname: str, online: bool, timeout: float) -> float | None:
        """Wait until the registry shows cname as online/offline. Returns ms or None."""
        t0 = time.time()
        while time.time() - t0 < timeout:
            if self.read()[0][cname] == online:
                return (time.time() - t0) * 1000
            time.sleep(0.1)
        return None

    def _probe_one(self, cname: str):
        import urllib.request, urllib.error
        ep  = self._cfg[cname]['endpoint']
        bkt = self._cfg[cname]['bucket']
        t0  = time.perf_counter()
        try:
            req = urllib.request.Request(f'{ep}/{bkt}', method='HEAD')
            urllib.request.urlopen(req, timeout=HC_TIMEOUT)
            ok = True
        except urllib.error.HTTPError:
            ok = True            # server answered (e.g. 403), so it is up
        except Exception:
            ok = False           # refused, unreachable or timed out
        lat = (time.perf_counter() - t0) * 1000
        with self._lock:
            if ok != self._status[cname]:          # only a CHANGE updates who detected it
                self._changed[cname] = time.time()
                self._source[cname]  = 'probe'
            self._status[cname]  = ok
            self._latency[cname] = lat
            self._checked[cname] = time.time()

    def _sweep(self):
        threads = [threading.Thread(target=self._probe_one, args=(c,))
                   for c in self._cfg]
        for t in threads: t.start()
        for t in threads: t.join()

    def _loop(self):
        self._sweep()
        self._ready.set()
        while not self._stop_evt.wait(timeout=BG_HC_INTERVAL):
            self._sweep()

# ══════════════════════════════════════════════════════════════════════════════
# Live config (mutable per iteration to simulate CSP blocking)
# ══════════════════════════════════════════════════════════════════════════════
def build_live_cfg():
    return {c: dict(CLOUDS[c]) for c in CSP_NAMES}

def block_csp(name: str, live_cfg: dict):
    live_cfg[name]['endpoint'] = BLOCK_ENDPOINT

def unblock_csp(name: str, live_cfg: dict):
    live_cfg[name]['endpoint'] = CLOUDS[name]['endpoint']

# ══════════════════════════════════════════════════════════════════════════════
# Upload (RS-encoded, AES-256-GCM encrypted, Shamir key-split)
# ══════════════════════════════════════════════════════════════════════════════
def nss_rs_upload(plaintext: bytes, iteration_id: str, live_cfg: dict,
                  registry: 'HealthRegistry', pcap_save: bool = False):
    """
    1. SHA-256 pre-hash
    2. RS-encode plaintext → 9 shards (6 data + 3 parity)
    3. Generate an independent random AES-256 key per shard; AES-256-GCM encrypt
    4. MK = XOR of all 9 shard keys; Shamir-split MK into 3 shares (k=2)
    5. Each CSP stores: its 3 encrypted shards, exactly ONE Shamir share (its
       own), and the keys of every shard it does NOT store (key rotation)
    Pre-flight: the placement needs all 3 CSPs. Their state is read from the
    health registry snapshot (no probe at request time). If one is offline the
    upload is refused at once instead of failing part way through.
    Returns: (pre_hash, manifest, upload_metrics, wall_ms, shard_keys, stored_bytes)
    shard_keys is returned only so the test harness can run security_audit().
    """
    offline = [c for c in CSP_NAMES if c not in registry.online_csps()]
    if offline:
        raise RuntimeError(f'Upload refused: {offline} offline per health registry')

    pre_hash  = sha256(plaintext)
    rs_shards = rs_encode(plaintext)             # 9 shards (RS encoded)

    # Independent random key per shard, then MK = XOR of all keys
    shard_keys: dict[int, bytes] = {}
    encrypted_shards: dict[int, bytes] = {}
    for i, shard in enumerate(rs_shards):
        shard_keys[i] = secrets.token_bytes(32)
        encrypted_shards[i] = aes_encrypt(shard_keys[i], shard, shard_aad(iteration_id, i))
    mk     = xor_keys([shard_keys[i] for i in range(RS_N)])
    shares = shamir_split(mk)                    # [(1,val),(2,val),(3,val)]

    manifest  = {'iter': iteration_id, 'pre_hash': pre_hash.hex(),
                 'n_shards': RS_N, 'k': RS_K,
                 'shard_home': SHARD_HOME,
                 'shamir_shares': {}}

    upload_metrics: dict[str, dict] = {}

    def upload_csp(csp_name: str):
        cfg     = live_cfg[csp_name]
        client  = make_client(csp_name, cfg)
        bucket  = cfg['bucket']
        layout  = SHARD_LAYOUT[csp_name]
        samples = []          # shard transfers only (throughput, jitter)
        meta_samples = []     # small key / share objects, reported separately
        total_bytes = 0       # shard bytes
        meta_bytes  = 0       # key + share bytes
        port    = CLOUDS[csp_name]['port']
        pcap_f  = str(PCAP_DIR / f'{iteration_id}_{csp_name}_upload.pcap') \
                  if pcap_save else None

        with PcapCapture(csp_name, port, pcap_f) as cap:
            # Upload this CSP's owned shards (data + parity)
            for idx in layout['data'] + layout['parity']:
                blob = encrypted_shards[idx]
                key  = f'{iteration_id}/shard_{idx}'
                nbytes, rtt = _timed_put(client, bucket, key, blob,
                                         csp_name, samples)
                total_bytes += nbytes

            # Exactly ONE Shamir share per CSP: its own. Storing a second
            # share at any CSP would give it SHAMIR_K=2 shares, enough to
            # rebuild the master key alone.
            share_idx = CSP_NAMES.index(csp_name)  # 0/1/2
            share_val = shares[share_idx][1].to_bytes(66, 'big')  # M521 fits in 66 bytes
            n, _ = _timed_put(client, bucket, f'{iteration_id}/shamir_share_{share_idx}',
                              share_val, csp_name, meta_samples)
            meta_bytes += n

            # Key rotation: store keys only for shards held by OTHER CSPs
            for idx in range(RS_N):
                if csp_name in key_holders(idx):
                    n, _ = _timed_put(client, bucket, f'{iteration_id}/key_{idx}',
                                      shard_keys[idx], csp_name, meta_samples)
                    meta_bytes += n

        pcap_stats = cap.stats if shutil.which('tcpdump') else {'captured': None, 'dropped': None}
        stats = perf_stats(samples, total_bytes)
        stats['meta_ms'] = round(sum(meta_samples), 2)
        stats['stored_bytes'] = total_bytes + meta_bytes
        return csp_name, stats, pcap_stats

    t_wall_0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=3) as ex:
        futures = {ex.submit(upload_csp, c): c for c in CSP_NAMES}
        for f in as_completed(futures):
            try:
                csp, metrics, pcap = f.result()
            except Exception:
                registry.report_failure(futures[f])
                raise
            upload_metrics[csp] = {**metrics, 'pcap': pcap}
    wall_ms = (time.perf_counter() - t_wall_0) * 1000
    stored_bytes = sum(m['stored_bytes'] for m in upload_metrics.values())

    return pre_hash, manifest, upload_metrics, wall_ms, shard_keys, stored_bytes

# ══════════════════════════════════════════════════════════════════════════════
# Download (normal and degraded with RS reconstruction)
# ══════════════════════════════════════════════════════════════════════════════
def _get_small(csp_name: str, key: str, live_cfg: dict, samples: list[float]) -> bytes:
    cfg    = live_cfg[csp_name]
    client = make_client(csp_name, cfg)
    data, _ = _timed_get(client, cfg['bucket'], key, csp_name, samples)
    return data

def nss_rs_download(iteration_id: str, live_cfg: dict, registry: HealthRegistry,
                    pcap_save: bool = False):
    """
    Download and reconstruct from the online CSPs (needs at least 2).
      1. Read the online set from the health registry snapshot (no probing)
      2. Choose RS_K=6 shards, preferring data shards 0-5 (all 3 CSPs when online)
      3. In parallel per CSP: fetch its chosen shards, the shard keys it holds
         that are still missing, and its Shamir share (2 shares in total)
      4. If a CSP fails during the transfer: report it to the registry, keep
         what already arrived, and fetch the missing shards (parity), keys and
         share from the remaining CSPs (failover)
      5. MK from 2 Shamir shares; check MK == XOR of all 9 recovered keys
      6. AES-256-GCM decrypt the 6 shards (AAD checked), RS-decode
    Returns: (plaintext, dl_metrics, per_csp_pcap, wall_ms, key_set_verified, failover)
    failover lists the CSPs that failed during this download (empty normally).
    """
    enc_shards: dict[int, bytes] = {}
    keys:       dict[int, bytes] = {}
    shares_xy:  dict[str, tuple[int, int]] = {}
    dl_metrics: dict[str, dict] = {}
    per_csp_pcap: dict[str, dict] = {}
    failed: list[str] = []
    lock = threading.Lock()

    def fetch_csp(csp_name: str, todo: dict):
        cfg     = live_cfg[csp_name]
        client  = make_client(csp_name, cfg)
        bucket  = cfg['bucket']
        port    = CLOUDS[csp_name]['port']
        samples, meta_samples = [], []
        got_bytes = 0
        pcap_f  = str(PCAP_DIR / f'{iteration_id}_{csp_name}_dl.pcap') \
                  if pcap_save else None
        try:
            with PcapCapture(csp_name, port, pcap_f) as cap:
                for idx in todo['shards']:
                    data, _ = _timed_get(client, bucket, f'{iteration_id}/shard_{idx}',
                                         csp_name, samples)
                    got_bytes += len(data)
                    with lock: enc_shards[idx] = data
                for idx in todo['keys']:
                    k = _get_small(csp_name, f'{iteration_id}/key_{idx}', live_cfg, meta_samples)
                    with lock: keys[idx] = k
                if todo['share']:
                    x   = CSP_NAMES.index(csp_name)
                    raw = _get_small(csp_name, f'{iteration_id}/shamir_share_{x}',
                                     live_cfg, meta_samples)
                    with lock: shares_xy[csp_name] = (x + 1, int.from_bytes(raw, 'big'))
        except Exception:
            registry.report_failure(csp_name)      # passive health signal
            with lock: failed.append(csp_name)
            return
        stats = perf_stats(samples, got_bytes)
        stats['meta_ms'] = round(sum(meta_samples), 2)
        pcap = cap.stats if shutil.which('tcpdump') else {'captured': None, 'dropped': None}
        with lock:
            if csp_name in dl_metrics:          # second round: merge
                dl_metrics[csp_name]['failover_round'] = stats
            else:
                dl_metrics[csp_name] = stats
            per_csp_pcap[csp_name] = pcap

    t_wall_0 = time.perf_counter()
    for _round in range(2):                      # first attempt + one failover round
        online = [c for c in registry.online_csps() if c not in failed]
        if len(online) < 2:
            raise RuntimeError(f'Only {len(online)} CSP(s) reachable; need >= 2')

        # what is still missing
        reachable = {i: SHARD_HOME[i] for i in range(RS_N)
                     if SHARD_HOME[i] in online and i not in enc_shards}
        need      = RS_K - len(enc_shards)
        order     = sorted(reachable, key=lambda i: (i >= RS_K, i))
        plan = {c: {'shards': [], 'keys': [], 'share': False} for c in online}
        for idx in order[:max(need, 0)]:
            plan[SHARD_HOME[idx]]['shards'].append(idx)
        for idx in range(RS_N):
            if idx not in keys:
                holder = next((c for c in key_holders(idx) if c in online), None)
                if holder is None:
                    raise RuntimeError(f'No online holder for the key of shard {idx}')
                plan[holder]['keys'].append(idx)
        share_slots = SHAMIR_K - len(shares_xy)
        for c in online:
            if share_slots > 0 and c not in shares_xy:
                plan[c]['share'] = True
                share_slots -= 1

        jobs = {c: t for c, t in plan.items() if t['shards'] or t['keys'] or t['share']}
        if not jobs:
            break
        with ThreadPoolExecutor(max_workers=3) as ex:
            for f in as_completed([ex.submit(fetch_csp, c, t) for c, t in jobs.items()]):
                f.result()
        if (len(enc_shards) >= RS_K and len(keys) == RS_N
                and len(shares_xy) >= SHAMIR_K):
            break

    if len(enc_shards) < RS_K or len(keys) < RS_N or len(shares_xy) < SHAMIR_K:
        raise RuntimeError('Download could not collect enough shards, keys or shares')

    # MK from 2 shares; verify it binds the complete key set
    mk = shamir_reconstruct(sorted(shares_xy.values())[:SHAMIR_K])
    key_set_verified = (xor_keys([keys[i] for i in range(RS_N)]) == mk)
    if not key_set_verified:
        raise RuntimeError('Recovered shard keys do not match the master key')

    # decrypt (AAD binds each shard to this file and index) + RS decode
    use = sorted(enc_shards)[:RS_K]
    plain_shards = {i: aes_decrypt(keys[i], enc_shards[i], shard_aad(iteration_id, i))
                    for i in use}
    plaintext = rs_decode(plain_shards)
    wall_ms   = (time.perf_counter() - t_wall_0) * 1000

    return plaintext, dl_metrics, per_csp_pcap, wall_ms, key_set_verified, failed

# ══════════════════════════════════════════════════════════════════════════════
# Cleanup
# ══════════════════════════════════════════════════════════════════════════════
def security_audit(iteration_id: str, live_cfg: dict, shard_keys: dict[int, bytes]) -> dict:
    """
    Inspect what each CSP ACTUALLY stores for this iteration and check that
    no single CSP can rebuild the master key or decrypt any shard it stores.

    For each CSP:
      shares_held             Shamir shares in its bucket (must be < SHAMIR_K)
      key_indices_held        shard indices whose keys it stores
      holds_key_for_own_shard True if it stores a key for one of its own shards (must be False)
      stored_keys_valid       every stored key equals the real key of that shard
      can_decrypt_alone       can_rebuild_master_key OR holds_key_for_own_shard
    Overall:
      rotation_complete       each key is stored exactly at the CSPs other than its shard's
      single_csp_can_decrypt  True if ANY CSP can decrypt alone (must be False)
    Only the small share and key objects are read; shards are not downloaded.
    """
    report: dict = {'per_csp': {}}
    key_locations: dict[int, list[str]] = {}
    for csp in CSP_NAMES:
        cfg    = live_cfg[csp]
        client = make_client(csp, cfg)
        bucket = cfg['bucket']
        resp   = client.list_objects_v2(Bucket=bucket, Prefix=iteration_id + '/')
        names  = [o['Key'].split('/', 1)[1] for o in resp.get('Contents', [])]

        own_idx  = set(SHARD_LAYOUT[csp]['data'] + SHARD_LAYOUT[csp]['parity'])
        own_keys = {shard_keys[i] for i in own_idx}
        shares   = [n for n in names if n.startswith('shamir_share_')]
        key_idx  = sorted(int(n.split('_', 1)[1]) for n in names if n.startswith('key_'))

        keys_valid, holds_own_bytes = True, False
        for i in key_idx:
            key_locations.setdefault(i, []).append(csp)
            val = client.get_object(Bucket=bucket,
                                    Key=f'{iteration_id}/key_{i}')['Body'].read()
            if val != shard_keys[i]:
                keys_valid = False
            if val in own_keys:
                holds_own_bytes = True

        can_rebuild = len(shares) >= SHAMIR_K
        holds_own   = bool(own_idx & set(key_idx)) or holds_own_bytes
        report['per_csp'][csp] = {
            'shares_held':             len(shares),
            'key_indices_held':        key_idx,
            'own_shard_indices':       sorted(own_idx),
            'can_rebuild_master_key':  can_rebuild,
            'holds_key_for_own_shard': holds_own,
            'stored_keys_valid':       keys_valid,
            'can_decrypt_alone':       can_rebuild or holds_own,
        }

    expected = {i: key_holders(i) for i in range(RS_N)}
    report['rotation_complete'] = ({i: sorted(v) for i, v in key_locations.items()}
                                   == {i: sorted(v) for i, v in expected.items()})
    report['single_csp_can_decrypt'] = any(v['can_decrypt_alone']
                                           for v in report['per_csp'].values())
    report['passed'] = (report['rotation_complete']
                        and not report['single_csp_can_decrypt']
                        and all(v['stored_keys_valid'] for v in report['per_csp'].values()))
    return report

def cleanup_objects(iteration_id: str, live_cfg: dict):
    """Delete all uploaded objects for this iteration from all online CSPs."""
    def del_csp(csp_name):
        try:
            cfg    = live_cfg[csp_name]
            client = make_client(csp_name, cfg)
            bucket = cfg['bucket']
            resp   = client.list_objects_v2(Bucket=bucket, Prefix=iteration_id + '/')
            keys   = [o['Key'] for o in resp.get('Contents', [])]
            if keys:
                client.delete_objects(Bucket=bucket,
                    Delete={'Objects': [{'Key': k} for k in keys]})
        except Exception:
            pass
    threads = [threading.Thread(target=del_csp, args=(c,)) for c in CSP_NAMES]
    for t in threads: t.start()
    for t in threads: t.join()

# ══════════════════════════════════════════════════════════════════════════════
# Single iteration
# ══════════════════════════════════════════════════════════════════════════════
def run_iteration(file_size_mb: int, iter_num: int, offline_csp: str,
                  live_cfg: dict, reg: HealthRegistry,
                  save_pcap_this_iter: bool = False):
    """
    One iteration against a long-lived health registry (started once in main):
      1. Wait until the registry shows all 3 CSPs online (recovery from the
         previous iteration's outage), record snapshot age
      2. Upload: RS-encode, random key per shard, AES-256-GCM with AAD,
         MK = XOR of keys, Shamir split, key rotation; pre-flight from registry
      3. security_audit(): no single CSP can rebuild MK or decrypt its shards
      4. Normal download of data shards 0-5 from all 3 CSPs, verify SHA-256
      5. Outage: block offline_csp
      6. (MEASURE_STALE_FAILOVER) download immediately, before the registry has
         noticed: the client hits the dead CSP, reports it, and fails over
      7. Wait until the registry shows the CSP offline (detection time and
         whether a probe or the failed transfer detected it)
      8. Degraded download with the registry already aware, RS reconstruction
      9. Restore the CSP; the next iteration waits for the registry to see it
     10. Cleanup; return result dict
    """
    iter_id  = f'it{iter_num:03d}_{file_size_mb}mb'
    print(f'  iter {iter_num:>3d}  {file_size_mb:>4d} MB  offline={offline_csp}', end='', flush=True)

    plaintext = secrets.token_bytes(file_size_mb * 1024 * 1024)

    # 1. registry state before upload (no probing here)
    for c in CSP_NAMES:
        if reg.wait_until(c, True, BG_HC_INTERVAL * 3 + HC_TIMEOUT) is None:
            raise RuntimeError(f'{c} did not come back online')
    snapshot_age_ms = round(reg.snapshot_age_ms(), 1)
    _, hc_pre = reg.read()
    hc_pre_ms = {c: round(v, 2) for c, v in hc_pre.items()}

    # 2. upload
    t_up0 = time.perf_counter()
    pre_hash, manifest, up_metrics, _, shard_keys, stored_bytes = nss_rs_upload(
        plaintext, iter_id, live_cfg, reg, pcap_save=save_pcap_this_iter)
    up_wall = (time.perf_counter() - t_up0) * 1000

    # 3. security audit (not timed)
    audit = security_audit(iter_id, live_cfg, shard_keys)
    del shard_keys

    # 4. normal download
    t_dl0 = time.perf_counter()
    dl_plain, dl_metrics_norm, pcap_norm, _, keys_ok_norm, _ = nss_rs_download(
        iter_id, live_cfg, reg, pcap_save=save_pcap_this_iter)
    integrity_normal = (sha256(dl_plain) == pre_hash)
    dl_wall_norm = (time.perf_counter() - t_dl0) * 1000

    # 5. outage
    block_csp(offline_csp, live_cfg)
    t_block = time.time()

    # 6. download with a stale registry (failover inside the transfer)
    stale = None
    if MEASURE_STALE_FAILOVER:
        registry_knew = offline_csp not in reg.online_csps()
        t0 = time.perf_counter()
        st_plain, st_metrics, _, _, keys_ok_st, st_failed = nss_rs_download(
            iter_id, live_cfg, reg)
        stale = {
            'wall_ms':            round((time.perf_counter() - t0) * 1000, 2),
            'registry_knew':      registry_knew,
            'failed_during_transfer': st_failed,
            'integrity':          sha256(st_plain) == pre_hash and keys_ok_st,
            'per_csp':            st_metrics,
        }

    # 7. registry detection
    remaining = max(0.0, BG_HC_INTERVAL * 2 + HC_TIMEOUT - (time.time() - t_block))
    reg.wait_until(offline_csp, False, remaining)
    info = reg.status_info(offline_csp)
    offline_confirmed = not info['online']
    detect_ms   = round((info['changed_at'] - t_block) * 1000, 1) if offline_confirmed else None
    detected_by = info['source'] if offline_confirmed else None
    _, hc_post = reg.read()
    hc_post_ms = {c: round(v, 2) for c, v in hc_post.items()}

    # 8. degraded download (registry already aware)
    t_dgr0 = time.perf_counter()
    dgr_plain, dl_metrics_dgr, pcap_dgr, _, keys_ok_dgr, dgr_failed = nss_rs_download(
        iter_id, live_cfg, reg, pcap_save=save_pcap_this_iter)
    integrity_degraded = (sha256(dgr_plain) == pre_hash)
    dgr_wall = (time.perf_counter() - t_dgr0) * 1000

    # 9. restore; time until the registry sees the CSP again
    unblock_csp(offline_csp, live_cfg)
    recover_ms = reg.wait_until(offline_csp, True, BG_HC_INTERVAL * 2 + HC_TIMEOUT)

    original = file_size_mb * 1024 * 1024
    ratio    = stored_bytes / original

    result = {
        'iteration':           iter_num,
        'file_size_mb':        file_size_mb,
        'offline_csp':         offline_csp,
        'offline_confirmed':   offline_confirmed,
        'integrity_normal':    integrity_normal,
        'integrity_degraded':  integrity_degraded,
        'key_set_verified':    keys_ok_norm and keys_ok_dgr,
        'security_audit':      audit,
        'rs_backend':          'zfec',
        'rs_k':                RS_K,
        'rs_m':                RS_M,
        'rs_n':                RS_N,
        'storage': {
            'stored_bytes':   stored_bytes,          # shards + keys + shares, as uploaded
            'original_bytes': original,
            'ratio':          round(ratio, 4),
            'overhead_pct':   round((ratio - 1) * 100, 2),
        },
        'upload': {
            'wall_ms':  round(up_wall, 2),
            'per_csp':  {c: up_metrics[c] for c in CSP_NAMES},
        },
        'normal_dl': {
            'wall_ms': round(dl_wall_norm, 2),
            'per_csp': dl_metrics_norm,
        },
        'stale_registry_dl': stale,
        'degraded_dl': {
            'wall_ms': round(dgr_wall, 2),
            'per_csp': dl_metrics_dgr,
            'failed_during_transfer': dgr_failed,
        },
        'registry': {
            'snapshot_age_ms_at_upload': snapshot_age_ms,
            'detect_ms':    detect_ms,
            'detected_by':  detected_by,        # 'probe' or 'passive'
            'recover_ms':   round(recover_ms, 1) if recover_ms is not None else None,
            'probe_interval_s': BG_HC_INTERVAL,
        },
        'hc': {
            'pre_ms':  hc_pre_ms,
            'post_ms': hc_post_ms,
        },
        'network_mode':  ('tc_netem' if _TC_ACTIVE
                          else 'ipfw_dummynet' if _IPFW_ACTIVE
                          else 'python_latency'),
        'download_bandwidth_capped': bool(_TC_INGRESS or _IPFW_ACTIVE),
        'network_profiles': NET,
    }

    # 10. cleanup
    cleanup_objects(iter_id, live_cfg)

    ok = (integrity_normal and integrity_degraded and offline_confirmed
          and keys_ok_norm and keys_ok_dgr and audit['passed']
          and (stale is None or stale['integrity']))
    sec  = 'audit ok' if audit['passed'] else 'AUDIT FAIL'
    st   = f"  stale={stale['wall_ms']:>7.0f}ms" if stale else ''
    print(f'  up={up_wall:>7.0f}ms  ndl={dl_wall_norm:>7.0f}ms{st}  dgr={dgr_wall:>7.0f}ms'
          f'  det={detected_by or "none"}  {sec}  {"✓" if ok else "✗"}')
    return result

# ══════════════════════════════════════════════════════════════════════════════
# Main experiment loop
# ══════════════════════════════════════════════════════════════════════════════
def main():
    global _PYTHON_LATENCY, ITERATIONS
    import argparse
    ap = argparse.ArgumentParser(description='T10 local v4')
    ap.add_argument('--iterations', type=int, default=ITERATIONS,
                    help='iterations per file size (default 30)')
    ITERATIONS = ap.parse_args().iterations

    print('=' * 70)
    print('T10 local v4 — Reed-Solomon (zfec), key rotation, health registry, tcpdump')
    print('=' * 70)
    print(f'RS codec : zfec k={RS_K} m={RS_M} n={RS_N}')
    print(f'Runs     : {ITERATIONS} iterations x {len(FILE_SIZES)} sizes, results -> {RESULT_FILE}')
    print(f'CSPs     : {", ".join(CSP_NAMES)}')
    print(f'Network  : Japan {NET["Japan"]["delay_ms"]} ms / {NET["Japan"]["rate_mbit"]} Mbit')
    print(f'           APAC  {NET["APAC"]["delay_ms"]} ms / {NET["APAC"]["rate_mbit"]} Mbit')
    print(f'           US    {NET["US"]["delay_ms"]} ms / {NET["US"]["rate_mbit"]} Mbit')
    print()

    # Set up network shaping
    if setup_tc_netem():
        print('[network] tc netem + htb active (Linux)')
    elif setup_ipfw_dummynet():
        print('[network] ipfw dummynet active (FreeBSD)')
    else:
        _PYTHON_LATENCY = True
        print('[network] Python-level latency injection (no root/tc/ipfw)')
        print('          Note: bandwidth throttling not active in this mode.')
        print('          Reported throughput reflects simulated propagation only.')

    import atexit
    atexit.register(teardown_network)

    # One long-lived health registry and config for the whole run, as a real
    # client keeps it. Iterations read its snapshot instead of probing.
    live_cfg = build_live_cfg()
    reg = HealthRegistry(live_cfg)
    reg.start()
    print(f'[registry] probing every {BG_HC_INTERVAL:.0f} s, online: {reg.online_csps()}')
    if not _TC_INGRESS and not _IPFW_ACTIVE:
        print('[network] WARNING downloads are not bandwidth capped in this mode')

    all_results: dict[str, list] = {}

    try:
        for file_size_mb in FILE_SIZES:
            key = f'{file_size_mb}mb'
            all_results[key] = []
            print(f'\n── File size: {file_size_mb} MB ──────────────────────────────────')

            for i in range(ITERATIONS):
                offline_csp      = offline_csp_for(i)
                save_pcap        = (i == 0)   # full pcap only for first iteration
                try:
                    result = run_iteration(file_size_mb, i + 1, offline_csp,
                                           live_cfg, reg, save_pcap)
                except Exception as e:
                    print(f'  ERROR: {e}')
                    for c in CSP_NAMES:              # never leave a CSP blocked
                        unblock_csp(c, live_cfg)
                    result = {'iteration': i + 1, 'file_size_mb': file_size_mb,
                              'offline_csp': offline_csp, 'error': str(e)}
                all_results[key].append(result)
                RESULT_FILE.write_text(json.dumps(all_results, indent=2))  # checkpoint
            print(f'  Results saved → {RESULT_FILE}')

    except KeyboardInterrupt:
        print('\n[interrupted] Saving partial results...')
        RESULT_FILE.write_text(json.dumps(all_results, indent=2))

    finally:
        reg.stop()
        teardown_network()

    # Print summary
    print('\n' + '=' * 70)
    print('SUMMARY')
    print('=' * 70)
    print(f'{"Size":>8}  {"Upload":>8}  {"Normal":>8}  {"Stale":>8}  {"Degraded":>9}  '
          f'{"Ovhd":>5}  {"Integ":>7}  {"Audit":>7}  {"Errors":>6}')
    print(f'{"":>8}  {"ms":>8}  {"dl ms":>8}  {"dl ms":>8}  {"dl ms":>9}')
    print('-' * 86)
    for size_mb in FILE_SIZES:
        key  = f'{size_mb}mb'
        allr = all_results.get(key, [])
        rows = [r for r in allr if 'error' not in r]
        if not rows:
            continue
        avg_up  = mean(r['upload']['wall_ms']    for r in rows)
        avg_ndl = mean(r['normal_dl']['wall_ms'] for r in rows)
        avg_dgr = mean(r['degraded_dl']['wall_ms'] for r in rows)
        stale   = [r['stale_registry_dl']['wall_ms'] for r in rows if r.get('stale_registry_dl')]
        avg_st  = f'{mean(stale):>8.0f}' if stale else f'{"n/a":>8}'
        ovhd    = avg_dgr / avg_ndl if avg_ndl else 0
        integ   = sum(1 for r in rows if r['integrity_normal'] and r['integrity_degraded'])
        audit_n = sum(1 for r in rows if r['security_audit']['passed'])
        print(f'{size_mb:>6} MB  {avg_up:>8.0f}  {avg_ndl:>8.0f}  {avg_st}  {avg_dgr:>9.0f}  '
              f'{ovhd:>4.1f}x  {integ:>3}/{len(rows):<3}  {audit_n:>3}/{len(rows):<3}  '
              f'{len(allr) - len(rows):>6}')

    print(f'\nFull results: {RESULT_FILE}')
    print(f'pcap files  : {PCAP_DIR}')

if __name__ == '__main__':
    main()
