#!/usr/bin/env python3
"""
T11 local v3 — Proactive Re-sharing with Reed-Solomon Erasure Coding
=====================================================================
NSS-EC Research | Kyoto Institute of Technology
Noah Kimaru · Masuda Hideo

PURPOSE
-------
Measures the cost and correctness of proactive secret sharing: periodic
rotation of Shamir shares using a fresh random polynomial that encodes the
same master key.  After each rotation the old shares are invalid; a
slow-compromise attacker who collected one share per period cannot combine
shares across periods to recover the secret.

WHAT MAKES THIS DIFFERENT FROM T10 V4
--------------------------------------
T10 measures data-availability under one-CSP failure.  T11 keeps all three
CSPs online throughout and focuses on:
  1. Resharing cost (time to generate new polynomial, encrypt new shares,
     upload them, and delete the old ones).
  2. Cross-period attack verification — old_share_i + new_share_j ≠ mk.
  3. Post-resharing download integrity — the file must still decrypt correctly
     after the master key has been re-shared.

SECURITY MODEL
--------------
Shamir SSS k=2, n=3 over GF(M521).  Fresh polynomial per resharing period:
  Period p:  f_p(x) = mk_int + a1_p·x  (mod M521),  a1_p fresh each period
  Shares:    s_i = (i, f_p(i)) for i ∈ {1, 2, 3}

  Cross-period mix:  f_1(1) + f_2(2) ≠ mk   with overwhelming probability.
  Same-period pair:  f_p(1) + f_p(2) → mk    always.

NETWORK MODEL (identical to T10 V4)
------------------------------------
  CSP-J  port 9000  2 ms ±0.5   1 000 Mbit/s  (Japan, same-region)
  CSP-A  port 9010  80 ms ±5      100 Mbit/s  (APAC / Singapore-class)
  CSP-U  port 9020  180 ms ±10     50 Mbit/s  (US East-class)

RS LAYOUT (zfec k=6 m=3 n=9)
------------------------------
  Japan: data shards [0,1] + parity shard [6]
  APAC : data shards [2,3] + parity shard [7]
  US   : data shards [4,5] + parity shard [8]

SHARE PLACEMENT (corrected from T10 V3)
----------------------------------------
  share 0 → Japan only   (not cross-stored)
  share 1 → APAC  only
  share 2 → US    only
Each CSP holds exactly 1 Shamir share — below the k=2 threshold.

METRICS PER ITERATION
----------------------
  file_size_mb, iteration
  upload_wall_ms         — initial upload of file + shares
  reshard_wall_ms        — full resharing round (generate + upload new + delete old)
  new_share_upload_ms    — just the new-share upload phase
  old_share_delete_ms    — just the old-share deletion phase
  cross_period_blocked   — True if old_share_0 + new_share_1 ≠ mk  (security check)
  same_period_valid      — True if new_share_0 + new_share_1 = mk  (sanity check)
  download_after_ms      — normal download + decrypt after resharing
  integrity_ok           — SHA-256 of reconstructed plaintext matches original
  storage_ratio          — always 1.5 (9 shards / 6 data shards)

Run:
  sudo python3 T11_local_v3.py                  # 30 iterations per size
  sudo python3 T11_local_v3.py --iterations 9   # quick test
"""

import os, sys, time, json, math, signal, hashlib, secrets, struct, random
import threading, subprocess, pathlib, shutil, socket, argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from statistics import mean, stdev, median

# ── dependency check ──────────────────────────────────────────────────────────
for pkg in [('boto3','boto3'), ('cryptography','cryptography')]:
    try: __import__(pkg[0])
    except ImportError:
        subprocess.run([sys.executable,'-m','pip','install',pkg[1],
                        '--quiet','--break-system-packages'], check=True)
try:
    import zfec
except ImportError:
    subprocess.run([sys.executable,'-m','pip','install','zfec',
                    '--quiet','--break-system-packages'], check=True)
    import zfec

import boto3
from botocore.config import Config as BotoConfig
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes as crypto_hashes

# ══════════════════════════════════════════════════════════════════════════════
# Configuration
# ══════════════════════════════════════════════════════════════════════════════
SERVER         = "133.16.241.50"
FILE_SIZES     = list(range(100, 1001, 100))   # MB: 100…1000
BG_HC_INTERVAL = 5.0
HC_TIMEOUT     = 10.0

RS_K = 6;  RS_M = 3;  RS_N = 9

SHARD_LAYOUT = {
    'Japan': {'data': [0,1], 'parity': [6]},
    'APAC':  {'data': [2,3], 'parity': [7]},
    'US':    {'data': [4,5], 'parity': [8]},
}
SHARD_HOME = {}
for _csp, _lay in SHARD_LAYOUT.items():
    for _i in _lay['data'] + _lay['parity']:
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
CSP_NAMES = list(CLOUDS.keys())

RESULT_DIR  = pathlib.Path(__file__).parent / 'results'
RESULT_FILE = RESULT_DIR / 'T11_local_v3_results.json'
RESULT_DIR.mkdir(exist_ok=True)

M521 = 2**521 - 1   # Mersenne prime — larger than any 256-bit value

# ══════════════════════════════════════════════════════════════════════════════
# Argument parsing
# ══════════════════════════════════════════════════════════════════════════════
def parse_args():
    p = argparse.ArgumentParser()
    p.add_argument('--iterations', type=int, default=30,
                   help='Iterations per file size (default 30)')
    return p.parse_args()

# ══════════════════════════════════════════════════════════════════════════════
# Network shaping (tc netem + htb, Linux only)
# ══════════════════════════════════════════════════════════════════════════════
_TC_ACTIVE = False

def _run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)

def _detect_interface():
    r = _run(['ip','route','get', SERVER])
    for i,w in enumerate(r.stdout.split()):
        if w == 'dev' and i+1 < len(r.stdout.split()):
            return r.stdout.split()[i+1]
    return 'lo'

def setup_tc_netem():
    global _TC_ACTIVE
    if os.geteuid() != 0: return False
    for t in ('tc','iptables'):
        if _run(['which',t]).returncode != 0: return False
    iface = _detect_interface()
    print(f'[tc] Applying netem+htb on {iface}')
    _run(['tc','qdisc','del','dev',iface,'root'])
    ports = {'Japan':9000,'APAC':9010,'US':9020}
    marks = {'Japan':1,'APAC':2,'US':3}
    # Clear old iptables marks
    for csp,port in ports.items():
        for chain in ('OUTPUT','INPUT'):
            for dir_flag in (('--dport',str(port)),('--sport',str(port))):
                _run(['iptables','-t','mangle','-D',chain,'-p','tcp',
                      dir_flag[0],dir_flag[1],'-j','MARK','--set-mark',str(marks[csp])])
    # Build HTB root + per-CSP netem leaves
    _run(['tc','qdisc','add','dev',iface,'root','handle','1:','htb','default','10'])
    _run(['tc','class','add','dev',iface,'parent','1:','classid','1:1',
          'htb','rate','10gbit','burst','100k'])
    for csp in CSP_NAMES:
        n   = NET[csp]; port = ports[csp]; mark = marks[csp]
        cid = f'1:{mark}0'
        _run(['tc','class','add','dev',iface,'parent','1:1','classid',cid,
              'htb','rate',f"{n['rate_mbit']}mbit",'burst','256k'])
        _run(['tc','qdisc','add','dev',iface,'parent',cid,'handle',f'{mark}0:',
              'netem','delay',f"{n['delay_ms']}ms",f"{n['jitter_ms']}ms",
              'distribution','normal'])
        _run(['tc','filter','add','dev',iface,'parent','1:','handle',str(mark),
              'fw','flowid',cid])
        _run(['iptables','-t','mangle','-A','OUTPUT','-p','tcp',
              '--dport',str(port),'-j','MARK','--set-mark',str(mark)])
    # Ingress shaping (download direction) via ifb0
    _run(['modprobe','ifb'])
    _run(['ip','link','set','dev','ifb0','up'])
    _run(['tc','qdisc','del','dev',iface,'ingress'])
    _run(['tc','qdisc','add','dev',iface,'handle','ffff:','ingress'])
    _run(['tc','filter','add','dev',iface,'parent','ffff:','protocol','ip',
          'u32','match','u32','0','0','action','mirred','egress','redirect',
          'dev','ifb0'])
    _run(['tc','qdisc','del','dev','ifb0','root'])
    _run(['tc','qdisc','add','dev','ifb0','root','handle','2:','htb','default','10'])
    _run(['tc','class','add','dev','ifb0','parent','2:','classid','2:1',
          'htb','rate','10gbit','burst','100k'])
    for csp in CSP_NAMES:
        n = NET[csp]; port = ports[csp]; mark = marks[csp]
        cid = f'2:{mark}0'
        _run(['tc','class','add','dev','ifb0','parent','2:1','classid',cid,
              'htb','rate',f"{n['rate_mbit']}mbit",'burst','256k'])
        _run(['tc','qdisc','add','dev','ifb0','parent',cid,'handle',f'2{mark}0:',
              'netem','delay','0ms'])
        _run(['tc','filter','add','dev','ifb0','parent','2:','handle',str(mark),
              'fw','flowid',cid])
        _run(['iptables','-t','mangle','-A','INPUT','-p','tcp',
              '--sport',str(port),'-j','MARK','--set-mark',str(mark)])
    _TC_ACTIVE = True
    print('[tc] netem+htb active (upload + download shaping)')
    return True

def teardown_tc():
    if not _TC_ACTIVE: return
    iface = _detect_interface()
    _run(['tc','qdisc','del','dev',iface,'root'])
    _run(['tc','qdisc','del','dev',iface,'ingress'])
    _run(['tc','qdisc','del','dev','ifb0','root'])
    for port in (9000,9010,9020):
        for chain,flag in (('OUTPUT','--dport'),('INPUT','--sport')):
            _run(['iptables','-t','mangle','-D',chain,'-p','tcp',
                  flag,str(port),'-j','MARK','--set-mark',str(port)])

# ══════════════════════════════════════════════════════════════════════════════
# Cryptography helpers
# ══════════════════════════════════════════════════════════════════════════════
def shamir_split(secret_bytes, prime=M521):
    """Split a 32-byte secret into 3 shares over GF(M521)."""
    s  = int.from_bytes(secret_bytes, 'big') % prime
    a1 = secrets.randbelow(prime)
    return [(i+1, (s + a1*(i+1)) % prime) for i in range(3)]

def shamir_reconstruct(share_a, share_b, prime=M521):
    """Lagrange interpolation with 2 shares → secret integer."""
    x1,y1 = share_a;  x2,y2 = share_b
    num  = (y1*(0-x2) - y2*(0-x1)) % prime
    den  = ((x1-x2) * pow(x2-x1, prime-2, prime)) % prime
    # Simpler: standard 2-point Lagrange
    L1   = (0-x2) * pow(x1-x2, prime-2, prime) % prime
    L2   = (0-x1) * pow(x2-x1, prime-2, prime) % prime
    val  = (y1*L1 + y2*L2) % prime
    return val.to_bytes(32, 'big')

def derive_shard_key(master_key: bytes, shard_index: int) -> bytes:
    """HKDF-SHA256: master_key + shard index → 32-byte AES key."""
    return HKDF(
        algorithm=crypto_hashes.SHA256(), length=32,
        salt=None, info=f'shard-{shard_index}'.encode(),
    ).derive(master_key)

def encrypt_shard(key: bytes, plaintext: bytes) -> bytes:
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, None)

def decrypt_shard(key: bytes, ciphertext: bytes) -> bytes:
    return AESGCM(key).decrypt(ciphertext[:12], ciphertext[12:], None)

# ══════════════════════════════════════════════════════════════════════════════
# S3 client factory
# ══════════════════════════════════════════════════════════════════════════════
def make_client(csp_name):
    cfg = CLOUDS[csp_name]
    return boto3.client(
        's3',
        endpoint_url=cfg['endpoint'],
        aws_access_key_id=cfg['access_key'],
        aws_secret_access_key=cfg['secret_key'],
        config=BotoConfig(
            connect_timeout=30, read_timeout=300,
            retries={'max_attempts':0},
            s3={'addressing_style':'path'}
        ),
        region_name='us-east-1',
    )

def ensure_bucket(client, bucket):
    try: client.head_bucket(Bucket=bucket)
    except Exception:
        try: client.create_bucket(Bucket=bucket)
        except Exception: pass

def _put(client, bucket, key, data):
    t0 = time.perf_counter()
    client.put_object(Bucket=bucket, Key=key, Body=data)
    return time.perf_counter() - t0

def _get(client, bucket, key):
    t0 = time.perf_counter()
    obj = client.get_object(Bucket=bucket, Key=key)
    data = obj['Body'].read()
    return data, time.perf_counter() - t0

def _delete(client, bucket, key):
    t0 = time.perf_counter()
    client.delete_object(Bucket=bucket, Key=key)
    return time.perf_counter() - t0

# ══════════════════════════════════════════════════════════════════════════════
# Health Registry (background CSP prober)
# ══════════════════════════════════════════════════════════════════════════════
class HealthRegistry:
    def __init__(self):
        self._status  = {c: True  for c in CSP_NAMES}
        self._latency = {c: 0.0   for c in CSP_NAMES}
        self._source  = {c: 'init' for c in CSP_NAMES}
        self._changed = {c: 0.0   for c in CSP_NAMES}
        self._lock    = threading.Lock()
        self._stop    = threading.Event()
        self._thread  = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _probe(self, csp_name):
        try:
            cfg = CLOUDS[csp_name]
            s   = socket.create_connection((SERVER, cfg['port']), timeout=HC_TIMEOUT)
            t0  = time.perf_counter()
            s.sendall(b'HEAD / HTTP/1.0\r\n\r\n'); s.recv(256)
            lat = time.perf_counter() - t0
            s.close(); return True, lat
        except Exception:
            return False, HC_TIMEOUT

    def _loop(self):
        while not self._stop.wait(BG_HC_INTERVAL):
            for c in CSP_NAMES:
                ok, lat = self._probe(c)
                with self._lock:
                    if ok != self._status[c]:
                        self._changed[c] = time.time()
                        self._source[c]  = 'probe'
                    self._status[c]  = ok
                    self._latency[c] = lat

    def is_online(self, csp):
        with self._lock: return self._status[csp]

    def snapshot(self):
        with self._lock: return dict(self._status), dict(self._latency)

    def stop(self): self._stop.set(); self._thread.join(timeout=2)

# ══════════════════════════════════════════════════════════════════════════════
# Core iteration logic
# ══════════════════════════════════════════════════════════════════════════════
def build_file(size_mb):
    return secrets.token_bytes(size_mb * 1024 * 1024)

def rs_encode(data: bytes):
    """Pad data to RS_K equal shards then encode to RS_N shards."""
    pad = (-len(data)) % RS_K
    data_padded = data + bytes(pad)
    shard_size  = len(data_padded) // RS_K
    data_shards = [data_padded[i*shard_size:(i+1)*shard_size] for i in range(RS_K)]
    enc = zfec.Encoder(RS_K, RS_N)
    all_shards = enc.encode(data_shards)
    return all_shards, shard_size, len(data), pad

def rs_decode(available_shards, shard_indices, shard_size, original_len):
    """Reconstruct from any RS_K of RS_N shards."""
    dec = zfec.Decoder(RS_K, RS_N)
    data_shards = dec.decode(available_shards, shard_indices)
    recovered = b''.join(data_shards)
    return recovered[:original_len]

def run_iteration(iteration: int, file_size_mb: int, clients: dict, registry: HealthRegistry):
    """
    One T11 iteration:
      1. Generate plaintext + master key (fresh per iteration).
      2. RS-encode → 9 shards → AES-GCM encrypt each.
      3. Upload shards + Shamir share to each CSP.
      4. Perform resharing: new polynomial, same master key.
         Upload new shares, delete old shares.
      5. Verify cross-period attack is blocked.
      6. Download + reconstruct using new shares → check integrity.
    """
    result = {
        'iteration': iteration,
        'file_size_mb': file_size_mb,
    }

    # ── 1. Generate plaintext and master key ──────────────────────────────────
    plaintext  = build_file(file_size_mb)
    orig_hash  = hashlib.sha256(plaintext).hexdigest()
    mk         = secrets.token_bytes(32)          # fresh per iteration
    iteration_id = secrets.token_hex(8)

    # ── 2. RS encode ──────────────────────────────────────────────────────────
    all_shards, shard_size, orig_len, pad = rs_encode(plaintext)

    # Encrypt each shard with its HKDF-derived key
    enc_shards = []
    for idx, shard in enumerate(all_shards):
        key = derive_shard_key(mk, idx)
        enc_shards.append(encrypt_shard(key, bytes(shard)))

    # ── 3. Initial Shamir split (period 1) ───────────────────────────────────
    shares_p1 = shamir_split(mk)
    # shares_p1[i] = (i+1, value)  ; store share i at CSP i

    # ── 4. Upload shards + period-1 share to each CSP ────────────────────────
    storage_ratio = RS_N / RS_K   # 1.5

    upload_times = {}

    def upload_csp(csp_name):
        cli  = clients[csp_name]
        bucket = CLOUDS[csp_name]['bucket']
        ensure_bucket(cli, bucket)
        idx  = CSP_NAMES.index(csp_name)
        t0   = time.perf_counter()
        # Upload this CSP's shards
        for shard_idx in SHARD_LAYOUT[csp_name]['data'] + SHARD_LAYOUT[csp_name]['parity']:
            _put(cli, bucket, f'{iteration_id}/shard_{shard_idx}', enc_shards[shard_idx])
        # Upload metadata (shard_size, orig_len, pad) to Japan
        if csp_name == 'Japan':
            meta = json.dumps({'shard_size': shard_size, 'orig_len': orig_len,
                               'pad': pad, 'file_size_mb': file_size_mb}).encode()
            _put(cli, bucket, f'{iteration_id}/meta', meta)
        # Upload this CSP's own Shamir share (period 1)
        share_bytes = shares_p1[idx][1].to_bytes(66, 'big')
        _put(cli, bucket, f'{iteration_id}/share_p1', share_bytes)
        return time.perf_counter() - t0

    t_up0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=3) as ex:
        futs = {ex.submit(upload_csp, c): c for c in CSP_NAMES}
        for f in as_completed(futs):
            upload_times[futs[f]] = f.result() * 1000
    upload_wall_ms = (time.perf_counter() - t_up0) * 1000
    result['upload_wall_ms']  = round(upload_wall_ms, 2)
    result['upload_per_csp']  = {k: round(v,2) for k,v in upload_times.items()}
    result['storage_ratio']   = storage_ratio

    # ── 5. Resharing: generate period-2 polynomial, upload new shares ─────────
    shares_p2 = shamir_split(mk)   # same mk, new random a1

    t_reshard0 = time.perf_counter()

    new_share_times = {}
    def upload_new_share(csp_name):
        cli    = clients[csp_name]
        bucket = CLOUDS[csp_name]['bucket']
        idx    = CSP_NAMES.index(csp_name)
        share_bytes = shares_p2[idx][1].to_bytes(66, 'big')
        t0 = time.perf_counter()
        _put(cli, bucket, f'{iteration_id}/share_p2', share_bytes)
        return time.perf_counter() - t0

    t_new0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=3) as ex:
        futs = {ex.submit(upload_new_share, c): c for c in CSP_NAMES}
        for f in as_completed(futs):
            new_share_times[futs[f]] = f.result() * 1000
    new_share_upload_ms = (time.perf_counter() - t_new0) * 1000

    # Delete old (period-1) shares from all CSPs
    del_times = {}
    def delete_old_share(csp_name):
        cli    = clients[csp_name]
        bucket = CLOUDS[csp_name]['bucket']
        t0 = time.perf_counter()
        _delete(cli, bucket, f'{iteration_id}/share_p1')
        return time.perf_counter() - t0

    t_del0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=3) as ex:
        futs = {ex.submit(delete_old_share, c): c for c in CSP_NAMES}
        for f in as_completed(futs):
            del_times[futs[f]] = f.result() * 1000
    old_share_delete_ms = (time.perf_counter() - t_del0) * 1000

    reshard_wall_ms = (time.perf_counter() - t_reshard0) * 1000
    result['reshard_wall_ms']      = round(reshard_wall_ms, 2)
    result['new_share_upload_ms']  = round(new_share_upload_ms, 2)
    result['old_share_delete_ms']  = round(old_share_delete_ms, 2)

    # ── 6. Cross-period attack verification ───────────────────────────────────
    # old_share_0 (x=1, period-1) + new_share_1 (x=2, period-2)
    # These are from different polynomials → Lagrange gives garbage, not mk.
    old_s0 = shares_p1[0]           # (1, f_1(1))
    new_s1 = shares_p2[1]           # (2, f_2(2))
    try:
        mixed_secret = shamir_reconstruct(old_s0, new_s1)
        cross_period_blocked = (mixed_secret != mk)
    except Exception:
        cross_period_blocked = True  # exception means reconstruction failed

    # Same-period verification: new_share_0 + new_share_1 → mk
    new_s0 = shares_p2[0]
    try:
        reconstructed_mk = shamir_reconstruct(new_s0, new_s1)
        same_period_valid = (reconstructed_mk == mk)
    except Exception:
        same_period_valid = False

    result['cross_period_blocked'] = cross_period_blocked
    result['same_period_valid']    = same_period_valid

    # ── 7. Download and reconstruct using period-2 shares ────────────────────
    # Fetch period-2 share from Japan and APAC (any 2 of 3 suffice)
    def fetch_csp_for_download(csp_name):
        cli    = clients[csp_name]
        bucket = CLOUDS[csp_name]['bucket']
        idx    = CSP_NAMES.index(csp_name)
        shards_fetched = {}
        for si in SHARD_LAYOUT[csp_name]['data'] + SHARD_LAYOUT[csp_name]['parity']:
            data, _ = _get(cli, bucket, f'{iteration_id}/shard_{si}')
            shards_fetched[si] = data
        share_bytes, _ = _get(cli, bucket, f'{iteration_id}/share_p2')
        share_val = int.from_bytes(share_bytes, 'big')
        share = (idx+1, share_val)
        meta = None
        if csp_name == 'Japan':
            raw, _ = _get(cli, bucket, f'{iteration_id}/meta')
            meta = json.loads(raw)
        return shards_fetched, share, meta

    t_dl0 = time.perf_counter()
    dl_results = {}
    with ThreadPoolExecutor(max_workers=3) as ex:
        futs = {ex.submit(fetch_csp_for_download, c): c for c in CSP_NAMES}
        for f in as_completed(futs):
            csp = futs[f]
            try: dl_results[csp] = f.result()
            except Exception as e: dl_results[csp] = None

    # Reconstruct master key from first 2 available shares
    avail_shares = []
    all_enc = {}
    meta_info = None
    for csp in CSP_NAMES:
        if dl_results[csp] is None: continue
        shards_f, share, meta = dl_results[csp]
        avail_shares.append(share)
        all_enc.update(shards_f)
        if meta: meta_info = meta

    integrity_ok = False
    try:
        mk_recovered = shamir_reconstruct(avail_shares[0], avail_shares[1])
        # Decrypt all available shards
        dec_shards = {}
        for si, enc_data in all_enc.items():
            key = derive_shard_key(mk_recovered, si)
            dec_shards[si] = decrypt_shard(key, enc_data)
        # RS decode from first 6 available indices
        sorted_idx = sorted(dec_shards.keys())[:RS_K]
        shard_list = [dec_shards[i] for i in sorted_idx]
        orig_l = meta_info['orig_len'] if meta_info else len(plaintext)
        recovered = rs_decode(shard_list, sorted_idx, meta_info['shard_size'], orig_l)
        integrity_ok = (hashlib.sha256(recovered).hexdigest() == orig_hash)
    except Exception:
        integrity_ok = False

    download_after_ms = (time.perf_counter() - t_dl0) * 1000
    result['download_after_ms'] = round(download_after_ms, 2)
    result['integrity_ok']       = integrity_ok

    # ── 8. Cleanup ────────────────────────────────────────────────────────────
    def cleanup_csp(csp_name):
        cli    = clients[csp_name]
        bucket = CLOUDS[csp_name]['bucket']
        for si in SHARD_LAYOUT[csp_name]['data'] + SHARD_LAYOUT[csp_name]['parity']:
            try: _delete(cli, bucket, f'{iteration_id}/shard_{si}')
            except Exception: pass
        for key in ('share_p1','share_p2','meta'):
            try: _delete(cli, bucket, f'{iteration_id}/{key}')
            except Exception: pass

    with ThreadPoolExecutor(max_workers=3) as ex:
        list(ex.map(cleanup_csp, CSP_NAMES))

    return result

# ══════════════════════════════════════════════════════════════════════════════
# Main
# ══════════════════════════════════════════════════════════════════════════════
def main():
    args = parse_args()
    ITERATIONS = args.iterations

    # Set up network shaping
    if not setup_tc_netem():
        print('[tc] Could not apply kernel shaping (need root + Linux). '
              'Results will not reflect realistic latency/bandwidth.')

    # Build S3 clients
    clients = {c: make_client(c) for c in CSP_NAMES}
    for c, cli in clients.items():
        ensure_bucket(cli, CLOUDS[c]['bucket'])

    # Start health registry
    registry = HealthRegistry()
    status, _ = registry.snapshot()
    online = [c for c,ok in status.items() if ok]
    print(f'[registry] probing every {BG_HC_INTERVAL} s, online: {online}')

    print(f'\nRuns : {ITERATIONS} iterations x {len(FILE_SIZES)} sizes')
    print(f'       = {ITERATIONS * len(FILE_SIZES)} total iterations\n')
    print(f'{"It":>3}  {"Size":>7}  {"Up(s)":>7}  {"Rshr(s)":>8}  '
          f'{"XPblk":>6}  {"SPok":>5}  {"Dl(s)":>7}  OK')

    all_results = []

    try:
        for size_mb in FILE_SIZES:
            print(f'\n── File size: {size_mb} MB {"─"*50}')
            for it in range(1, ITERATIONS+1):
                r = run_iteration(it, size_mb, clients, registry)
                all_results.append(r)

                ok_sym = '✓' if (r['integrity_ok'] and r['cross_period_blocked']
                                  and r['same_period_valid']) else '✗'
                print(
                    f"  iter {it:>3}  {size_mb:>4} MB  "
                    f"up={r['upload_wall_ms']/1000:6.1f}s  "
                    f"reshard={r['reshard_wall_ms']/1000:6.1f}s  "
                    f"xp={'✓' if r['cross_period_blocked'] else '✗'}  "
                    f"sp={'✓' if r['same_period_valid'] else '✗'}  "
                    f"dl={r['download_after_ms']/1000:6.1f}s  {ok_sym}"
                )

                # Save incrementally
                RESULT_FILE.write_text(json.dumps(all_results, indent=2))

    except KeyboardInterrupt:
        print('\n[interrupted] Saving partial results…')
    finally:
        registry.stop()
        teardown_tc()

    RESULT_FILE.write_text(json.dumps(all_results, indent=2))

    # Summary
    print(f'\n{"="*70}')
    print('SUMMARY')
    print(f'{"="*70}')
    print(f'{"Size MB":>8}  {"Up(s)":>8}  {"Rshr(s)":>8}  '
          f'{"Dl(s)":>8}  {"XPblk%":>7}  {"OK%":>6}')
    for size_mb in FILE_SIZES:
        rows = [r for r in all_results if r['file_size_mb'] == size_mb]
        if not rows: continue
        print(
            f"{size_mb:>8}  "
            f"{mean(r['upload_wall_ms'] for r in rows)/1000:8.2f}  "
            f"{mean(r['reshard_wall_ms'] for r in rows)/1000:8.2f}  "
            f"{mean(r['download_after_ms'] for r in rows)/1000:8.2f}  "
            f"{100*sum(1 for r in rows if r['cross_period_blocked'])/len(rows):7.1f}  "
            f"{100*sum(1 for r in rows if r['integrity_ok'])/len(rows):6.1f}"
        )
    print(f'\nResults saved to: {RESULT_FILE}')

if __name__ == '__main__':
    main()
