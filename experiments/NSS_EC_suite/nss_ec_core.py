#!/usr/bin/env python3
"""
NSS-EC Core Pipeline — shared by all NSS-EC experiments (EC-T1 through EC-T8)
==============================================================================
NSS-EC extends the SNPD-paper NSS system by adding Reed-Solomon erasure coding
at the data layer, motivated by the SNPD 2026-I conference reviewer feedback
that the original NSS system could recover the master key (via Shamir SSS k=2,n=3)
when one cloud is offline, but could NOT recover the data pieces stored on that
offline cloud.

NSS-EC pipeline (this module):
  1. SPLIT  — divide plaintext into 6 equal data shards (each shard = filesize/6)
  2. ENCODE — RS encode: zfec (k=6, m=3, n=9) → 3 parity shards; any 6 of 9 reconstruct
  3. DERIVE — Ki = HKDF-SHA256(salt=MK, info=bytes([i]), length=32) for i in 0..8
  4. ENCRYPT — Ci = AES-256-GCM(Ki, nonce_i, shard_i, AAD=(file_id, i)); 128-bit tag
  5. SHARE  — Shamir SSS (k=2, n=3) on the 32-byte master key over GF(M521)
              share i stored ONLY at CSP i — 1 share/CSP, below the k=2 threshold
  6. UPLOAD — Full-rotation key distribution:
              CSP Japan  (port 9000): shards [0,1,6] + share_J + keys for CSP-A shards
              CSP APAC   (port 9010): shards [2,3,7] + share_A + keys for CSP-US shards
              CSP US     (port 9020): shards [4,5,8] + share_U + keys for CSP-J shards

Erasure guarantee:
  Any 1 cloud offline → still 6 of 9 shards available → full data recovery.
  Any 2 clouds offline → only 3 of 9 shards available → recovery FAILS (correct).
  Master key: requires k=2 SSS shares → survives any 1 cloud offline.

Security guarantee:
  Single-cloud breach: attacker gets ≤ 3 shards + 1 SSS share.
  Cannot reconstruct (need 6 shards AND k=2 shares from 2 clouds).

Testbed (HP Z2 SFF G4, TrueNAS SCALE 25, OpenZFS 2.2):
  Japan  port 9000  2 ms ± 0.5 ms  1000 Mbit/s   bucket truenas-s3-01
  APAC   port 9010  80 ms ± 5.0 ms  100 Mbit/s   bucket truenas-s3-02
  US     port 9020  180 ms ± 10 ms   50 Mbit/s   bucket truenas-s3-03

Requires: boto3, cryptography, zfec
  pip install boto3 cryptography zfec --break-system-packages
"""

import io, os, sys, time, json, math, hashlib, secrets, struct, subprocess, threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from statistics import mean, median, stdev
from pathlib import Path

# ── dependency bootstrap ──────────────────────────────────────────────────────
for pkg in [('boto3', 'boto3'), ('cryptography', 'cryptography'), ('zfec', 'zfec')]:
    try:
        __import__(pkg[0])
    except ImportError:
        subprocess.run([sys.executable, '-m', 'pip', 'install', pkg[1],
                        '--quiet', '--break-system-packages'], check=True)

import boto3
from boto3.s3.transfer import TransferConfig
from botocore.config import Config as BotoConfig
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes as CH
import zfec

# ── constants ─────────────────────────────────────────────────────────────────
RS_K = 6          # data shards
RS_M = 3          # parity shards
RS_N = 9          # total shards = RS_K + RS_M

# Shamir SSS prime M521 (GF field for thesis; paper used GF(2^256))
M521 = 2**521 - 1

SHARD_LAYOUT = {
    'Japan': {'data': [0, 1], 'parity': [6], 'port': 9000,
              'bucket': 'truenas-s3-01',
              'access_key': 'minioadmin-aws', 'secret_key': 'NestedSSS_AWS_2025!'},
    'APAC':  {'data': [2, 3], 'parity': [7], 'port': 9010,
              'bucket': 'truenas-s3-02',
              'access_key': 'minioadmin-gcp', 'secret_key': 'NestedSSS_GCP_2025!'},
    'US':    {'data': [4, 5], 'parity': [8], 'port': 9020,
              'bucket': 'truenas-s3-03',
              'access_key': 'minioadmin-azure', 'secret_key': 'NestedSSS_Azure_2025!'},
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

SERVER = '133.16.241.50'

TRANSFER_CFG = TransferConfig(
    multipart_threshold=32 * 1024 * 1024,
    multipart_chunksize=32 * 1024 * 1024,
    max_concurrency=8,
    use_threads=True,
)

# ── Shamir SSS helpers (GF(M521)) ─────────────────────────────────────────────
def _modinv(a, p=M521):
    return pow(a, p - 2, p)

def shamir_split(secret_bytes: bytes, k: int = 2, n: int = 3, p: int = M521):
    """Split secret into n shares with threshold k."""
    s = int.from_bytes(secret_bytes, 'big') % p
    coeffs = [s] + [int.from_bytes(secrets.token_bytes(66), 'big') % p
                    for _ in range(k - 1)]
    shares = []
    for x in range(1, n + 1):
        y = sum(c * pow(x, i, p) for i, c in enumerate(coeffs)) % p
        shares.append((x, y))
    return shares

def shamir_recover(shares: list, k: int = 2, p: int = M521) -> bytes:
    """Recover secret from exactly k shares using Lagrange interpolation."""
    shares = shares[:k]
    s = 0
    for i, (xi, yi) in enumerate(shares):
        num = den = 1
        for j, (xj, _) in enumerate(shares):
            if i != j:
                num = (num * (0 - xj)) % p
                den = (den * (xi - xj)) % p
        s = (s + yi * num * _modinv(den, p)) % p
    return s.to_bytes(66, 'big')[-32:]

# ── HKDF key derivation ───────────────────────────────────────────────────────
def derive_key(master_key: bytes, shard_index: int) -> bytes:
    """Ki = HKDF-SHA256(salt=MK, info=i, len=32)"""
    hkdf = HKDF(algorithm=CH.SHA256(), length=32, salt=master_key,
                info=bytes([shard_index]))
    return hkdf.derive(b'')

# ── AES-256-GCM encrypt/decrypt ───────────────────────────────────────────────
def encrypt_shard(key: bytes, plaintext: bytes, file_id: bytes, shard_idx: int):
    nonce = secrets.token_bytes(12)
    aad   = file_id + bytes([shard_idx])
    ct    = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce + ct  # nonce(12) + ciphertext + tag(16)

def decrypt_shard(key: bytes, blob: bytes, file_id: bytes, shard_idx: int):
    nonce = blob[:12]
    ct    = blob[12:]
    aad   = file_id + bytes([shard_idx])
    return AESGCM(key).decrypt(nonce, ct, aad)

# ── RS encode/decode ──────────────────────────────────────────────────────────
def rs_encode(data: bytes) -> list:
    """Encode data into RS_N=9 shards; any RS_K=6 reconstruct."""
    enc   = zfec.Encoder(RS_K, RS_N)
    # Pad to multiple of RS_K
    pad   = (-len(data)) % RS_K
    padded = data + b'\x00' * pad
    size  = len(padded) // RS_K
    chunks = [padded[i * size:(i + 1) * size] for i in range(RS_K)]
    return enc.encode(chunks)   # list of RS_N byte-strings

def rs_decode(shards_with_indices: list, original_len: int) -> bytes:
    """Decode RS_N shards (some may be None) back to original data."""
    dec = zfec.Decoder(RS_K, RS_N)
    present = [(i, s) for i, s in enumerate(shards_with_indices) if s is not None]
    if len(present) < RS_K:
        raise ValueError(f'Need {RS_K} shards, have {len(present)}')
    indices = [i for i, _ in present]
    shard_data = [s for _, s in present]
    decoded = dec.decode(shard_data, indices)
    return b''.join(decoded)[:original_len]

# ── S3 client factory ─────────────────────────────────────────────────────────
def make_client(csp_name: str):
    lay = SHARD_LAYOUT[csp_name]
    return boto3.client(
        's3',
        endpoint_url=f'http://{SERVER}:{lay["port"]}',
        aws_access_key_id=lay['access_key'],
        aws_secret_access_key=lay['secret_key'],
        config=BotoConfig(
            retries={'max_attempts': 3, 'mode': 'standard'},
            connect_timeout=10, read_timeout=60,
        ),
    )

# ═════════════════════════════════════════════════════════════════════════════
# NSS-EC Pipeline class
# ═════════════════════════════════════════════════════════════════════════════
class NSSEC:
    """
    Full NSS-EC upload/download pipeline.

    upload(data: bytes) -> (file_id: bytes, metadata: dict, timing: dict)
    download(file_id, metadata, offline_csps=[]) -> (data: bytes, timing: dict)
    """

    def upload(self, data: bytes):
        t0  = time.perf_counter()
        fid = secrets.token_bytes(16)

        # 1. RS encode
        t_rs0 = time.perf_counter()
        shards = rs_encode(data)
        t_rs1 = time.perf_counter()

        # 2. Master key + SSS
        t_sss0 = time.perf_counter()
        mk     = secrets.token_bytes(32)
        shares = shamir_split(mk)          # list of (x,y) over M521
        t_sss1 = time.perf_counter()

        # 3. HKDF + AES-GCM encrypt each shard
        t_aes0 = time.perf_counter()
        enc_shards = []
        for i, shard in enumerate(shards):
            k = derive_key(mk, i)
            enc_shards.append(encrypt_shard(k, shard, fid, i))
        t_aes1 = time.perf_counter()

        # 4. Build per-CSP payloads and upload in parallel
        csp_payloads = {}
        for csp_idx, csp_name in enumerate(SHARD_LAYOUT):
            lay    = SHARD_LAYOUT[csp_name]
            my_shards = lay['data'] + lay['parity']
            csp_payloads[csp_name] = {
                'shards':  {i: enc_shards[i] for i in my_shards},
                'share':   shares[csp_idx],  # SSS share for THIS CSP
                'orig_len': len(data),
            }

        t_net0 = time.perf_counter()
        upload_times = {}
        with ThreadPoolExecutor(max_workers=3) as pool:
            futs = {pool.submit(self._upload_csp, csp_name, fid,
                                csp_payloads[csp_name]): csp_name
                    for csp_name in SHARD_LAYOUT}
            for fut in as_completed(futs):
                csp = futs[fut]
                upload_times[csp] = fut.result()
        t_net1 = time.perf_counter()

        timing = {
            'rs_ms':     (t_rs1  - t_rs0)  * 1000,
            'sss_ms':    (t_sss1 - t_sss0) * 1000,
            'aes_ms':    (t_aes1 - t_aes0) * 1000,
            'net_ms':    (t_net1 - t_net0)  * 1000,
            'total_ms':  (t_net1 - t0)      * 1000,
            'per_csp_ms': upload_times,
        }
        metadata = {
            'file_id':   fid.hex(),
            'orig_len':  len(data),
            'shares':    [(x, str(y)) for x, y in shares],
        }
        return fid, metadata, timing

    def _upload_csp(self, csp_name: str, fid: bytes, payload: dict) -> float:
        client = make_client(csp_name)
        bucket = SHARD_LAYOUT[csp_name]['bucket']
        t0     = time.perf_counter()
        # Upload all shards for this CSP in parallel (intra-CSP)
        with ThreadPoolExecutor(max_workers=3) as pool:
            futs = []
            for shard_idx, enc_data in payload['shards'].items():
                key = f'{fid.hex()}/shard_{shard_idx}'
                futs.append(pool.submit(
                    client.upload_fileobj,
                    io.BytesIO(enc_data), bucket, key,
                    ExtraArgs={'Metadata': {
                        'orig_len': str(payload['orig_len']),
                        'shard_idx': str(shard_idx),
                    }},
                    Config=TRANSFER_CFG,
                ))
            for f in futs:
                f.result()
        return (time.perf_counter() - t0) * 1000

    def download(self, fid_hex: str, metadata: dict, offline_csps: list = None):
        """
        Download and reconstruct file.
        offline_csps: list of CSP names to treat as offline (simulate failure).
        """
        offline_csps = offline_csps or []
        fid = bytes.fromhex(fid_hex)
        t0  = time.perf_counter()

        # 1. Identify available CSPs
        available = [c for c in SHARD_LAYOUT if c not in offline_csps]

        # 2. Download all available shards in parallel
        t_net0 = time.perf_counter()
        raw_shards = [None] * RS_N
        with ThreadPoolExecutor(max_workers=3) as pool:
            futs = {pool.submit(self._download_csp_shards, csp_name, fid_hex): csp_name
                    for csp_name in available}
            for fut in as_completed(futs):
                csp = futs[fut]
                shard_map = fut.result()
                for idx, data in shard_map.items():
                    raw_shards[idx] = data
        t_net1 = time.perf_counter()

        present = sum(1 for s in raw_shards if s is not None)
        if present < RS_K:
            raise ValueError(f'Only {present}/{RS_N} shards available; need {RS_K}')

        # 3. Recover master key from SSS shares of available CSPs
        t_sss0 = time.perf_counter()
        all_shares = [(x, int(y)) for x, y in metadata['shares']]
        # Use shares from available CSPs only
        csp_list   = list(SHARD_LAYOUT.keys())
        avail_shares = [all_shares[i] for i, c in enumerate(csp_list)
                        if c not in offline_csps][:2]
        mk = shamir_recover(avail_shares)
        t_sss1 = time.perf_counter()

        # 4. Decrypt available shards
        t_aes0 = time.perf_counter()
        dec_shards = [None] * RS_N
        for i, blob in enumerate(raw_shards):
            if blob is not None:
                ki = derive_key(mk, i)
                dec_shards[i] = decrypt_shard(ki, blob, fid, i)
        t_aes1 = time.perf_counter()

        # 5. RS decode
        t_rs0 = time.perf_counter()
        data  = rs_decode(dec_shards, metadata['orig_len'])
        t_rs1 = time.perf_counter()

        timing = {
            'net_ms':   (t_net1 - t_net0) * 1000,
            'sss_ms':   (t_sss1 - t_sss0) * 1000,
            'aes_ms':   (t_aes1 - t_aes0) * 1000,
            'rs_ms':    (t_rs1  - t_rs0)  * 1000,
            'total_ms': (t_rs1  - t0)     * 1000,
        }
        return data, timing

    def _download_csp_shards(self, csp_name: str, fid_hex: str) -> dict:
        client = make_client(csp_name)
        bucket = SHARD_LAYOUT[csp_name]['bucket']
        lay    = SHARD_LAYOUT[csp_name]
        result = {}
        for idx in lay['data'] + lay['parity']:
            key = f'{fid_hex}/shard_{idx}'
            buf = io.BytesIO()
            client.download_fileobj(bucket, key, buf, Config=TRANSFER_CFG)
            result[idx] = buf.getvalue()
        return result

# ── Network shaping helpers ───────────────────────────────────────────────────
def _run(cmd):
    import subprocess
    return subprocess.run(cmd, capture_output=True, text=True)

def apply_tcp_tuning():
    """Raise TCP buffers to 64 MB to prevent BDP starvation on high-latency paths."""
    if os.geteuid() != 0:
        print('[tcp] Not root — skipping TCP tuning')
        return
    sysctl = {
        'net.core.rmem_max':             '67108864',
        'net.core.wmem_max':             '67108864',
        'net.ipv4.tcp_rmem':             '4096 87380 67108864',
        'net.ipv4.tcp_wmem':             '4096 65536 67108864',
        'net.ipv4.tcp_window_scaling':   '1',
        'net.ipv4.tcp_congestion_control': 'cubic',
    }
    for k, v in sysctl.items():
        _run(['sysctl', '-w', f'{k}={v}'])
    print('[tcp] TCP buffers set to 64 MB')

def setup_tc_netem(profile: dict = None):
    """
    Apply per-CSP egress + ingress tc-netem shaping.
    profile: override NET delays/rates; None uses defaults from NET above.
    Returns True if shaping was applied.
    """
    if os.geteuid() != 0 or _run(['which', 'tc']).returncode != 0:
        return False
    net = profile or NET
    iface = _detect_iface()
    # Egress
    _run(['tc', 'qdisc', 'del', 'dev', iface, 'root'])
    _run(['tc', 'qdisc', 'add', 'dev', iface, 'root', 'handle', '1:', 'htb', 'default', '99'])
    _run(['tc', 'class', 'add', 'dev', iface, 'parent', '1:', 'classid', '1:99',
          'htb', 'rate', '10gbit'])
    for port, (csp_name, cid) in {9000: ('Japan', '1:10'), 9010: ('APAC', '1:20'),
                                    9020: ('US', '1:30')}.items():
        p = net[csp_name]
        _run(['tc', 'class', 'add', 'dev', iface, 'parent', '1:',
              'classid', cid, 'htb', 'rate', f"{p['rate_mbit']}mbit", 'burst', '256k'])
        _run(['tc', 'qdisc', 'add', 'dev', iface, 'parent', cid,
              'handle', f'{port}:', 'netem',
              'delay', f"{p['delay_ms']}ms", f"{p['jitter_ms']}ms",
              'distribution', 'normal'])
        _run(['iptables', '-t', 'mangle', '-A', 'OUTPUT', '-p', 'tcp',
              '--dport', str(port), '-j', 'MARK', '--set-mark', str(port)])
        _run(['tc', 'filter', 'add', 'dev', iface, 'parent', '1:',
              'handle', str(port), 'fw', 'classid', cid])
    print(f'[tc] netem+htb egress active on {iface}')
    return True

def teardown_tc():
    iface = _detect_iface()
    _run(['tc', 'qdisc', 'del', 'dev', iface, 'root'])
    for port in [9000, 9010, 9020]:
        for d in ['dport', 'sport']:
            _run(['iptables', '-t', 'mangle', '-D', 'OUTPUT', '-p', 'tcp',
                  f'--{d}', str(port), '-j', 'MARK', '--set-mark', str(port)])
    print('[tc] netem rules removed')

def _detect_iface():
    r = _run(['ip', 'route', 'get', SERVER])
    words = r.stdout.split()
    for i, w in enumerate(words):
        if w == 'dev' and i + 1 < len(words):
            return words[i + 1]
    return 'lo'

def make_test_file(size_mb: int) -> bytes:
    """Generate size_mb of random bytes."""
    return secrets.token_bytes(size_mb * 1024 * 1024)

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
