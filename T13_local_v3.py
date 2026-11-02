#!/usr/bin/env python3
"""
T13 local v3 — Sequential Failure Recovery with Reed-Solomon Erasure Coding
============================================================================
NSS-EC Research | Kyoto Institute of Technology
Noah Kimaru · Masuda Hideo

PURPOSE
-------
Tests how the NSS-EC system behaves as CSPs fail one at a time in sequence,
and whether it degrades gracefully.

FAILURE SCENARIOS (per iteration)
-----------------------------------
Scenario 0 — Baseline (all 3 CSPs online)
  Available shards: 9 of 9  →  reconstruct from best 6
  Expected result:  success, fastest download

Scenario 1 — One CSP offline (degraded)
  The offline CSP is removed from the download.
  Available shards: 6 of 9  →  exactly RS_K = reconstruction threshold
  Expected result:  success (degraded)

Scenario 2 — Two CSPs offline (below threshold)
  Only one CSP remains.
  Available shards: 3 of 9  →  below RS_K = 6
  Expected result:  reconstruction FAILS gracefully (no panic, clean error)

Scenario 3 — Recovery (first failed CSP comes back)
  One CSP returns, two now online.
  Available shards: 6 of 9 again
  Expected result:  success (recovery confirmed)

CSP failure in T13 is simulated by blocking the endpoint in the S3 client
(the BLOCK_ENDPOINT mechanism from T10 V4) rather than via the HealthRegistry,
so the test has exact control over which CSP appears offline at each step.

The offline sequence cycles through all three CSPs across iterations:
  Iteration 1:  Japan   goes offline first, then APAC
  Iteration 2:  APAC    goes offline first, then US
  Iteration 3:  US      goes offline first, then Japan
  … (repeats)

NETWORK MODEL (identical to T10 V4)
-------------------------------------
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
  share 0 → Japan only
  share 1 → APAC  only
  share 2 → US    only

METRICS PER ITERATION
----------------------
  file_size_mb, iteration
  offline_seq         — [first_offline, second_offline] (the two CSPs taken down)
  upload_wall_ms      — upload with all 3 CSPs online
  --- scenario 0: baseline ---
  s0_dl_ms            — download time with 3 CSPs online
  s0_integrity_ok     — file hash check
  --- scenario 1: one CSP offline ---
  s1_offline_csp      — which CSP is down
  s1_dl_ms            — download time (degraded, 6 shards from 2 CSPs)
  s1_integrity_ok     — file hash check
  s1_degraded_penalty_ms — s1_dl_ms - s0_dl_ms (extra cost of degraded mode)
  --- scenario 2: two CSPs offline ---
  s2_offline_csps     — [first, second] offline CSPs
  s2_shards_available — 3 (= RS_N - 2×3 shards lost)
  s2_reconstruction_failed — True (expected: below RS_K threshold)
  s2_error            — error message from failed reconstruction
  --- scenario 3: recovery ---
  s3_recovered_csp    — which CSP came back online
  s3_dl_ms            — download time after recovery
  s3_integrity_ok     — file hash check
  --- aggregate ---
  full_cycle_ok       — True if s0+s1+s3 all pass and s2 fails gracefully

Run:
  sudo python3 T13_local_v3.py                  # 30 iterations per size
  sudo python3 T13_local_v3.py --iterations 9   # quick test
"""

import os, sys, time, json, secrets, hashlib, threading, subprocess
import pathlib, argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from statistics import mean

# ── dependency check ──────────────────────────────────────────────────────────
for pkg in [('boto3','boto3'),('cryptography','cryptography')]:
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
FILE_SIZES     = list(range(100, 1001, 100))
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
CSP_NAMES = list(CLOUDS.keys())   # ['Japan','APAC','US']

RESULT_DIR  = pathlib.Path(__file__).parent / 'results'
RESULT_FILE = RESULT_DIR / 'T13_local_v3_results.json'
RESULT_DIR.mkdir(exist_ok=True)

M521 = 2**521 - 1

# ══════════════════════════════════════════════════════════════════════════════
# Argument parsing
# ══════════════════════════════════════════════════════════════════════════════
def parse_args():
    p = argparse.ArgumentParser()
    p.add_argument('--iterations', type=int, default=30)
    return p.parse_args()

# ══════════════════════════════════════════════════════════════════════════════
# Network shaping (tc netem + htb)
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
    ports  = {'Japan':9000,'APAC':9010,'US':9020}
    marks  = {'Japan':1,'APAC':2,'US':3}
    for csp,port in ports.items():
        for chain in ('OUTPUT','INPUT'):
            for df in (('--dport',str(port)),('--sport',str(port))):
                _run(['iptables','-t','mangle','-D',chain,'-p','tcp',
                      df[0],df[1],'-j','MARK','--set-mark',str(marks[csp])])
    _run(['tc','qdisc','add','dev',iface,'root','handle','1:','htb','default','10'])
    _run(['tc','class','add','dev',iface,'parent','1:','classid','1:1',
          'htb','rate','10gbit','burst','100k'])
    for csp in CSP_NAMES:
        n = NET[csp]; port = ports[csp]; mark = marks[csp]; cid = f'1:{mark}0'
        _run(['tc','class','add','dev',iface,'parent','1:1','classid',cid,
              'htb','rate',f"{n['rate_mbit']}mbit",'burst','256k'])
        _run(['tc','qdisc','add','dev',iface,'parent',cid,'handle',f'{mark}0:',
              'netem','delay',f"{n['delay_ms']}ms",f"{n['jitter_ms']}ms",
              'distribution','normal'])
        _run(['tc','filter','add','dev',iface,'parent','1:','handle',str(mark),
              'fw','flowid',cid])
        _run(['iptables','-t','mangle','-A','OUTPUT','-p','tcp',
              '--dport',str(port),'-j','MARK','--set-mark',str(mark)])
    # Ingress shaping
    _run(['modprobe','ifb'])
    _run(['ip','link','set','dev','ifb0','up'])
    _run(['tc','qdisc','del','dev',iface,'ingress'])
    _run(['tc','qdisc','add','dev',iface,'handle','ffff:','ingress'])
    _run(['tc','filter','add','dev',iface,'parent','ffff:','protocol','ip',
          'u32','match','u32','0','0','action','mirred','egress','redirect','dev','ifb0'])
    _run(['tc','qdisc','del','dev','ifb0','root'])
    _run(['tc','qdisc','add','dev','ifb0','root','handle','2:','htb','default','10'])
    _run(['tc','class','add','dev','ifb0','parent','2:','classid','2:1',
          'htb','rate','10gbit','burst','100k'])
    for csp in CSP_NAMES:
        n = NET[csp]; port = ports[csp]; mark = marks[csp]; cid = f'2:{mark}0'
        _run(['tc','class','add','dev','ifb0','parent','2:1','classid',cid,
              'htb','rate',f"{n['rate_mbit']}mbit",'burst','256k'])
        _run(['tc','qdisc','add','dev','ifb0','parent',cid,'handle',f'2{mark}0:','netem','delay','0ms'])
        _run(['tc','filter','add','dev','ifb0','parent','2:','handle',str(mark),
              'fw','flowid',cid])
        _run(['iptables','-t','mangle','-A','INPUT','-p','tcp',
              '--sport',str(port),'-j','MARK','--set-mark',str(mark)])
    _TC_ACTIVE = True
    print('[tc] ingress shaping active (download direction)')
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
    s  = int.from_bytes(secret_bytes,'big') % prime
    a1 = secrets.randbelow(prime)
    return [(i+1,(s+a1*(i+1))%prime) for i in range(3)]

def shamir_reconstruct(share_a, share_b, prime=M521):
    x1,y1 = share_a;  x2,y2 = share_b
    L1 = (0-x2) * pow(x1-x2, prime-2, prime) % prime
    L2 = (0-x1) * pow(x2-x1, prime-2, prime) % prime
    val = (y1*L1 + y2*L2) % prime
    return val.to_bytes(32, 'big')

def derive_shard_key(master_key, shard_index):
    return HKDF(
        algorithm=crypto_hashes.SHA256(), length=32,
        salt=None, info=f'shard-{shard_index}'.encode(),
    ).derive(master_key)

def encrypt_shard(key, plaintext):
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, None)

def decrypt_shard(key, ciphertext):
    return AESGCM(key).decrypt(ciphertext[:12], ciphertext[12:], None)

# ══════════════════════════════════════════════════════════════════════════════
# S3 helpers
# ══════════════════════════════════════════════════════════════════════════════
def make_client(csp_name, blocked=False):
    """Create an S3 client; if blocked=True point to an unreachable address."""
    cfg = CLOUDS[csp_name]
    if blocked:
        endpoint = 'http://0.0.0.0:1'   # immediately refused
    else:
        endpoint = cfg['endpoint']
    return boto3.client(
        's3', endpoint_url=endpoint,
        aws_access_key_id=cfg['access_key'],
        aws_secret_access_key=cfg['secret_key'],
        config=BotoConfig(
            connect_timeout=5, read_timeout=30,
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

def _put(cli, bucket, key, data):
    t0 = time.perf_counter()
    cli.put_object(Bucket=bucket, Key=key, Body=data)
    return time.perf_counter()-t0

def _get(cli, bucket, key):
    t0 = time.perf_counter()
    obj = cli.get_object(Bucket=bucket, Key=key)
    data = obj['Body'].read()
    return data, time.perf_counter()-t0

def _delete(cli, bucket, key):
    try: cli.delete_object(Bucket=bucket, Key=key)
    except Exception: pass

# ══════════════════════════════════════════════════════════════════════════════
# RS helpers
# ══════════════════════════════════════════════════════════════════════════════
def rs_encode(data):
    pad = (-len(data)) % RS_K
    data_padded = data + bytes(pad)
    shard_size  = len(data_padded) // RS_K
    data_shards = [data_padded[i*shard_size:(i+1)*shard_size] for i in range(RS_K)]
    enc = zfec.Encoder(RS_K, RS_N)
    return enc.encode(data_shards), shard_size, len(data), pad

def rs_decode(shards, indices, shard_size, orig_len):
    dec = zfec.Decoder(RS_K, RS_N)
    return b''.join(dec.decode(shards, indices))[:orig_len]

# ══════════════════════════════════════════════════════════════════════════════
# Download helper: fetch shards from a subset of CSPs
# ══════════════════════════════════════════════════════════════════════════════
def download_from_csps(online_csps, good_clients, iid, orig_hash, meta_info, mk):
    """
    Attempt to download and reconstruct from the given set of online CSPs.
    Returns (success, elapsed_ms, error_msg).
    """
    t0 = time.perf_counter()
    fetched = {}     # shard_index → decrypted bytes
    shares  = {}     # csp_name → (x, y) share

    def fetch_csp(csp_name):
        cli    = good_clients[csp_name]
        bucket = CLOUDS[csp_name]['bucket']
        idx    = CSP_NAMES.index(csp_name)
        local  = {}
        for si in SHARD_LAYOUT[csp_name]['data'] + SHARD_LAYOUT[csp_name]['parity']:
            try:
                data, _ = _get(cli, bucket, f'{iid}/shard_{si}')
                local[si] = data
            except Exception:
                pass   # shard unreachable
        try:
            share_bytes, _ = _get(cli, bucket, f'{iid}/share')
            share = (idx+1, int.from_bytes(share_bytes,'big'))
        except Exception:
            share = None
        return csp_name, local, share

    with ThreadPoolExecutor(max_workers=len(online_csps)) as ex:
        futs = [ex.submit(fetch_csp, c) for c in online_csps]
        for f in as_completed(futs):
            csp, ls, sh = f.result()
            fetched.update(ls)
            if sh: shares[csp] = sh

    elapsed_ms = (time.perf_counter()-t0)*1000

    # Check we have enough shards
    if len(fetched) < RS_K:
        return False, elapsed_ms, (
            f'Only {len(fetched)} shards available, need {RS_K}')

    # Reconstruct master key
    if len(shares) < 2:
        return False, elapsed_ms, (
            f'Only {len(shares)} Shamir share(s) available, need 2')

    try:
        share_list = list(shares.values())
        mk_rec = shamir_reconstruct(share_list[0], share_list[1])
    except Exception as e:
        return False, elapsed_ms, f'Shamir reconstruction failed: {e}'

    # Decrypt shards and RS-decode
    try:
        dec_shards = {}
        for si, enc_data in fetched.items():
            key = derive_shard_key(mk_rec, si)
            dec_shards[si] = decrypt_shard(key, enc_data)

        indices = sorted(dec_shards.keys())[:RS_K]
        shard_list = [dec_shards[i] for i in indices]
        recovered = rs_decode(shard_list, indices,
                              meta_info['shard_size'], meta_info['orig_len'])

        if hashlib.sha256(recovered).hexdigest() == orig_hash:
            return True, elapsed_ms, None
        else:
            return False, elapsed_ms, 'Hash mismatch after reconstruction'
    except Exception as e:
        return False, elapsed_ms, str(e)

# ══════════════════════════════════════════════════════════════════════════════
# Core iteration logic
# ══════════════════════════════════════════════════════════════════════════════
def run_iteration(iteration, file_size_mb, clients_all, offline_seq):
    """
    offline_seq: [first_csp_to_fail, second_csp_to_fail]
    The two CSPs that are taken down sequentially during this iteration.
    """
    first_offline  = offline_seq[0]
    second_offline = offline_seq[1]

    result = {
        'iteration':      iteration,
        'file_size_mb':   file_size_mb,
        'offline_seq':    offline_seq,
    }

    # ── 1. Generate and upload (all CSPs online) ──────────────────────────────
    plaintext = secrets.token_bytes(file_size_mb * 1024 * 1024)
    orig_hash = hashlib.sha256(plaintext).hexdigest()
    mk        = secrets.token_bytes(32)
    iid       = secrets.token_hex(8)

    all_shards, shard_size, orig_len, pad = rs_encode(plaintext)
    enc_shards = [encrypt_shard(derive_shard_key(mk, i), bytes(s))
                  for i,s in enumerate(all_shards)]
    shares = shamir_split(mk)

    meta = json.dumps({'shard_size':shard_size,'orig_len':orig_len,
                       'pad':pad,'file_size_mb':file_size_mb}).encode()

    def upload_csp(csp_name):
        cli = clients_all[csp_name]; bucket = CLOUDS[csp_name]['bucket']
        ensure_bucket(cli, bucket)
        idx = CSP_NAMES.index(csp_name)
        t0 = time.perf_counter()
        for si in SHARD_LAYOUT[csp_name]['data'] + SHARD_LAYOUT[csp_name]['parity']:
            _put(cli, bucket, f'{iid}/shard_{si}', enc_shards[si])
        _put(cli, bucket, f'{iid}/share', shares[idx][1].to_bytes(66,'big'))
        if csp_name == 'Japan':
            _put(cli, bucket, f'{iid}/meta', meta)
        return time.perf_counter()-t0

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=3) as ex:
        list(ex.map(upload_csp, CSP_NAMES))
    result['upload_wall_ms'] = round((time.perf_counter()-t0)*1000, 2)

    meta_info = {'shard_size': shard_size, 'orig_len': orig_len, 'pad': pad}

    # ── Scenario 0: baseline (all 3 online) ───────────────────────────────────
    ok0, ms0, err0 = download_from_csps(
        CSP_NAMES, clients_all, iid, orig_hash, meta_info, mk)
    result['s0_dl_ms']        = round(ms0, 2)
    result['s0_integrity_ok'] = ok0

    # ── Scenario 1: first CSP offline ─────────────────────────────────────────
    online_s1 = [c for c in CSP_NAMES if c != first_offline]
    # Use real clients for online CSPs; blocked client for offline CSP (not used)
    ok1, ms1, err1 = download_from_csps(
        online_s1, clients_all, iid, orig_hash, meta_info, mk)
    result['s1_offline_csp']        = first_offline
    result['s1_dl_ms']              = round(ms1, 2)
    result['s1_integrity_ok']       = ok1
    result['s1_degraded_penalty_ms'] = round(ms1 - ms0, 2)
    result['s1_shards_available']   = RS_N - len(SHARD_LAYOUT[first_offline]['data'] +
                                                  SHARD_LAYOUT[first_offline]['parity'])

    # ── Scenario 2: two CSPs offline (below RS_K threshold) ───────────────────
    online_s2 = [c for c in CSP_NAMES if c not in (first_offline, second_offline)]
    # Only 1 CSP remains → 3 shards → below RS_K
    s2_shards = sum(len(SHARD_LAYOUT[c]['data']) + len(SHARD_LAYOUT[c]['parity'])
                    for c in online_s2)
    ok2, ms2, err2 = download_from_csps(
        online_s2, clients_all, iid, orig_hash, meta_info, mk)
    result['s2_offline_csps']             = [first_offline, second_offline]
    result['s2_shards_available']         = s2_shards
    result['s2_reconstruction_failed']   = not ok2   # True = expected (graceful failure)
    result['s2_error']                    = err2 or ''
    result['s2_dl_ms']                    = round(ms2, 2)

    # ── Scenario 3: recovery (first failed CSP comes back) ───────────────────
    # first_offline returns → online are first_offline + remaining_online_s2
    online_s3 = [c for c in CSP_NAMES if c != second_offline]
    ok3, ms3, err3 = download_from_csps(
        online_s3, clients_all, iid, orig_hash, meta_info, mk)
    result['s3_recovered_csp']   = first_offline
    result['s3_offline_csp']     = second_offline
    result['s3_dl_ms']           = round(ms3, 2)
    result['s3_integrity_ok']    = ok3

    # Full cycle: s0 ✓, s1 ✓, s2 fails gracefully, s3 ✓
    result['full_cycle_ok'] = (
        ok0 and ok1 and (not ok2) and ok3
    )

    # ── Cleanup ───────────────────────────────────────────────────────────────
    def cleanup(csp_name):
        cli = clients_all[csp_name]; bucket = CLOUDS[csp_name]['bucket']
        for si in SHARD_LAYOUT[csp_name]['data'] + SHARD_LAYOUT[csp_name]['parity']:
            _delete(cli, bucket, f'{iid}/shard_{si}')
        for k in ('share','meta'):
            _delete(cli, bucket, f'{iid}/{k}')

    with ThreadPoolExecutor(max_workers=3) as ex:
        list(ex.map(cleanup, CSP_NAMES))

    return result

# ══════════════════════════════════════════════════════════════════════════════
# Main
# ══════════════════════════════════════════════════════════════════════════════
def main():
    args       = parse_args()
    ITERATIONS = args.iterations

    if not setup_tc_netem():
        print('[tc] Could not apply kernel shaping (need root + Linux).')

    # All three clients use real endpoints (failures are simulated in download logic)
    clients_all = {c: make_client(c, blocked=False) for c in CSP_NAMES}
    for c, cli in clients_all.items():
        ensure_bucket(cli, CLOUDS[c]['bucket'])

    # Offline sequence rotates: (Japan→APAC), (APAC→US), (US→Japan), ...
    offline_sequences = [
        (CSP_NAMES[i % 3], CSP_NAMES[(i+1) % 3])
        for i in range(ITERATIONS)
    ]

    print(f'\nRuns : {ITERATIONS} iterations x {len(FILE_SIZES)} sizes')
    print(f'       = {ITERATIONS*len(FILE_SIZES)} total iterations\n')
    print(f'{"It":>3}  {"MB":>5}  {"Up(s)":>7}  {"S0(s)":>6}  {"S1(s)":>6}  '
          f'{"S1off":>6}  {"S2fail":>6}  {"S3(s)":>6}  Cycle')

    all_results = []

    try:
        for size_mb in FILE_SIZES:
            print(f'\n── File size: {size_mb} MB {"─"*50}')
            for it in range(1, ITERATIONS+1):
                seq = list(offline_sequences[(it-1) % 3])
                r   = run_iteration(it, size_mb, clients_all, seq)
                all_results.append(r)

                cycle = '✓' if r['full_cycle_ok'] else '✗'
                s2f   = '✓' if r['s2_reconstruction_failed'] else '✗'  # ✓ = graceful fail (expected)
                print(
                    f"  iter {it:>3}  {size_mb:>4} MB  "
                    f"up={r['upload_wall_ms']/1000:5.1f}s  "
                    f"s0={r['s0_dl_ms']/1000:5.1f}s  "
                    f"s1={r['s1_dl_ms']/1000:5.1f}s  "
                    f"off={r['s1_offline_csp'][:2]:>2}  "
                    f"s2fail={s2f}  "
                    f"s3={r['s3_dl_ms']/1000:5.1f}s  {cycle}"
                )
                RESULT_FILE.write_text(json.dumps(all_results, indent=2))

    except KeyboardInterrupt:
        print('\n[interrupted] Saving partial results…')
    finally:
        teardown_tc()

    RESULT_FILE.write_text(json.dumps(all_results, indent=2))

    print(f'\n{"="*80}')
    print('SUMMARY')
    print(f'{"="*80}')
    print(f'{"MB":>5}  {"S0(s)":>7}  {"S1(s)":>7}  {"Penalty(s)":>10}  '
          f'{"S2fail%":>8}  {"S3(s)":>7}  {"Cycle%":>7}')
    for size_mb in FILE_SIZES:
        rows = [r for r in all_results if r['file_size_mb']==size_mb]
        if not rows: continue
        print(
            f"{size_mb:>5}  "
            f"{mean(r['s0_dl_ms'] for r in rows)/1000:7.2f}  "
            f"{mean(r['s1_dl_ms'] for r in rows)/1000:7.2f}  "
            f"{mean(r['s1_degraded_penalty_ms'] for r in rows)/1000:10.2f}  "
            f"{100*sum(1 for r in rows if r['s2_reconstruction_failed'])/len(rows):8.1f}  "
            f"{mean(r['s3_dl_ms'] for r in rows)/1000:7.2f}  "
            f"{100*sum(1 for r in rows if r['full_cycle_ok'])/len(rows):7.1f}"
        )
    print(f'\nResults saved to: {RESULT_FILE}')

if __name__ == '__main__':
    main()
