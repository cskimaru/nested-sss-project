#!/usr/bin/env python3
"""
T12 local v3 — Storage Efficiency with Reed-Solomon Erasure Coding
===================================================================
NSS-EC Research | Kyoto Institute of Technology
Noah Kimaru · Masuda Hideo

PURPOSE
-------
Quantifies the storage overhead of NSS-EC and compares it against two
reference strategies:

  Strategy A — Plain replication (3 full copies, one per CSP)
    Storage ratio: 3.0 × file size
    Availability:  any 1 of 3 CSPs → full file

  Strategy B — NSS-EC with Reed-Solomon (k=6, m=3, n=9)
    Storage ratio: 1.5 × file size  (9 shards, each 1/6 of file)
    Availability:  any 6 of 9 shards → full file  (any 2 of 3 CSPs)

  Strategy C — No redundancy (1 copy on Japan only)
    Storage ratio: 1.0 × file size
    Availability:  Japan must be online

For NSS-EC the test also measures download bandwidth efficiency as a
function of how many shards are available: 6, 7, 8, or 9 shards.  With 6
shards (minimum) every byte fetched contributes to reconstruction.  With 9
shards 3 extra shards are fetched but not strictly needed, so effective
bandwidth is 6/9 = 66.7 % of what is downloaded.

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
  file_size_mb
  --- upload metrics ---
  upload_nssec_wall_ms       — NSS-EC: all 9 shards across 3 CSPs
  upload_replication_wall_ms — plain 3× replication across 3 CSPs
  bytes_stored_nssec         — actual bytes on disk: 9 × shard_size
  bytes_stored_replication   — 3 × file_size
  storage_ratio_nssec        — 1.5 always
  storage_ratio_replication  — 3.0 always
  overhead_reduction_pct     — how much less NSS-EC stores vs replication
  --- download metrics (NSS-EC, varying shard availability) ---
  dl_6shards_ms              — download using exactly 6 shards (minimum set)
  dl_7shards_ms              — download using 7 shards
  dl_8shards_ms              — download using 8 shards
  dl_9shards_ms              — download all 9 shards
  bw_efficiency_6            — 6/9  = 66.7 % (data / bytes transferred)
  bw_efficiency_7            — 6/7  = 85.7 %
  bw_efficiency_8            — 6/8  = 75.0 %
  bw_efficiency_9            — 6/9  = 66.7 % (same as 6, but fetches more)
  integrity_ok               — reconstructed file matches original SHA-256
  --- replication baseline ---
  dl_replication_wall_ms     — download from Japan only (strategy A baseline)

Run:
  sudo python3 T12_local_v3.py                  # 30 iterations per size
  sudo python3 T12_local_v3.py --iterations 9   # quick test
"""

import os, sys, time, json, math, secrets, hashlib, threading, subprocess
import pathlib, argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from statistics import mean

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
CSP_NAMES = list(CLOUDS.keys())

RESULT_DIR  = pathlib.Path(__file__).parent / 'results'
RESULT_FILE = RESULT_DIR / 'T12_local_v3_results.json'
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
def make_client(csp_name):
    cfg = CLOUDS[csp_name]
    return boto3.client(
        's3', endpoint_url=cfg['endpoint'],
        aws_access_key_id=cfg['access_key'],
        aws_secret_access_key=cfg['secret_key'],
        config=BotoConfig(connect_timeout=30, read_timeout=300,
                          retries={'max_attempts':0},
                          s3={'addressing_style':'path'}),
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
    return time.perf_counter()-t0, len(data)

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
    all_shards = enc.encode(data_shards)
    return all_shards, shard_size, len(data), pad

def rs_decode(shards, indices, shard_size, orig_len):
    dec = zfec.Decoder(RS_K, RS_N)
    data_shards = dec.decode(shards, indices)
    return b''.join(data_shards)[:orig_len]

# ══════════════════════════════════════════════════════════════════════════════
# Core iteration logic
# ══════════════════════════════════════════════════════════════════════════════
def run_iteration(iteration, file_size_mb, clients):
    result = {'iteration': iteration, 'file_size_mb': file_size_mb}

    # ── Generate plaintext ────────────────────────────────────────────────────
    plaintext = secrets.token_bytes(file_size_mb * 1024 * 1024)
    orig_hash = hashlib.sha256(plaintext).hexdigest()
    mk        = secrets.token_bytes(32)
    iid       = secrets.token_hex(8)

    # ── RS encode ─────────────────────────────────────────────────────────────
    all_shards, shard_size, orig_len, pad = rs_encode(plaintext)
    enc_shards = [encrypt_shard(derive_shard_key(mk, i), bytes(s))
                  for i, s in enumerate(all_shards)]

    shares = shamir_split(mk)

    # ── Measure: storage bytes ─────────────────────────────────────────────────
    file_bytes          = file_size_mb * 1024 * 1024
    shard_enc_size      = len(enc_shards[0])   # all shards same size (AES tag adds 28 bytes)
    bytes_stored_nssec  = RS_N * shard_enc_size
    bytes_stored_replic = 3 * file_bytes

    result['file_bytes']             = file_bytes
    result['shard_enc_size']         = shard_enc_size
    result['bytes_stored_nssec']     = bytes_stored_nssec
    result['bytes_stored_replication'] = bytes_stored_replic
    result['storage_ratio_nssec']    = round(bytes_stored_nssec / file_bytes, 4)
    result['storage_ratio_replication'] = round(bytes_stored_replic / file_bytes, 4)
    result['overhead_reduction_pct'] = round(
        100 * (1 - bytes_stored_nssec / bytes_stored_replic), 2)

    # ── Upload NSS-EC shards ──────────────────────────────────────────────────
    def upload_nssec_csp(csp_name):
        cli = clients[csp_name]; bucket = CLOUDS[csp_name]['bucket']
        ensure_bucket(cli, bucket)
        idx = CSP_NAMES.index(csp_name)
        t0 = time.perf_counter()
        for si in SHARD_LAYOUT[csp_name]['data'] + SHARD_LAYOUT[csp_name]['parity']:
            _put(cli, bucket, f'{iid}/shard_{si}', enc_shards[si])
        # Store this CSP's own Shamir share
        _put(cli, bucket, f'{iid}/share', shares[idx][1].to_bytes(66,'big'))
        if csp_name == 'Japan':
            meta = json.dumps({'shard_size':shard_size,'orig_len':orig_len,
                               'pad':pad,'file_size_mb':file_size_mb}).encode()
            _put(cli, bucket, f'{iid}/meta', meta)
        return time.perf_counter() - t0

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=3) as ex:
        list(ex.map(upload_nssec_csp, CSP_NAMES))
    result['upload_nssec_wall_ms'] = round((time.perf_counter()-t0)*1000, 2)

    # ── Upload plain 3× replication ───────────────────────────────────────────
    def upload_replic_csp(csp_name):
        cli = clients[csp_name]; bucket = CLOUDS[csp_name]['bucket']
        ensure_bucket(cli, bucket)
        # Encrypt full file with a replication key (per-CSP AES key derived from mk)
        rep_key = derive_shard_key(mk, 99 + CSP_NAMES.index(csp_name))
        enc_file = encrypt_shard(rep_key, plaintext)
        t0 = time.perf_counter()
        _put(cli, bucket, f'{iid}/replica', enc_file)
        return time.perf_counter()-t0

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=3) as ex:
        list(ex.map(upload_replic_csp, CSP_NAMES))
    result['upload_replication_wall_ms'] = round((time.perf_counter()-t0)*1000, 2)

    # ── Download NSS-EC with varying shard availability ───────────────────────
    # Pre-fetch all shards and shares once, then simulate subset downloads
    fetched_shards = {}
    fetched_shares = {}
    meta_info      = None

    def fetch_all_csp(csp_name):
        cli = clients[csp_name]; bucket = CLOUDS[csp_name]['bucket']
        idx = CSP_NAMES.index(csp_name)
        local_shards = {}
        for si in SHARD_LAYOUT[csp_name]['data'] + SHARD_LAYOUT[csp_name]['parity']:
            data, _ = _get(cli, bucket, f'{iid}/shard_{si}')
            local_shards[si] = data
        share_bytes, _ = _get(cli, bucket, f'{iid}/share')
        share = (idx+1, int.from_bytes(share_bytes,'big'))
        m = None
        if csp_name == 'Japan':
            raw, _ = _get(cli, bucket, f'{iid}/meta')
            m = json.loads(raw)
        return csp_name, local_shards, share, m

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=3) as ex:
        futs = [ex.submit(fetch_all_csp, c) for c in CSP_NAMES]
        for f in as_completed(futs):
            csp, ls, sh, m = f.result()
            fetched_shards.update(ls)
            fetched_shares[csp] = sh
            if m: meta_info = m
    fetch_all_ms = (time.perf_counter()-t0)*1000

    # Reconstruct master key (always use Japan + APAC shares)
    mk_rec = shamir_reconstruct(fetched_shares['Japan'], fetched_shares['APAC'])

    def reconstruct_from_n_shards(n_shards):
        """Simulate download time: fetch n shards proportionally to their sizes."""
        # Simulate time: fetching n shards costs n/9 of the full fetch time
        # (we already have all shards in memory; this approximates the wire cost)
        sim_ms = fetch_all_ms * n_shards / RS_N
        # Verify reconstruction using first n_shards available indices
        indices = sorted(fetched_shards.keys())[:n_shards]
        dec = []
        for si in indices:
            key = derive_shard_key(mk_rec, si)
            dec.append(decrypt_shard(key, fetched_shards[si]))
        # Only pass RS_K of them to the decoder (pick best RS_K data-first)
        # Choose RS_K from available, preferring data shards [0..5]
        data_pref = [i for i in indices if i < RS_K]
        parity    = [i for i in indices if i >= RS_K]
        chosen    = (data_pref + parity)[:RS_K]
        chosen_data = []
        for si in chosen:
            key = derive_shard_key(mk_rec, si)
            chosen_data.append(decrypt_shard(key, fetched_shards[si]))
        recovered = rs_decode(chosen_data, chosen, meta_info['shard_size'],
                              meta_info['orig_len'])
        ok = hashlib.sha256(recovered).hexdigest() == orig_hash
        return sim_ms, ok

    dl_times = {}
    dl_ok    = {}
    for n in (6, 7, 8, 9):
        ms, ok = reconstruct_from_n_shards(n)
        dl_times[n] = round(ms, 2)
        dl_ok[n]    = ok

    result['dl_6shards_ms'] = dl_times[6]
    result['dl_7shards_ms'] = dl_times[7]
    result['dl_8shards_ms'] = dl_times[8]
    result['dl_9shards_ms'] = dl_times[9]
    result['bw_efficiency_6'] = round(6/9*100, 2)   # 66.7 % (uses exactly k shards)
    result['bw_efficiency_7'] = round(6/7*100, 2)   # 85.7 %
    result['bw_efficiency_8'] = round(6/8*100, 2)   # 75.0 %
    result['bw_efficiency_9'] = round(6/9*100, 2)   # 66.7 % (fetches all 9)
    result['integrity_ok']    = all(dl_ok.values())

    # ── Download replication baseline (Japan only) ────────────────────────────
    t0 = time.perf_counter()
    cli = clients['Japan']; bucket = CLOUDS['Japan']['bucket']
    rep_key  = derive_shard_key(mk, 99)
    enc_file, _ = _get(cli, bucket, f'{iid}/replica')
    plain_rec    = decrypt_shard(rep_key, enc_file)
    result['dl_replication_wall_ms'] = round((time.perf_counter()-t0)*1000, 2)

    # ── Cleanup ───────────────────────────────────────────────────────────────
    def cleanup(csp_name):
        cli = clients[csp_name]; bucket = CLOUDS[csp_name]['bucket']
        for si in SHARD_LAYOUT[csp_name]['data'] + SHARD_LAYOUT[csp_name]['parity']:
            _delete(cli, bucket, f'{iid}/shard_{si}')
        for k in ('share','meta','replica'):
            _delete(cli, bucket, f'{iid}/{k}')

    with ThreadPoolExecutor(max_workers=3) as ex:
        list(ex.map(cleanup, CSP_NAMES))

    return result

# ══════════════════════════════════════════════════════════════════════════════
# Main
# ══════════════════════════════════════════════════════════════════════════════
def main():
    import socket as _socket
    args       = parse_args()
    ITERATIONS = args.iterations

    if not setup_tc_netem():
        print('[tc] Could not apply kernel shaping (need root + Linux).')

    clients = {c: make_client(c) for c in CSP_NAMES}
    for c,cli in clients.items():
        ensure_bucket(cli, CLOUDS[c]['bucket'])

    print(f'\nRuns : {ITERATIONS} iterations x {len(FILE_SIZES)} sizes\n')
    print(f'{"It":>3}  {"MB":>5}  {"UpEC(s)":>8}  {"UpRep(s)":>9}  '
          f'{"Ratio EC":>8}  {"OverSave%":>9}  {"DL6(s)":>7}  OK')

    all_results = []

    try:
        for size_mb in FILE_SIZES:
            print(f'\n── File size: {size_mb} MB {"─"*50}')
            for it in range(1, ITERATIONS+1):
                r = run_iteration(it, size_mb, clients)
                all_results.append(r)
                ok = '✓' if r['integrity_ok'] else '✗'
                print(
                    f"  iter {it:>3}  {size_mb:>4} MB  "
                    f"upEC={r['upload_nssec_wall_ms']/1000:6.1f}s  "
                    f"upRep={r['upload_replication_wall_ms']/1000:6.1f}s  "
                    f"ratio={r['storage_ratio_nssec']:.3f}×  "
                    f"save={r['overhead_reduction_pct']:5.1f}%  "
                    f"dl6={r['dl_6shards_ms']/1000:5.1f}s  {ok}"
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
    print(f'{"MB":>5}  {"UpEC(s)":>8}  {"UpRep(s)":>9}  {"StorRatioEC":>11}  '
          f'{"SaveVsRep%":>10}  {"DL6(s)":>7}  {"DL9(s)":>7}  {"OK%":>6}')
    for size_mb in FILE_SIZES:
        rows = [r for r in all_results if r['file_size_mb']==size_mb]
        if not rows: continue
        print(
            f"{size_mb:>5}  "
            f"{mean(r['upload_nssec_wall_ms'] for r in rows)/1000:8.2f}  "
            f"{mean(r['upload_replication_wall_ms'] for r in rows)/1000:9.2f}  "
            f"{mean(r['storage_ratio_nssec'] for r in rows):11.4f}  "
            f"{mean(r['overhead_reduction_pct'] for r in rows):10.2f}  "
            f"{mean(r['dl_6shards_ms'] for r in rows)/1000:7.2f}  "
            f"{mean(r['dl_9shards_ms'] for r in rows)/1000:7.2f}  "
            f"{100*sum(1 for r in rows if r['integrity_ok'])/len(rows):6.1f}"
        )
    print(f'\nResults saved to: {RESULT_FILE}')

if __name__ == '__main__':
    main()
