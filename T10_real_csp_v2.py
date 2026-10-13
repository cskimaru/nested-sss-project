"""
T10 v2 — Data Availability via Erasure Coding (Real CSPs)
NSS M2 Research | Kyoto Institute of Technology | Noah Kimaru | Masuda Hideo

UPLOAD TIMING EXPLAINED
──────────────────────
All 3 CSP uploads run in PARALLEL (ThreadPoolExecutor, max_workers=3).
  • per_csp_ms  = each CSP's individual upload duration (its own clock)
  • total_ms    = wall-clock from first thread start to last thread finish
                = time of the SLOWEST CSP (B2 dominates at ~130s for 100MB)

  Example for 100MB:
    Wasabi  →  4,500ms  ┐
    R2      → 15,000ms  ├── all running simultaneously
    B2      →130,000ms  ┘
    total_ms = 130,000ms  (not 149,500ms — they overlap)

ERASURE SCENARIO (realistic simulation)
────────────────────────────────────────
For each ERASURE iteration one CSP is genuinely blocked by replacing its
endpoint with an unreachable address (http://0.0.0.0:1).
  1. HC runs → blocked CSP fails all 3 retries → marked OFFLINE
  2. Upload runs → skips blocked CSP (only 2 CSPs receive pieces)
  3. Normal download → uses 2 available CSPs, XOR reconstructs missing shard
  4. Erasure download → same path (system already adapted from step 2)
  5. Endpoint restored → next iteration all 3 CSPs online again

This is as close to a real multi-cloud outage as possible without firewall rules.
The blocked CSP rotation: B2 → R2 → Wasabi → B2 → R2 across the 5 iterations.

STORAGE OVERHEAD
────────────────
1.50x is permanent — it does NOT change when all CSPs are online.
XOR erasure always stores: shard_0 (50%) + shard_1 (50%) + parity (50%) = 150%
Parity is the price of being able to recover from any 1 CSP going offline.
"""

import os, json, time, secrets, hashlib, math, statistics, copy
import boto3
from concurrent.futures import ThreadPoolExecutor, as_completed
from botocore.config import Config
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend

# ── Credentials ──────────────────────────────────────────────────────────────
try:
    import sys; sys.path.insert(0, os.path.expanduser("~"))
    from real_csp_config import CSP_CONFIG
except ImportError:
    CSP_CONFIG = {
        "Wasabi": {
            "endpoint": "https://s3.ap-northeast-1.wasabisys.com",
            "bucket":   "nss-research",
            "ak":       "REPLACE_ME",
            "sk":       "REPLACE_ME",
            "region":   "ap-northeast-1",
            "provider": "Wasabi (Osaka)",
        },
        "B2": {
            "endpoint": "https://s3.us-east-005.backblazeb2.com",
            "bucket":   "sucket",
            "ak":       "REPLACE_ME",
            "sk":       "REPLACE_ME",
            "region":   "us-east-005",
            "provider": "Backblaze B2 (US-East)",
        },
        "R2": {
            "endpoint": "https://REPLACE_ME.r2.cloudflarestorage.com",
            "bucket":   "nss-research",
            "ak":       "REPLACE_ME",
            "sk":       "REPLACE_ME",
            "region":   "auto",
            "provider": "Cloudflare R2 (Osaka)",
        },
    }

# ── Test parameters ───────────────────────────────────────────────────────────
FILE_SIZES   = [100, 200, 300]    # MB
ITERATIONS   = 5
HC_TIMEOUT   = 10                 # seconds, per HC attempt
HC_RETRIES   = 3                  # attempts before declaring CSP offline
RESULT_FILE  = os.path.expanduser("~/nss_test_results/T10/T10_real_csp_v2.json")
os.makedirs(os.path.dirname(RESULT_FILE), exist_ok=True)

CL = list(CSP_CONFIG.keys())     # ["Wasabi", "B2", "R2"]

# ── Shamir secret sharing (k=2, n=3) ─────────────────────────────────────────
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F

def shamir_split(secret_bytes, p=P):
    s = int.from_bytes(secret_bytes, 'big') % p
    a = secrets.randbelow(p)
    return [(i + 1, (s + a * (i + 1)) % p) for i in range(3)]

def shamir_recover(shares, p=P):
    (x0, y0), (x1, y1) = shares
    t0 = (y0 * ((-x1) % p) % p) * pow((x0 - x1) % p, p - 2, p) % p
    t1 = (y1 * ((-x0) % p) % p) * pow((x1 - x0) % p, p - 2, p) % p
    return ((t0 + t1) % p).to_bytes(32, 'big')

def pack_share(raw):
    return (raw[0], int.from_bytes(raw[1:], 'big'))

# ── Key derivation ────────────────────────────────────────────────────────────
def derive_key(master_key, idx):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=master_key,
                info=str(idx).encode(), backend=default_backend()).derive(master_key)

# ── XOR erasure coding ────────────────────────────────────────────────────────
def erasure_encode(data):
    orig_len = len(data)
    if orig_len % 2:
        data = data + b'\x00'
    half = len(data) // 2
    s0, s1 = data[:half], data[half:]
    parity = bytes(a ^ b for a, b in zip(s0, s1))
    hdr = orig_len.to_bytes(8, 'big') + half.to_bytes(8, 'big')
    return hdr + s0, hdr + s1, hdr + parity

def erasure_decode(sa, sb, idx_a, idx_b):
    orig_len = int.from_bytes(sa[:8], 'big')
    pa, pb = sa[16:], sb[16:]
    ids = frozenset([idx_a, idx_b])
    if ids == frozenset([0, 1]):
        return (pa + pb)[:orig_len]
    elif ids == frozenset([0, 2]):
        s0 = pa if idx_a == 0 else pb
        p  = pb if idx_a == 0 else pa
        return (s0 + bytes(a ^ b for a, b in zip(s0, p)))[:orig_len]
    elif ids == frozenset([1, 2]):
        s1 = pa if idx_a == 1 else pb
        p  = pb if idx_a == 1 else pa
        return (bytes(a ^ b for a, b in zip(s1, p)) + s1)[:orig_len]
    raise ValueError(f"Invalid shard indices: {idx_a}, {idx_b}")

# ── S3 client (uses live_config — can be modified per iteration) ──────────────
# live_config is a dict that mirrors CSP_CONFIG but may have one CSP's endpoint
# replaced with an unreachable address to simulate a real outage.
_live_config = None

def get_client(name):
    c = _live_config[name]
    return boto3.client(
        's3',
        endpoint_url=c['endpoint'],
        aws_access_key_id=c['ak'],
        aws_secret_access_key=c['sk'],
        config=Config(
            signature_version='s3v4',
            connect_timeout=HC_TIMEOUT,
            read_timeout=300,
            retries={'max_attempts': 1, 'mode': 'standard'},
        ),
        region_name=c.get('region', 'auto'),
    )

def put_obj(name, key, data):
    c = _live_config[name]
    get_client(name).put_object(Bucket=c['bucket'], Key=key,
                                Body=bytes(data), ContentLength=len(data))

def get_obj(name, key):
    c = _live_config[name]
    return get_client(name).get_object(Bucket=c['bucket'], Key=key)['Body'].read()

def del_obj(name, key):
    try:
        c = _live_config[name]
        get_client(name).delete_object(Bucket=c['bucket'], Key=key)
    except Exception:
        pass

# ── Health check ──────────────────────────────────────────────────────────────
def hc_one(name):
    """
    Check one CSP. Tries HC_RETRIES times with HC_TIMEOUT seconds each.
    Returns (name, online, latency_ms, error_or_None).
    If the endpoint is unreachable (simulated outage) it will genuinely fail.
    """
    c = _live_config[name]
    for attempt in range(1, HC_RETRIES + 1):
        t0 = time.perf_counter()
        try:
            get_client(name).head_bucket(Bucket=c['bucket'])
            ms = round((time.perf_counter() - t0) * 1000, 1)
            return name, True, ms, None
        except Exception as e:
            ms = round((time.perf_counter() - t0) * 1000, 1)
            if attempt == HC_RETRIES:
                return name, False, ms, str(e)[:120]
            time.sleep(1)

def run_hc():
    """Run HC on all CSPs in parallel. Returns {name: {online, latency_ms, error}}."""
    results = {}
    with ThreadPoolExecutor(max_workers=3) as ex:
        for name, online, ms, err in [f.result() for f in
                                       as_completed([ex.submit(hc_one, n) for n in CL])]:
            results[name] = {"online": online, "latency_ms": ms, "error": err}
    return results

def print_hc(hc, label=""):
    if label:
        print(f"  [{label}]")
    for name in CL:
        r = hc[name]
        sym = "✓" if r["online"] else "✗ OFFLINE"
        err = f" → {r['error'][:70]}" if r.get("error") else ""
        print(f"    {name:<10} {sym}  {r['latency_ms']:.0f}ms{err}")

# ── Upload (parallel to all online CSPs) ─────────────────────────────────────
def upload_file(fid, data, hc):
    """
    Upload pieces to every CSP that HC found online, in parallel.

    TIMING:
      per_csp_ms[name] = that CSP's individual upload duration
      total_ms         = wall-clock (start → last thread finishes)
                       = time of the SLOWEST CSP, because all run in parallel

    If a CSP that HC said was online then errors during upload (e.g. mid-transfer
    failure), it is recorded in upload_errors and treated as offline for this file.
    """
    n = 9
    sz = math.ceil(len(data) / n)
    pieces = [data[i * sz:(i + 1) * sz] for i in range(n)]

    master_key = secrets.token_bytes(32)
    piece_keys = [derive_key(master_key, i) for i in range(n)]
    nonces     = [secrets.token_bytes(12) for _ in range(n)]
    aad        = [f"{fid}:{i}".encode() for i in range(n)]
    ciphers    = [AESGCM(piece_keys[i]).encrypt(nonces[i], pieces[i], aad[i]) for i in range(n)]
    shards     = [erasure_encode(c) for c in ciphers]   # shards[piece][0/1/2]
    shares     = shamir_split(master_key)

    per_csp_ms  = {}
    upload_errors = {}
    total_bytes = 0
    _lock = __import__('threading').Lock()

    def upload_one_csp(ci, name):
        nonlocal total_bytes
        if not hc[name]["online"]:
            return   # CSP blocked — skip entirely
        t0 = time.perf_counter()
        try:
            nxt = ((ci + 1) % 3) * 3
            own = ci * 3
            for pi in range(n):
                put_obj(name, f"{fid}/s{ci}_p{pi}", shards[pi][ci])
            for ki in range(nxt, nxt + 3):                  # primary keys (next CSP's pieces)
                put_obj(name, f"{fid}/kp{ki}", piece_keys[ki] + nonces[ki])
            for ki in range(own, own + 3):                   # backup keys (own pieces)
                put_obj(name, f"{fid}/kb{ki}", piece_keys[ki] + nonces[ki])
            share_raw = bytes([shares[ci][0]]) + shares[ci][1].to_bytes(32, 'big')
            put_obj(name, f"{fid}/sh{ci}", share_raw)
            elapsed = round((time.perf_counter() - t0) * 1000, 1)
            with _lock:
                per_csp_ms[name] = elapsed
                # count bytes uploaded by this CSP
                for pi in range(n):
                    total_bytes += len(shards[pi][ci])
                total_bytes += 3 * (32 + 12) * 2   # keys+nonces
                total_bytes += 33                   # share
        except Exception as e:
            elapsed = round((time.perf_counter() - t0) * 1000, 1)
            with _lock:
                per_csp_ms[name] = elapsed
                upload_errors[name] = str(e)[:120]

    t_wall_start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=3) as ex:
        futs = [ex.submit(upload_one_csp, i, name) for i, name in enumerate(CL)]
        for f in as_completed(futs):
            f.result()
    total_ms = round((time.perf_counter() - t_wall_start) * 1000, 1)

    offline_csps = [n for n in CL if not hc[n]["online"] or n in upload_errors]
    online_count = len(CL) - len(offline_csps)

    return {
        "success": online_count >= 2,
        "degraded": len(offline_csps) > 0,
        "offline_csps": offline_csps,
        "upload_errors": upload_errors,
        "per_csp_ms": per_csp_ms,
        # total_ms = wall-clock = slowest CSP (they ran in parallel)
        "total_ms": total_ms,
        "storage_bytes": total_bytes,
        "note_timing": "total_ms = slowest CSP (parallel); per_csp_ms = each CSP individually",
    }

# ── Download ──────────────────────────────────────────────────────────────────
def download_file(fid, hc):
    """
    Download from all online CSPs. Automatically skips any CSP that HC marked offline.
    Uses XOR erasure to reconstruct missing shard if 1 CSP is offline.
    """
    offline_idx = next((i for i, name in enumerate(CL) if not hc[name]["online"]), None)
    avail = [(i, name) for i, name in enumerate(CL) if i != offline_idx]
    if len(avail) < 2:
        raise RuntimeError(f"Only {len(avail)} CSP online — cannot reconstruct (need ≥2)")

    aids = [i for i, _ in avail]
    shard_data = {}
    share_data = {}
    key_data   = {}
    per_csp_ms = {}

    def fetch_csp(ci, name):
        t0 = time.perf_counter()
        for pi in range(9):
            shard_data[(ci, pi)] = get_obj(name, f"{fid}/s{ci}_p{pi}")
        share_data[ci] = get_obj(name, f"{fid}/sh{ci}")
        per_csp_ms[name] = round((time.perf_counter() - t0) * 1000, 1)

    def fetch_key(pi):
        primary_ci = (pi // 3 - 1) % 3
        backup_ci  = pi // 3
        if primary_ci != offline_idx:
            key_data[pi] = get_obj(CL[primary_ci], f"{fid}/kp{pi}")
        elif backup_ci != offline_idx:
            key_data[pi] = get_obj(CL[backup_ci], f"{fid}/kb{pi}")
        else:
            raise RuntimeError(f"key_{pi}: all key sources offline")

    t_wall = time.perf_counter()
    with ThreadPoolExecutor(max_workers=len(avail)) as ex:
        for f in as_completed([ex.submit(fetch_csp, ci, n) for ci, n in avail]):
            f.result()
    with ThreadPoolExecutor(max_workers=4) as ex:
        for f in as_completed([ex.submit(fetch_key, pi) for pi in range(9)]):
            f.result()

    master_key = shamir_recover([pack_share(share_data[aids[0]]),
                                  pack_share(share_data[aids[1]])])
    output = []
    for pi in range(9):
        sa = shard_data[(aids[0], pi)]
        sb = shard_data[(aids[1], pi)]
        cipher = erasure_decode(sa, sb, aids[0], aids[1])
        kn = key_data[pi]
        plain = AESGCM(kn[:32]).decrypt(kn[32:44], cipher, f"{fid}:{pi}".encode())
        output.append(plain)

    total_ms = round((time.perf_counter() - t_wall) * 1000, 1)
    skipped = CL[offline_idx] if offline_idx is not None else None
    return b"".join(output), per_csp_ms, total_ms, skipped

# ── Cleanup ───────────────────────────────────────────────────────────────────
def cleanup(fid, csps_that_received_data):
    for ci, name in enumerate(CL):
        if name not in csps_that_received_data:
            continue
        for pi in range(9):
            del_obj(name, f"{fid}/s{ci}_p{pi}")
        nxt = ((ci + 1) % 3) * 3
        own = ci * 3
        for ki in range(nxt, nxt + 3):
            del_obj(name, f"{fid}/kp{ki}")
        for ki in range(own, own + 3):
            del_obj(name, f"{fid}/kb{ki}")
        del_obj(name, f"{fid}/sh{ci}")

# ── Simulate outage: block one CSP by replacing its endpoint ─────────────────
BLOCKED_ENDPOINT = "http://0.0.0.0:1"   # unreachable → HC will genuinely fail

def block_csp(name):
    """Replace CSP endpoint with unreachable address. HC will fail naturally."""
    global _live_config
    _live_config[name] = dict(_live_config[name])
    _live_config[name]['endpoint'] = BLOCKED_ENDPOINT

def restore_csp(name):
    """Restore real endpoint after iteration."""
    global _live_config
    _live_config[name] = dict(CSP_CONFIG[name])

# ── Single iteration ──────────────────────────────────────────────────────────
def run_iteration(fid, file_size_bytes, iter_num, scenario, blocked_csp=None):
    """
    scenario = "NORMAL"  : all 3 CSPs online, full upload + full download
    scenario = "ERASURE" : one CSP is genuinely blocked (endpoint replaced),
                           system detects via HC and adapts automatically

    For ERASURE:
      - blocked_csp endpoint → 0.0.0.0 (unreachable)
      - HC detects it offline (all 3 retries fail with connection error)
      - Upload skips it (only 2 CSPs receive pieces)
      - Download skips it and uses XOR to reconstruct missing shard
      - Endpoint restored afterward
    """
    global _live_config
    _live_config = {n: dict(CSP_CONFIG[n]) for n in CL}  # fresh copy each iteration

    if scenario == "ERASURE" and blocked_csp:
        print(f"  [simulating {blocked_csp} OFFLINE — endpoint → unreachable]")
        block_csp(blocked_csp)

    data_original = secrets.token_bytes(file_size_bytes)
    sha256_ref    = hashlib.sha256(data_original).hexdigest()

    try:
        # ── Pre-upload HC ──
        t0 = time.perf_counter()
        hc = run_hc()
        hc_ms = round((time.perf_counter() - t0) * 1000, 1)
        print_hc(hc, label=f"HC it{iter_num:02d} {scenario}")

        online_csps = [n for n in CL if hc[n]["online"]]
        if len(online_csps) < 2:
            raise RuntimeError(f"Only {len(online_csps)} CSP(s) online after HC — aborting iteration")

        # ── Upload ──
        up = upload_file(fid, data_original, hc)
        if not up["success"]:
            raise RuntimeError("Upload failed — fewer than 2 CSPs received data")

        csps_with_data = [n for n in CL if n in up["per_csp_ms"] and n not in up["upload_errors"]]

        # ── Download (system uses same HC result, skips offline CSP automatically) ──
        data_dl, per_csp_dl, dl_ms, skipped = download_file(fid, hc)
        integrity_ok = (hashlib.sha256(data_dl).hexdigest() == sha256_ref)

        ratio = round(up["storage_bytes"] / file_size_bytes, 3) if up["storage_bytes"] > 0 else None

        return {
            "iteration": iter_num,
            "scenario": scenario,
            "file_size_mb": file_size_bytes // (1024 * 1024),
            "file_size_bytes": file_size_bytes,
            "blocked_csp": blocked_csp,
            "skipped_on_download": skipped,

            # Upload
            "upload_total_ms": up["total_ms"],
            "upload_per_csp_ms": up["per_csp_ms"],
            "upload_degraded": up["degraded"],
            "upload_offline_csps": up["offline_csps"],
            "upload_note": "total_ms = slowest CSP (parallel uploads); per_csp_ms = each CSP alone",

            # Download
            "download_ms": dl_ms,
            "download_per_csp_ms": per_csp_dl,
            "integrity_ok": integrity_ok,

            # Health check
            "hc_ms": hc_ms,
            "hc_results": hc,

            # Storage
            "storage_bytes": up["storage_bytes"],
            "storage_ratio": ratio,
            "overhead_pct": round((ratio - 1) * 100, 1) if ratio else None,
            "upload_mbps": round((file_size_bytes * 8) / (up["total_ms"] / 1000) / 1e6, 2),
        }

    finally:
        if scenario == "ERASURE" and blocked_csp:
            restore_csp(blocked_csp)
            _live_config[blocked_csp] = dict(CSP_CONFIG[blocked_csp])
        cleanup(fid, [n for n in CL if CSP_CONFIG[n] is not None])

# ── Main ──────────────────────────────────────────────────────────────────────
print("=" * 75)
print("T10 v2 — Data Availability via Erasure Coding (Real CSPs)")
print("NSS M2 | Kyoto Institute of Technology | Noah Kimaru | Masuda Hideo")
print("=" * 75)
print(f"CSPs      : {', '.join(f'{n} ({CSP_CONFIG[n][\"provider\"]})' for n in CL)}")
print(f"Sizes     : {FILE_SIZES} MB  |  Iterations: {ITERATIONS}")
print(f"HC policy : {HC_TIMEOUT}s timeout × {HC_RETRIES} retries before OFFLINE")
print(f"Upload    : PARALLEL (total = slowest CSP's time)")
print(f"Erasure   : genuine endpoint block → HC detects → system adapts")
print(f"Results   : {RESULT_FILE}")
print()

# Init live config
_live_config = {n: dict(CSP_CONFIG[n]) for n in CL}

# Initial sanity HC
print("── Initial Health Check ──────────────────────────────────────────────")
init_hc = run_hc()
print_hc(init_hc)
init_offline = [n for n in CL if not init_hc[n]["online"]]
if len(init_offline) > 1:
    print(f"\n⚠ {init_offline} offline at start — need ≥2 CSPs. Aborting.")
    exit(1)
print()

# Erasure skip rotation across iterations: B2, R2, Wasabi, B2, R2
ERASURE_ROTATION = [CL[i % 3] for i in range(ITERATIONS)]

all_results = {}

for smb in FILE_SIZES:
    fs_bytes = smb * 1024 * 1024
    sk = f"{smb}mb"
    all_results[sk] = {"NORMAL": [], "ERASURE": []}

    print(f"\n{'═' * 75}")
    print(f"  FILE SIZE: {smb} MB")
    print(f"{'═' * 75}")

    for scenario in ["NORMAL", "ERASURE"]:
        print(f"\n  ── Scenario: {scenario} ──")
        hdr = f"  {'It':<5} {'UL(ms)':>9} {'DL(ms)':>9} {'HC(ms)':>7} "
        hdr += f"{'Ratio':>7} {'Mbps':>6}  OK  Skip  Wasabi-UL  B2-UL  R2-UL"
        print(hdr)

        for it in range(1, ITERATIONS + 1):
            fid = f"t10v2_{scenario[:1]}_{smb}mb_it{it:03d}_{int(time.time())}"
            blocked = ERASURE_ROTATION[it - 1] if scenario == "ERASURE" else None

            try:
                r = run_iteration(fid, fs_bytes, it, scenario, blocked_csp=blocked)
                all_results[sk][scenario].append(r)

                ok = "✓" if r["integrity_ok"] else "✗"
                skip = r["skipped_on_download"] or "—"
                pms = r["upload_per_csp_ms"]
                w_ul = f"{pms.get('Wasabi', '-'):>8}"
                b_ul = f"{pms.get('B2', '-'):>8}"
                r_ul = f"{pms.get('R2', '-'):>8}"
                deg = " DEG" if r["upload_degraded"] else ""
                print(f"  it{it:02d}  {r['upload_total_ms']:>9.0f} {r['download_ms']:>9.0f} "
                      f"{r['hc_ms']:>7.0f} {r['storage_ratio']:>7.2f}x "
                      f"{r['upload_mbps']:>6.2f}  {ok}   {skip:<6}{w_ul}{b_ul}{r_ul}{deg}")

            except Exception as e:
                print(f"  it{it:02d}  ERROR: {e}")
                all_results[sk][scenario].append({
                    "iteration": it, "scenario": scenario,
                    "file_size_mb": smb, "error": str(e)
                })

            with open(RESULT_FILE, "w") as f:
                json.dump(all_results, f, indent=2)

        valid = [r for r in all_results[sk][scenario] if "integrity_ok" in r]
        if valid:
            avg_ul  = statistics.mean(r["upload_total_ms"] for r in valid)
            avg_dl  = statistics.mean(r["download_ms"] for r in valid)
            n_ok    = sum(1 for r in valid if r["integrity_ok"])
            print(f"  >> {smb}MB {scenario}: avg UL={avg_ul:.0f}ms DL={avg_dl:.0f}ms "
                  f"integrity={n_ok}/{len(valid)}")

print(f"\n{'=' * 75}")
print(f"Done. Results: {RESULT_FILE}")
