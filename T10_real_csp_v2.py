"""
T10 v2 — Data Availability via Erasure Coding (Real CSPs)
NSS M2 Research | Kyoto Institute of Technology | Noah Kimaru | Masuda Hideo

Improvements over v1:
  1. Per-CSP upload timing (not just total wall-clock)
  2. Parallel uploads with per-CSP success/fail tracking
  3. Real health check: timeout + 3 retry attempts before declaring offline
  4. Dynamic skip: HC runs before every download; offline CSPs auto-skipped
  5. Degraded upload: if 1 CSP fails, continues with 2/3 and marks file degraded
  6. SHA-256 integrity (not MD5)
  7. Per-CSP per-iteration timing recorded in results JSON

Erasure coding storage overhead (always 1.5x, even all CSPs online):
  100 MB file → 50 MB shard_0 + 50 MB shard_1 + 50 MB XOR_parity = 150 MB stored
  Any 2 of 3 shards reconstruct the original. Parity cost is permanent — not removed
  when all CSPs are online. The benefit is: if any 1 CSP is offline you still recover.
"""

import os, json, time, secrets, hashlib, math, statistics, threading
import boto3
from concurrent.futures import ThreadPoolExecutor, as_completed, wait, FIRST_COMPLETED
from botocore.config import Config
from botocore.exceptions import ClientError, EndpointResolutionError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend

# ── Credentials (from ~/real_csp_config.py on workstation) ──────────────────
# Copy real_csp_config.py into this repo or adjust the import path as needed.
try:
    import sys; sys.path.insert(0, os.path.expanduser("~"))
    from real_csp_config import CSP_CONFIG
except ImportError:
    # Inline fallback — update with your actual credentials
    CSP_CONFIG = {
        "Wasabi": {
            "endpoint": "https://s3.ap-northeast-1.wasabisys.com",
            "bucket":   "nss-research",
            "ak":       "REPLACE_ME",
            "sk":       "REPLACE_ME",
            "region":   "ap-northeast-1",
            "provider": "Wasabi (Osaka)",
            "rtt_ms":   4,
        },
        "B2": {
            "endpoint": "https://s3.us-east-005.backblazeb2.com",
            "bucket":   "sucket",
            "ak":       "REPLACE_ME",
            "sk":       "REPLACE_ME",
            "region":   "us-east-005",
            "provider": "Backblaze B2 (US-East)",
            "rtt_ms":   120,
        },
        "R2": {
            "endpoint": "https://REPLACE_ME.r2.cloudflarestorage.com",
            "bucket":   "nss-research",
            "ak":       "REPLACE_ME",
            "sk":       "REPLACE_ME",
            "region":   "auto",
            "provider": "Cloudflare R2 (Osaka)",
            "rtt_ms":   3,
        },
    }

# ── Test parameters ──────────────────────────────────────────────────────────
FILE_SIZES  = [100, 200, 300]          # MB
ITERATIONS  = 5
HC_TIMEOUT  = 10                       # seconds per health-check attempt
HC_RETRIES  = 3                        # attempts before declaring offline
RESULT_FILE = os.path.expanduser("~/nss_test_results/T10/T10_real_csp_v2.json")
os.makedirs(os.path.dirname(RESULT_FILE), exist_ok=True)

CL = list(CSP_CONFIG.keys())          # ["Wasabi", "B2", "R2"]

# ── Shamir secret sharing (k=2, n=3, prime field) ───────────────────────────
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

def pack_share(r):
    return (r[0], int.from_bytes(r[1:], 'big'))

# ── Key derivation ───────────────────────────────────────────────────────────
def derive_key(master_key, piece_idx):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=master_key,
                info=str(piece_idx).encode(), backend=default_backend()).derive(master_key)

# ── S3 client factory (per-CSP, with timeout) ───────────────────────────────
def make_client(name):
    c = CSP_CONFIG[name]
    return boto3.client(
        's3',
        endpoint_url=c['endpoint'],
        aws_access_key_id=c['ak'],
        aws_secret_access_key=c['sk'],
        config=Config(
            signature_version='s3v4',
            connect_timeout=HC_TIMEOUT,
            read_timeout=300,
            retries={'max_attempts': 2, 'mode': 'standard'},
        ),
        region_name=c.get('region', 'auto'),
    )

def put_obj(name, key, data):
    c = CSP_CONFIG[name]
    make_client(name).put_object(Bucket=c['bucket'], Key=key, Body=bytes(data), ContentLength=len(data))

def get_obj(name, key):
    c = CSP_CONFIG[name]
    return make_client(name).get_object(Bucket=c['bucket'], Key=key)['Body'].read()

def del_obj(name, key):
    try:
        c = CSP_CONFIG[name]
        make_client(name).delete_object(Bucket=c['bucket'], Key=key)
    except Exception:
        pass

# ── XOR erasure coding ───────────────────────────────────────────────────────
def erasure_encode(data):
    """Split data into shard_0, shard_1, parity. Any 2 of 3 reconstruct."""
    orig_len = len(data)
    if orig_len % 2:
        data = data + b'\x00'
    half = len(data) // 2
    s0, s1 = data[:half], data[half:]
    parity = bytes(a ^ b for a, b in zip(s0, s1))
    header = orig_len.to_bytes(8, 'big') + half.to_bytes(8, 'big')
    return header + s0, header + s1, header + parity

def erasure_decode(shard_a, shard_b, idx_a, idx_b):
    """Reconstruct original data from any 2 shards."""
    orig_len = int.from_bytes(shard_a[:8], 'big')
    pa, pb = shard_a[16:], shard_b[16:]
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

# ── Health Check ─────────────────────────────────────────────────────────────
def health_check_one(name):
    """
    Check one CSP. Returns (name, online: bool, latency_ms: float, error: str|None).
    Tries HC_RETRIES times with HC_TIMEOUT seconds each.
    """
    c = CSP_CONFIG[name]
    for attempt in range(1, HC_RETRIES + 1):
        t0 = time.perf_counter()
        try:
            make_client(name).head_bucket(Bucket=c['bucket'])
            ms = round((time.perf_counter() - t0) * 1000, 1)
            return name, True, ms, None
        except Exception as e:
            if attempt == HC_RETRIES:
                ms = round((time.perf_counter() - t0) * 1000, 1)
                return name, False, ms, str(e)
            time.sleep(1)  # brief pause before retry

def run_health_checks():
    """
    Run health checks on all CSPs in parallel.
    Returns dict: {name: {"online": bool, "latency_ms": float, "error": str|None}}
    """
    results = {}
    with ThreadPoolExecutor(max_workers=3) as ex:
        futures = {ex.submit(health_check_one, name): name for name in CL}
        for f in as_completed(futures):
            name, online, ms, err = f.result()
            results[name] = {"online": online, "latency_ms": ms, "error": err}
    return results

def print_health(hc):
    for name, r in hc.items():
        status = "✓" if r["online"] else "✗ OFFLINE"
        err = f" [{r['error'][:60]}]" if r.get("error") else ""
        print(f"  {name:<10} ({CSP_CONFIG[name]['provider']:<30}) {status} {r['latency_ms']:.0f}ms{err}")

# ── Upload (parallel, per-CSP timing, degraded-safe) ────────────────────────
def upload(fid, data, hc_status):
    """
    Upload file pieces to all online CSPs in parallel.
    If a CSP is offline (from hc_status), skip it — other 2 CSPs still receive pieces.
    Returns: {
        "success": bool,
        "degraded": bool (True if 1 CSP was skipped/failed),
        "offline_on_upload": [name, ...],
        "per_csp_ms": {name: ms},
        "total_ms": float,
        "storage_bytes": int,
    }
    """
    n = 9
    sz = math.ceil(len(data) / n)
    pieces = [data[i * sz:(i + 1) * sz] for i in range(n)]

    master_key = secrets.token_bytes(32)
    piece_keys  = [derive_key(master_key, i) for i in range(n)]
    nonces      = [secrets.token_bytes(12) for _ in range(n)]
    aad         = [f"{fid}:{i}".encode() for i in range(n)]
    ciphers     = [AESGCM(piece_keys[i]).encrypt(nonces[i], pieces[i], aad[i]) for i in range(n)]
    shards      = [erasure_encode(c) for c in ciphers]   # shards[piece_idx][shard_idx]
    shares      = shamir_split(master_key)

    offline_on_upload = [name for name in CL if not hc_status[name]["online"]]
    total_bytes = 0
    per_csp_ms  = {}
    errors      = {}

    def upload_csp(ci, name):
        nonlocal total_bytes
        if not hc_status[name]["online"]:
            return  # skip offline CSP
        t0 = time.perf_counter()
        try:
            nxt_start = ((ci + 1) % 3) * 3
            own_start = ci * 3
            for pi in range(n):
                put_obj(name, f"{fid}/s{ci}_p{pi}", shards[pi][ci])
                total_bytes += len(shards[pi][ci])
            for ki in range(nxt_start, nxt_start + 3):        # primary keys (next cloud's pieces)
                kd = piece_keys[ki] + nonces[ki]
                put_obj(name, f"{fid}/kp{ki}", kd)
                total_bytes += len(kd)
            for ki in range(own_start, own_start + 3):         # backup keys (own pieces)
                kd = piece_keys[ki] + nonces[ki]
                put_obj(name, f"{fid}/kb{ki}", kd)
                total_bytes += len(kd)
            share_raw = bytes([shares[ci][0]]) + shares[ci][1].to_bytes(32, 'big')
            put_obj(name, f"{fid}/sh{ci}", share_raw)
            total_bytes += len(share_raw)
            per_csp_ms[name] = round((time.perf_counter() - t0) * 1000, 1)
        except Exception as e:
            per_csp_ms[name] = round((time.perf_counter() - t0) * 1000, 1)
            errors[name] = str(e)

    t_total_start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=3) as ex:
        futs = [ex.submit(upload_csp, i, name) for i, name in enumerate(CL)]
        for f in as_completed(futs):
            f.result()
    total_ms = round((time.perf_counter() - t_total_start) * 1000, 1)

    failed = list(errors.keys())
    all_offline = offline_on_upload + failed
    online_count = len(CL) - len(all_offline)

    return {
        "success": online_count >= 2,            # need ≥2 CSPs for erasure to work
        "degraded": len(all_offline) > 0,
        "offline_on_upload": all_offline,
        "upload_errors": errors,
        "per_csp_ms": per_csp_ms,
        "total_ms": total_ms,
        "storage_bytes": total_bytes,
    }

# ── Download (dynamic skip based on live HC) ─────────────────────────────────
def download(fid, hc_status, force_skip=None):
    """
    Download and reconstruct file.
    Skips CSPs that HC marked offline, or force_skip (for erasure test).
    Returns (data: bytes, per_csp_ms: dict, total_ms: float) or raises.
    """
    offline_idx = None
    if force_skip:
        offline_idx = CL.index(force_skip)
    else:
        for i, name in enumerate(CL):
            if not hc_status[name]["online"]:
                offline_idx = i
                break  # skip first offline (assumes at most 1 offline)

    avail = [(i, name) for i, name in enumerate(CL) if i != offline_idx]
    if len(avail) < 2:
        raise RuntimeError("Fewer than 2 CSPs online — cannot reconstruct")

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
            raise RuntimeError(f"key_{pi}: all sources offline")

    t_total_start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=len(avail)) as ex:
        futs = [ex.submit(fetch_csp, ci, name) for ci, name in avail]
        for f in as_completed(futs):
            f.result()

    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = [ex.submit(fetch_key, pi) for pi in range(9)]
        for f in as_completed(futs):
            f.result()

    master_key = shamir_recover([pack_share(share_data[aids[0]]), pack_share(share_data[aids[1]])])
    output = []
    for pi in range(9):
        sa = shard_data[(aids[0], pi)]
        sb = shard_data[(aids[1], pi)]
        cipher = erasure_decode(sa, sb, aids[0], aids[1])
        kn = key_data[pi]
        plain = AESGCM(kn[:32]).decrypt(kn[32:44], cipher, f"{fid}:{pi}".encode())
        output.append(plain)

    total_ms = round((time.perf_counter() - t_total_start) * 1000, 1)
    return b"".join(output), per_csp_ms, total_ms

# ── Cleanup ───────────────────────────────────────────────────────────────────
def cleanup(fid, online_csps):
    for ci, name in enumerate(CL):
        if name not in online_csps:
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

# ── Storage ratio ─────────────────────────────────────────────────────────────
def storage_ratio(storage_bytes, file_size_bytes):
    """
    1.50x means 50% overhead — permanent cost of XOR erasure coding.
    Formula: (data_shards + parity_shard) / original = 3/2 = 1.5x
    This does NOT change when all CSPs are online — the parity is always stored.
    """
    return round(storage_bytes / file_size_bytes, 3)

# ── Single iteration ──────────────────────────────────────────────────────────
def run_iteration(fid, file_size_bytes, iter_num, erasure_skip_csp):
    """
    One full iteration:
    1. HC (pre-upload): determine which CSPs are online
    2. Upload to online CSPs in parallel
    3. Normal download (no skip)
    4. HC (pre-erasure-download): re-check
    5. Erasure download skipping erasure_skip_csp
    6. Cleanup
    """
    data_original = secrets.token_bytes(file_size_bytes)
    sha256_original = hashlib.sha256(data_original).hexdigest()

    # ── 1. Pre-upload health check ──
    t_hc1 = time.perf_counter()
    hc1 = run_health_checks()
    hc1_ms = round((time.perf_counter() - t_hc1) * 1000, 1)

    online_csps = [name for name in CL if hc1[name]["online"]]
    if len(online_csps) < 2:
        raise RuntimeError(f"Only {len(online_csps)} CSP(s) online — need ≥2 to upload")

    # ── 2. Upload ──
    up = upload(fid, data_original, hc1)
    if not up["success"]:
        raise RuntimeError(f"Upload failed: only {3 - len(up['offline_on_upload'])} CSP(s) received data")

    # ── 3. Normal download ──
    data_normal, per_csp_ndl, ndl_ms = download(fid, hc1, force_skip=None)
    integrity_normal = (hashlib.sha256(data_normal).hexdigest() == sha256_original)

    # ── 4. Pre-erasure HC ──
    t_hc2 = time.perf_counter()
    hc2 = run_health_checks()
    hc2_ms = round((time.perf_counter() - t_hc2) * 1000, 1)

    # ── 5. Erasure download (skip predetermined CSP for controlled experiment) ──
    data_erasure, per_csp_edl, edl_ms = download(fid, hc2, force_skip=erasure_skip_csp)
    integrity_erasure = (hashlib.sha256(data_erasure).hexdigest() == sha256_original)

    # ── 6. Cleanup ──
    cleanup(fid, online_csps)

    ratio = storage_ratio(up["storage_bytes"], file_size_bytes)

    return {
        "iteration": iter_num,
        "file_size_bytes": file_size_bytes,
        "file_size_mb": file_size_bytes // (1024 * 1024),
        "erasure_skip_csp": erasure_skip_csp,

        # Upload
        "upload_total_ms": up["total_ms"],
        "upload_per_csp_ms": up["per_csp_ms"],
        "upload_degraded": up["degraded"],
        "upload_offline_csps": up["offline_on_upload"],

        # Normal download
        "normal_dl_ms": ndl_ms,
        "normal_dl_per_csp_ms": per_csp_ndl,
        "integrity_normal": integrity_normal,

        # Erasure download
        "erasure_dl_ms": edl_ms,
        "erasure_dl_per_csp_ms": per_csp_edl,
        "integrity_erasure": integrity_erasure,

        # Health checks
        "hc_pre_upload_ms": hc1_ms,
        "hc_pre_erasure_ms": hc2_ms,
        "hc_pre_upload": hc1,
        "hc_pre_erasure": hc2,

        # Storage
        "storage_bytes": up["storage_bytes"],
        "storage_ratio": ratio,
        "overhead_pct": round((ratio - 1) * 100, 1),

        # Upload speed
        "upload_mbps": round((file_size_bytes * 8) / (up["total_ms"] / 1000) / 1e6, 2),
    }

# ── Main ──────────────────────────────────────────────────────────────────────
print("=" * 75)
print("T10 v2 — Data Availability via Erasure Coding (Real CSPs)")
print("NSS M2 | Kyoto Institute of Technology | Noah Kimaru | Masuda Hideo")
print("=" * 75)
print(f"CSPs: {', '.join(f'{n} ({CSP_CONFIG[n][\"provider\"]})' for n in CL)}")
print(f"File sizes: {FILE_SIZES} MB | Iterations: {ITERATIONS}")
print(f"HC timeout: {HC_TIMEOUT}s × {HC_RETRIES} retries | Results: {RESULT_FILE}")
print()

# Initial health check
print("── Initial Health Check ──")
init_hc = run_health_checks()
print_health(init_hc)
offline_initial = [n for n in CL if not init_hc[n]["online"]]
if len(offline_initial) > 1:
    print(f"\n⚠ WARNING: {offline_initial} offline — need ≥2 CSPs. Aborting.")
    exit(1)
print()

all_results = {}

for smb in FILE_SIZES:
    fs_bytes = smb * 1024 * 1024
    sk = f"{smb}mb"
    all_results[sk] = []

    # Erasure skip rotation: B2, R2, Wasabi across iterations
    skip_rotation = [CL[i % 3] for i in range(ITERATIONS)]

    print(f"{'─' * 75}")
    print(f"  FILE SIZE: {smb} MB")
    print(f"{'─' * 75}")
    hdr = f"  {'It':<5} {'UL(ms)':>8} {'N-DL':>8} {'E-DL':>8} {'HC1':>6} {'HC2':>6} "
    hdr += f"{'Ratio':>7} {'Mbps':>6}  N  E  Skip"
    print(hdr)

    for it in range(1, ITERATIONS + 1):
        fid = f"t10v2_{smb}mb_it{it:03d}_{int(time.time())}"
        skip_csp = skip_rotation[it - 1]

        try:
            r = run_iteration(fid, fs_bytes, it, skip_csp)
            all_results[sk].append(r)

            n_ok = "✓" if r["integrity_normal"]  else "✗"
            e_ok = "✓" if r["integrity_erasure"] else "✗"
            deg  = " DEGRADED" if r["upload_degraded"] else ""
            print(f"  it{it:02d}  {r['upload_total_ms']:>8.0f} {r['normal_dl_ms']:>8.0f} "
                  f"{r['erasure_dl_ms']:>8.0f} {r['hc_pre_upload_ms']:>6.0f} "
                  f"{r['hc_pre_erasure_ms']:>6.0f} {r['storage_ratio']:>7.2f}x "
                  f"{r['upload_mbps']:>6.2f}  {n_ok}  {e_ok}  {skip_csp}{deg}")

        except Exception as e:
            print(f"  it{it:02d}  ERROR: {e}")
            all_results[sk].append({"iteration": it, "file_size_mb": smb, "error": str(e)})

        # Save after every iteration
        with open(RESULT_FILE, "w") as f:
            json.dump(all_results, f, indent=2)

    valid = [r for r in all_results[sk] if "integrity_normal" in r]
    if valid:
        avg_ul  = statistics.mean(r["upload_total_ms"] for r in valid)
        avg_ndl = statistics.mean(r["normal_dl_ms"] for r in valid)
        avg_edl = statistics.mean(r["erasure_dl_ms"] for r in valid)
        n_ok    = sum(1 for r in valid if r["integrity_normal"])
        e_ok    = sum(1 for r in valid if r["integrity_erasure"])
        print(f"  >> {smb}MB avg: UL={avg_ul:.0f}ms N-DL={avg_ndl:.0f}ms E-DL={avg_edl:.0f}ms "
              f"N={n_ok}/{len(valid)} E={e_ok}/{len(valid)} "
              f"ratio={statistics.median(r['storage_ratio'] for r in valid):.2f}x")

print(f"\n{'=' * 75}")
print(f"Done. Results saved to: {RESULT_FILE}")
