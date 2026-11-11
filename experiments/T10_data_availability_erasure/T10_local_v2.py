"""
T10_local_v2.py — NSS-EC Data Availability (Local MinIO, v2)
=============================================================
NSS M2 Research | Kyoto Institute of Technology
Noah Kimaru | Masuda Hideo

Architecture: NSS with XOR Erasure Coding (NSS-EC)
---------------------------------------------------
ORIGINAL NSS (unchanged):
  · 9 AES-256-GCM encrypted pieces, 3 full pieces per CSP
  · CSP0 → pieces 0,1,2   |  CSP1 → pieces 3,4,5   |  CSP2 → pieces 6,7,8
  · Master key split via Shamir (k=2, n=3) — any 2 CSPs reconstruct the key
  · Cross-CSP key storage: CSP_i stores primary keys for CSP_{(i+1)%3}'s pieces
                           CSP_i stores backup keys for its own pieces

ERASURE CODING ADDITION (new in v2):
  · XOR parity per slot j (j=0,1,2):
      parity[j] = cipher_j  XOR  cipher_{j+3}  XOR  cipher_{j+6}
  · Each parity stored at EXACTLY THE TWO CSPs that do NOT own slot j:
      parity[0] → CSP1 + CSP2   (CSP0's slot, so NOT at CSP0)
      parity[1] → CSP0 + CSP2   (CSP1's slot, so NOT at CSP1)
      parity[2] → CSP0 + CSP1   (CSP2's slot, so NOT at CSP2)
  · When any 1 CSP is offline its 3 pieces are reconstructed:
      missing piece at ci*3+j = parity[j] XOR (online_csp_a's piece at slot j)
                                            XOR (online_csp_b's piece at slot j)
  · NO CSP is a "parity-only" store — every CSP holds 3 real encrypted pieces

Storage:
  NORMAL  (all 3 CSPs online): 9 data pieces + 6 parity copies ≈ 1.67× file size
  ERASURE (1 CSP blocked):     upload skipped for offline CSP  ≈ 1.11× (degraded)

v2 Quality Improvements vs original T10:
  · Genuine health check:  HEAD bucket, 10 s connect_timeout × 3 retries
  · Genuine blocking:      endpoint → http://0.0.0.0:1 (TCP-refused, not soft-skip)
  · SHA-256 integrity:     computed on plaintext pre-upload; verified post-download
  · Per-CSP timing:        separate upload_ms and download_ms per CSP recorded
  · Correct storage ratio: only bytes actually written to MinIO are counted
  · Retries:               max_attempts=1 for data ops (fail-fast after HC confirms)
"""
import os, json, time, secrets, hashlib, math, statistics, threading
from concurrent.futures import ThreadPoolExecutor, as_completed
import boto3
from botocore.config import Config
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend

# ── Configuration ──────────────────────────────────────────────────────────────
SERVER     = "133.16.241.50"
ITERATIONS = 30
FILE_SIZES = [100, 200, 300, 400, 500, 600, 700, 800, 900, 1000]   # MB
RESULT_FILE = os.path.expanduser("~/nss_test_results/T10_v2/T10_local_v2.json")
os.makedirs(os.path.dirname(RESULT_FILE), exist_ok=True)

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F

CL = ["AWS", "GCP", "Azure"]   # CSP index 0, 1, 2

CLOUDS_BASE = {
    "AWS":   {"port": 9000, "bucket": "truenas-s3-01",
              "ak": "minioadmin-aws",   "sk": "NestedSSS_AWS_2025!"},
    "GCP":   {"port": 9010, "bucket": "truenas-s3-02",
              "ak": "minioadmin-gcp",   "sk": "NestedSSS_GCP_2025!"},
    "Azure": {"port": 9020, "bucket": "truenas-s3-03",
              "ak": "minioadmin-azure", "sk": "NestedSSS_Azure_2025!"},
}

HC_TIMEOUT = 10    # seconds connect timeout for each HC attempt
HC_RETRIES = 3     # attempts before declaring OFFLINE
HC_SLEEP   = 1.0   # seconds between HC retries

# Background health monitor interval (seconds between full sweeps)
BG_HC_INTERVAL = 5.0

# Parity storage map: parity[j] stored at these CSP indices (NOT the owning index j)
#   j=0 owned by CSP0 → stored at CSP1 (idx 1) and CSP2 (idx 2)
#   j=1 owned by CSP1 → stored at CSP0 (idx 0) and CSP2 (idx 2)
#   j=2 owned by CSP2 → stored at CSP0 (idx 0) and CSP1 (idx 1)
PARITY_STORE_AT = {
    0: [1, 2],
    1: [0, 2],
    2: [0, 1],
}

# ── Crypto helpers ─────────────────────────────────────────────────────────────
def shamir_split(secret_bytes, prime=P):
    s  = int.from_bytes(secret_bytes, 'big') % prime
    a1 = secrets.randbelow(prime)
    return [(i+1, (s + a1*(i+1)) % prime) for i in range(3)]

def shamir_reconstruct(shares, prime=P):
    (x0, y0), (x1, y1) = shares
    t0 = (y0 * ((-x1) % prime) % prime) * pow((x0-x1) % prime, prime-2, prime) % prime
    t1 = (y1 * ((-x0) % prime) % prime) * pow((x1-x0) % prime, prime-2, prime) % prime
    return ((t0+t1) % prime).to_bytes(32, 'big')

def parse_share(raw):
    return (raw[0], int.from_bytes(raw[1:], 'big'))

def derive_key(mk, idx):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=mk,
                info=str(idx).encode(), backend=default_backend()).derive(mk)

def xor_bytes(a, b, c):
    """XOR three equal-length byte sequences."""
    return bytes(x ^ y ^ z for x, y, z in zip(a, b, c))

# ── S3 client / live-config helpers ───────────────────────────────────────────
def build_live_config():
    """Fresh mutable config dict — one copy per test iteration."""
    cfg = {}
    for name, c in CLOUDS_BASE.items():
        cfg[name] = {
            "endpoint": f"http://{SERVER}:{c['port']}",
            "bucket":   c['bucket'],
            "ak":       c['ak'],
            "sk":       c['sk'],
        }
    return cfg

def get_client(cname, live_config, connect_timeout=30):
    c = live_config[cname]
    return boto3.client(
        's3',
        endpoint_url        = c['endpoint'],
        aws_access_key_id   = c['ak'],
        aws_secret_access_key = c['sk'],
        config=Config(
            signature_version = 's3v4',
            connect_timeout   = connect_timeout,
            retries           = {'max_attempts': 1},
        ),
        region_name='us-east-1',
    )

def put_obj(cname, bucket, key, data, live_config):
    get_client(cname, live_config).put_object(
        Bucket=bucket, Key=key, Body=bytes(data), ContentLength=len(data)
    )

def get_obj(cname, bucket, key, live_config):
    return get_client(cname, live_config).get_object(
        Bucket=bucket, Key=key
    )['Body'].read()

def del_obj(cname, bucket, key, live_config):
    try:
        get_client(cname, live_config).delete_object(Bucket=bucket, Key=key)
    except Exception:
        pass

# ── Health check + blocking ────────────────────────────────────────────────────
def hc_one(cname, live_config):
    """
    HEAD bucket with HC_TIMEOUT × HC_RETRIES.
    Returns (online: bool, latency_ms: float, error: str|None).
    """
    bucket = live_config[cname]['bucket']
    err = None
    latency_ms = 0.0
    for attempt in range(HC_RETRIES):
        t0 = time.perf_counter()
        try:
            get_client(cname, live_config, connect_timeout=HC_TIMEOUT).head_bucket(
                Bucket=bucket
            )
            latency_ms = round((time.perf_counter() - t0) * 1000, 1)
            return True, latency_ms, None
        except Exception as e:
            latency_ms = round((time.perf_counter() - t0) * 1000, 1)
            err = str(e)
            if attempt < HC_RETRIES - 1:
                time.sleep(HC_SLEEP)
    return False, latency_ms, err

def run_health_checks(live_config):
    """Run HC on all CSPs in parallel. Returns dict of {name: (online, ms, err)}."""
    results = {}
    with ThreadPoolExecutor(max_workers=3) as ex:
        futs = {ex.submit(hc_one, name, live_config): name for name in CL}
        for f in as_completed(futs):
            results[futs[f]] = f.result()
    return results

def block_csp(cname, live_config):
    """Replace endpoint with unroutable address → genuine TCP connection refused."""
    live_config[cname]['endpoint'] = 'http://0.0.0.0:1'

def unblock_csp(cname, live_config):
    """Restore original endpoint."""
    c = CLOUDS_BASE[cname]
    live_config[cname]['endpoint'] = f"http://{SERVER}:{c['port']}"

# ── Background Health Monitor ──────────────────────────────────────────────────
class HealthRegistry:
    """
    Runs HEAD-bucket probes on a background daemon thread every BG_HC_INTERVAL
    seconds and keeps a shared status record so upload/download operations can
    read CSP availability instantly — without blocking on on-demand retries.

    Usage:
        registry = HealthRegistry(live_config)
        registry.start()          # begin background probing
        status = registry.read()  # {name: {"online": bool, "latency_ms": float,
                                  #         "last_checked": epoch_float,
                                  #         "error": str|None}}
        registry.stop()           # stop background thread (call at end of test)

    The registry is *read-only* from the caller's side; only the background
    thread writes to it (under a lock). Operations that need the CSP list can
    call registry.online_csps() for a ready-made [(ci, name)] list.
    """

    def __init__(self, live_config):
        self._live_config = live_config   # shared dict; endpoint may be patched
        self._lock   = threading.Lock()
        self._status = {name: {"online": True, "latency_ms": 0.0,
                               "last_checked": 0.0, "error": None}
                        for name in CL}
        self._stop_event = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True,
                                        name="HealthRegistry")

    def start(self):
        """Start background probing immediately (first sweep runs right away)."""
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True,
                                        name="HealthRegistry")
        self._thread.start()
        # Block until the first sweep is done so callers get real data
        deadline = time.perf_counter() + HC_TIMEOUT * HC_RETRIES + 2
        while time.perf_counter() < deadline:
            if all(self._status[n]["last_checked"] > 0 for n in CL):
                break
            time.sleep(0.05)

    def stop(self):
        """Signal the background thread to exit and join it."""
        self._stop_event.set()
        self._thread.join(timeout=2)

    def read(self):
        """Return a snapshot of the current status dict (thread-safe copy)."""
        with self._lock:
            return {n: dict(v) for n, v in self._status.items()}

    def online_csps(self):
        """Return [(ci, name)] for all currently ONLINE CSPs, ordered by index."""
        snap = self.read()
        return [(ci, name) for ci, name in enumerate(CL) if snap[name]["online"]]

    def _probe_one(self, cname):
        """Probe a single CSP and return (online, latency_ms, error)."""
        online, ms, err = hc_one(cname, self._live_config)
        return cname, online, ms, err

    def _sweep(self):
        """Probe all CSPs in parallel and update the registry."""
        with ThreadPoolExecutor(max_workers=len(CL)) as ex:
            futs = {ex.submit(self._probe_one, name): name for name in CL}
            for f in as_completed(futs):
                cname, online, ms, err = f.result()
                with self._lock:
                    self._status[cname] = {
                        "online":       online,
                        "latency_ms":   ms,
                        "last_checked": time.time(),
                        "error":        err,
                    }

    def _loop(self):
        """Background loop: sweep → sleep BG_HC_INTERVAL → repeat."""
        while not self._stop_event.is_set():
            self._sweep()
            self._stop_event.wait(timeout=BG_HC_INTERVAL)

# ── NSS-EC Upload ──────────────────────────────────────────────────────────────
def nss_ec_upload(fid, data, live_config):
    """
    Upload with XOR erasure coding.
    All 3 CSPs must be online (call after HC confirms all ONLINE).

    Per CSP_ci stores:
      · Primary pieces [ci*3, ci*3+1, ci*3+2]
      · Primary keys for CSP_{(ci+1)%3}'s pieces
      · Backup keys for own pieces
      · Shamir share ci
      · Parity[j] for each j where ci ∈ PARITY_STORE_AT[j]

    Returns: (mk, pkeys, nonces, total_storage_bytes, per_csp_upload_ms)
    """
    n  = 9
    sz = math.ceil(len(data) / n)
    pieces = [data[i*sz : (i+1)*sz] for i in range(n)]

    mk     = secrets.token_bytes(32)
    pkeys  = [derive_key(mk, i) for i in range(n)]
    nonces = [secrets.token_bytes(12) for _ in range(n)]
    aad    = [f"{fid}:{i}".encode() for i in range(n)]
    ciphers = [AESGCM(pkeys[i]).encrypt(nonces[i], pieces[i], aad[i]) for i in range(n)]
    shares  = shamir_split(mk)

    # Compute XOR parities for each slot j
    # parity[j] = cipher_j XOR cipher_{j+3} XOR cipher_{j+6}  (padded to equal length)
    parities = {}   # j → bytes blob (3 × 4-byte lengths + xor_data)
    for j in range(3):
        c0, c1, c2 = ciphers[j], ciphers[j+3], ciphers[j+6]
        max_len = max(len(c0), len(c1), len(c2))
        c0p = c0 + b'\x00' * (max_len - len(c0))
        c1p = c1 + b'\x00' * (max_len - len(c1))
        c2p = c2 + b'\x00' * (max_len - len(c2))
        xp  = xor_bytes(c0p, c1p, c2p)
        meta = (len(c0).to_bytes(4, 'big') +
                len(c1).to_bytes(4, 'big') +
                len(c2).to_bytes(4, 'big'))
        parities[j] = meta + xp

    lock = threading.Lock()
    storage_bytes = [0]
    per_csp_upload_ms = {}

    def upload_csp(ci, cname):
        t0     = time.perf_counter()
        bucket = live_config[cname]['bucket']
        local  = 0
        start  = ci * 3
        nxt    = ((ci + 1) % 3) * 3

        # 1. Primary data pieces
        for pi in range(start, start + 3):
            put_obj(cname, bucket, f"{fid}/piece_{pi}", ciphers[pi], live_config)
            local += len(ciphers[pi])

        # 2. Primary keys for the NEXT CSP's pieces
        for ki in range(nxt, nxt + 3):
            kd = pkeys[ki] + nonces[ki]
            put_obj(cname, bucket, f"{fid}/key_{ki}", kd, live_config)
            local += len(kd)

        # 3. Backup keys for OWN pieces
        for ki in range(start, start + 3):
            kd = pkeys[ki] + nonces[ki]
            put_obj(cname, bucket, f"{fid}/bkey_{ki}", kd, live_config)
            local += len(kd)

        # 4. Shamir share
        sd = bytes([shares[ci][0]]) + shares[ci][1].to_bytes(32, 'big')
        put_obj(cname, bucket, f"{fid}/share_{ci}", sd, live_config)
        local += len(sd)

        # 5. XOR parity blobs for slots j where ci ∈ PARITY_STORE_AT[j]
        for j, store_at in PARITY_STORE_AT.items():
            if ci in store_at:
                put_obj(cname, bucket, f"{fid}/parity_{j}", parities[j], live_config)
                local += len(parities[j])

        elapsed = round((time.perf_counter() - t0) * 1000, 2)
        with lock:
            storage_bytes[0] += local
            per_csp_upload_ms[cname] = elapsed

    with ThreadPoolExecutor(max_workers=3) as ex:
        futs = [ex.submit(upload_csp, ci, c) for ci, c in enumerate(CL)]
        for f in as_completed(futs):
            f.result()

    return mk, pkeys, nonces, storage_bytes[0], per_csp_upload_ms

# ── NSS-EC Download ────────────────────────────────────────────────────────────
def nss_ec_download(fid, live_config, offline_csp=None):
    """
    Download all 9 pieces and decrypt.

    NORMAL (offline_csp=None):
      · Fetch each CSP's 3 primary pieces directly.

    DEGRADED (offline_csp=<name>):
      · Fetch 6 pieces from 2 online CSPs.
      · Retrieve parity[j] from one of the online CSPs.
      · Reconstruct offline CSP's 3 pieces:
          missing_cipher[j] = parity[j] XOR online_a_cipher[j] XOR online_b_cipher[j]
      · Keys fetched via primary-then-backup fallback.

    Returns (plaintext_bytes, per_csp_download_ms)
    """
    offline_ci = CL.index(offline_csp) if offline_csp else -1
    online = [(ci, c) for ci, c in enumerate(CL) if ci != offline_ci]

    ciphers_out  = [None] * 9
    shares_raw   = {}
    keys_fetched = {}
    lock = threading.Lock()
    per_csp_dl_ms = {}

    # ── Fetch primary pieces + shares from online CSPs ─────────────────────
    def fetch_online(ci, cname):
        t0     = time.perf_counter()
        bucket = live_config[cname]['bucket']
        start  = ci * 3
        for pi in range(start, start + 3):
            ciphers_out[pi] = get_obj(cname, bucket, f"{fid}/piece_{pi}", live_config)
        shares_raw[ci] = get_obj(cname, bucket, f"{fid}/share_{ci}", live_config)
        with lock:
            per_csp_dl_ms[cname] = round((time.perf_counter() - t0) * 1000, 2)

    with ThreadPoolExecutor(max_workers=3) as ex:
        futs = [ex.submit(fetch_online, ci, c) for ci, c in online]
        for f in as_completed(futs):
            f.result()

    # ── Reconstruct offline CSP's pieces from parities ────────────────────
    if offline_csp:
        t0 = time.perf_counter()

        for j in range(3):
            # parity[j] is stored at PARITY_STORE_AT[j] (two CSPs that don't own slot j)
            # pick whichever of those two is online
            src_ci     = next(ci for ci in PARITY_STORE_AT[j] if ci != offline_ci)
            src_name   = CL[src_ci]
            src_bucket = live_config[src_name]['bucket']
            blob  = get_obj(src_name, src_bucket,
                            f"{fid}/parity_{j}", live_config)
            l     = [int.from_bytes(blob[k*4:(k+1)*4], 'big') for k in range(3)]
            xdata = blob[12:]
            max_len = len(xdata)

            # result = parity XOR (all online pieces at slot j)
            result = bytearray(xdata)
            for ci2, c2 in online:
                piece  = ciphers_out[ci2*3 + j]
                padded = piece + b'\x00' * (max_len - len(piece))
                for k in range(max_len):
                    result[k] ^= padded[k]

            ciphers_out[offline_ci*3 + j] = bytes(result[:l[offline_ci]])

        per_csp_dl_ms[f"{offline_csp}_reconstruct_ms"] = round(
            (time.perf_counter() - t0) * 1000, 2
        )

    # ── Reconstruct master key from any 2 Shamir shares ───────────────────
    avail_shares = [parse_share(shares_raw[ci]) for ci, _ in online]
    mk = shamir_reconstruct([avail_shares[0], avail_shares[1]])

    # ── Fetch decryption keys (primary → backup fallback) ─────────────────
    def fetch_key(pi):
        pi_ci   = pi // 3               # CSP that owns this piece (backup key)
        prev_ci = (pi_ci - 1 + 3) % 3  # CSP that holds primary key

        if prev_ci != offline_ci:
            bkt = live_config[CL[prev_ci]]['bucket']
            kd  = get_obj(CL[prev_ci], bkt, f"{fid}/key_{pi}", live_config)
        elif pi_ci != offline_ci:
            bkt = live_config[CL[pi_ci]]['bucket']
            kd  = get_obj(CL[pi_ci], bkt, f"{fid}/bkey_{pi}", live_config)
        else:
            raise RuntimeError(f"key_{pi}: all key sources offline")
        return pi, kd

    with ThreadPoolExecutor(max_workers=9) as ex:
        futs = [ex.submit(fetch_key, pi) for pi in range(9)]
        for f in as_completed(futs):
            pi, kd = f.result()
            keys_fetched[pi] = kd

    # ── Decrypt all 9 pieces ───────────────────────────────────────────────
    out = []
    for pi in range(9):
        kd      = keys_fetched[pi]
        key_i   = kd[:32]
        nonce_i = kd[32:44]
        plain   = AESGCM(key_i).decrypt(
            nonce_i, ciphers_out[pi], f"{fid}:{pi}".encode()
        )
        out.append(plain)

    return b"".join(out), per_csp_dl_ms

# ── Cleanup ────────────────────────────────────────────────────────────────────
def cleanup(fid, live_config):
    """Delete all objects for this file-id across all CSPs."""
    def del_all(ci, cname):
        bucket = CLOUDS_BASE[cname]['bucket']
        # Use a restored-endpoint config so cleanup works even after blocking
        cfg_orig = f"http://{SERVER}:{CLOUDS_BASE[cname]['port']}"
        tmp_cfg = {cname: dict(CLOUDS_BASE[cname],
                               endpoint=cfg_orig,
                               ak=CLOUDS_BASE[cname]['ak'],
                               sk=CLOUDS_BASE[cname]['sk'])}
        start = ci * 3
        nxt   = ((ci + 1) % 3) * 3
        # Primary data pieces
        for pi in range(start, start + 3):
            del_obj(cname, bucket, f"{fid}/piece_{pi}",  tmp_cfg)
        # Primary keys (stored at this CSP for next CSP's pieces)
        for ki in range(nxt, nxt + 3):
            del_obj(cname, bucket, f"{fid}/key_{ki}",    tmp_cfg)
        # Backup keys (for own pieces)
        for ki in range(start, start + 3):
            del_obj(cname, bucket, f"{fid}/bkey_{ki}",   tmp_cfg)
        del_obj(cname, bucket, f"{fid}/share_{ci}", tmp_cfg)
        # Parity blobs (try all j — del_obj silently ignores missing keys)
        for j in range(3):
            del_obj(cname, bucket, f"{fid}/parity_{j}", tmp_cfg)

    with ThreadPoolExecutor(max_workers=3) as ex:
        futs = [ex.submit(del_all, ci, c) for ci, c in enumerate(CL)]
        for f in as_completed(futs):
            try: f.result()
            except Exception: pass

# ── Test iteration ─────────────────────────────────────────────────────────────
def run_iteration(fid, file_size_bytes, offline_csp_name):
    """
    Full test cycle for one file size and one offline CSP:
      1. HC all 3 CSPs → all must be ONLINE (fail fast if not)
      2. Upload (NORMAL) to all 3 CSPs with XOR parities
      3. SHA-256 pre-upload hash
      4. Download NORMAL → verify SHA-256
      5. Block offline CSP → HC → confirm OFFLINE
      6. Download DEGRADED (parity reconstruction) → verify SHA-256
      7. Restore offline CSP endpoint
      8. Cleanup
    """
    data     = secrets.token_bytes(file_size_bytes)
    sha256   = hashlib.sha256(data).hexdigest()
    live_cfg = build_live_config()

    # ── Step 1: Start background health registry + pre-upload check ───────
    registry = HealthRegistry(live_cfg)
    registry.start()   # first sweep runs immediately; blocks until complete

    hc_pre_snap = registry.read()
    for name, s in hc_pre_snap.items():
        if not s["online"]:
            registry.stop()
            raise RuntimeError(f"HC pre-upload: {name} OFFLINE — {s['error']}")
    hc_pre_ms = {n: s["latency_ms"] for n, s in hc_pre_snap.items()}

    # ── Step 2 & 3: Upload ────────────────────────────────────────────────
    t_up = time.perf_counter()
    mk, pkeys, nonces, storage_bytes, per_csp_ul_ms = nss_ec_upload(fid, data, live_cfg)
    upload_wall_ms = round((time.perf_counter() - t_up) * 1000, 2)
    storage_ratio  = round(storage_bytes / file_size_bytes, 4)

    # ── Step 4: Normal download ────────────────────────────────────────────
    t_nd = time.perf_counter()
    recovered_normal, per_csp_ndl_ms = nss_ec_download(fid, live_cfg)
    normal_dl_ms  = round((time.perf_counter() - t_nd) * 1000, 2)
    sha256_normal = hashlib.sha256(recovered_normal).hexdigest()
    integrity_normal = (sha256_normal == sha256)

    # ── Step 5: Block the offline CSP; registry detects it automatically ──
    block_csp(offline_csp_name, live_cfg)
    # Wait up to one full BG_HC_INTERVAL + 2s for registry to pick up the change
    deadline = time.perf_counter() + BG_HC_INTERVAL + 2
    while time.perf_counter() < deadline:
        if not registry.read()[offline_csp_name]["online"]:
            break
        time.sleep(0.1)
    hc_post_snap = registry.read()
    hc_post_ms   = {n: s["latency_ms"] for n, s in hc_post_snap.items()}
    offline_confirmed = not hc_post_snap[offline_csp_name]["online"]

    # ── Step 6: Degraded download ──────────────────────────────────────────
    t_dd = time.perf_counter()
    recovered_deg, per_csp_ddl_ms = nss_ec_download(fid, live_cfg,
                                                     offline_csp=offline_csp_name)
    degraded_dl_ms = round((time.perf_counter() - t_dd) * 1000, 2)
    sha256_deg     = hashlib.sha256(recovered_deg).hexdigest()
    integrity_deg  = (sha256_deg == sha256)

    # ── Step 7: Restore + cleanup ──────────────────────────────────────────
    unblock_csp(offline_csp_name, live_cfg)
    registry.stop()
    cleanup(fid, live_cfg)

    return {
        "upload_wall_ms":      upload_wall_ms,
        "per_csp_upload_ms":   per_csp_ul_ms,
        "normal_dl_ms":        normal_dl_ms,
        "per_csp_normal_dl_ms": per_csp_ndl_ms,
        "degraded_dl_ms":      degraded_dl_ms,
        "per_csp_degraded_dl_ms": per_csp_ddl_ms,
        "storage_bytes":       storage_bytes,
        "storage_ratio":       storage_ratio,
        "overhead_pct":        round((storage_ratio - 1.0) * 100, 1),
        "hc_pre_ms":           hc_pre_ms,
        "hc_post_ms":          hc_post_ms,
        "bg_hc_interval_s":    BG_HC_INTERVAL,
        "offline_csp":         offline_csp_name,
        "offline_confirmed":   offline_confirmed,
        "integrity_normal":    integrity_normal,
        "integrity_degraded":  integrity_deg,
    }

# ── Main ───────────────────────────────────────────────────────────────────────
# Cycle which CSP is offline: it0→AWS, it1→GCP, it2→Azure, it3→AWS, ...
ERASURE_ROTATION = [CL[i % 3] for i in range(ITERATIONS)]

results = {}
print("T10_local_v2 — NSS-EC Data Availability (Local MinIO)")
print(f"Architecture: 9 full pieces (3/CSP) + XOR parities → any 1 CSP failure recoverable")
print(f"File sizes: {FILE_SIZES} MB | Iterations: {ITERATIONS} | Total: {len(FILE_SIZES)*ITERATIONS}")
print(f"HC: HEAD bucket, {HC_TIMEOUT}s timeout × {HC_RETRIES} retries")
print(f"Blocking: endpoint=http://0.0.0.0:1 (genuine TCP refusal)")
print("=" * 80)

for smb in FILE_SIZES:
    fs  = smb * 1024 * 1024
    sk  = f"{smb}mb"
    results[sk] = []
    print(f"\n### FILE SIZE: {smb} MB ###")
    print(f"  {'it':<5} {'UL(ms)':>8} {'Norm(ms)':>10} {'Deg(ms)':>9} "
          f"{'Ratio':>7} {'N':>3} {'D':>3} {'Off?':>6} Offline")

    for it in range(1, ITERATIONS + 1):
        fid     = f"t10v2_{smb}mb_it{it:03d}_{int(time.time())}"
        offline = ERASURE_ROTATION[it - 1]
        try:
            rec = run_iteration(fid, fs, offline)
            rec["iteration"]    = it
            rec["file_size_mb"] = smb
            results[sk].append(rec)
            ok_flag = '✓' if rec['offline_confirmed'] else '!'
            print(f"  it{it:02d}  "
                  f"{rec['upload_wall_ms']:>8.0f} "
                  f"{rec['normal_dl_ms']:>10.0f} "
                  f"{rec['degraded_dl_ms']:>9.0f} "
                  f"{rec['storage_ratio']:>7.3f}x "
                  f"{'✓' if rec['integrity_normal']   else '✗':>3} "
                  f"{'✓' if rec['integrity_degraded'] else '✗':>3} "
                  f"{ok_flag:>6} "
                  f"{offline}")
        except Exception as e:
            print(f"  it{it:02d}  ERROR: {e}")
            results[sk].append({"iteration": it, "file_size_mb": smb, "error": str(e)})

    valid = [r for r in results[sk] if "integrity_normal" in r]
    if valid:
        n_ok = sum(1 for r in valid if r['integrity_normal'])
        d_ok = sum(1 for r in valid if r['integrity_degraded'])
        med_ratio = statistics.median(r['storage_ratio'] for r in valid)
        med_ul    = statistics.median(r['upload_wall_ms'] for r in valid)
        med_nl    = statistics.median(r['normal_dl_ms'] for r in valid)
        med_dl    = statistics.median(r['degraded_dl_ms'] for r in valid)
        print(f"  >> {smb}MB  normal={n_ok}/{len(valid)}  degraded={d_ok}/{len(valid)}  "
              f"ratio_med={med_ratio:.3f}x  ul_med={med_ul:.0f}ms  "
              f"norm_dl_med={med_nl:.0f}ms  deg_dl_med={med_dl:.0f}ms")

    with open(RESULT_FILE, "w") as fh:
        json.dump(results, fh, indent=2)

print(f"\nDone. Results → {RESULT_FILE}")
