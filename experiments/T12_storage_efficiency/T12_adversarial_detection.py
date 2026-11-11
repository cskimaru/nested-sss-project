"""
T12 — Adversarial Detection (Active Attack Simulation)
=======================================================
NSS M2 Research | Kyoto Institute of Technology
Noah Kimaru | Masuda Hideo

PURPOSE
-------
Tests whether NSS detects 4 active attack types that a malicious or
compromised cloud provider might attempt — BEFORE releasing any plaintext.

AES-256-GCM provides a 128-bit GMAC authentication tag per piece.
If even 1 bit of ciphertext changes, the tag check fails immediately
and an InvalidTag exception is raised BEFORE any decryption output.

ATTACK TYPES
------------
1. CORRUPTION   — Provider flips bytes in a stored ciphertext piece
2. REPLAY       — Provider returns an old version of a piece (from a
                  previous upload of the same file)
3. DELETION     — Provider silently deletes a stored piece
4. SUBSTITUTION — Provider substitutes a piece from a different file

All 4 attacks should be detected with 0 bytes of plaintext released.

METRICS PER TRIAL
-----------------
  attack_type, piece_targeted, cloud_targeted
  detected: True if NSS raised an exception before returning plaintext
  detection_ms: time from download start to exception
  exception_type: name of exception raised
  plaintext_released: must always be 0 bytes

SETUP
-----
  File sizes : 100, 200, 300, 400, 500 MB (5 sizes)
  Iterations : 30 per attack type per file size
  Total      : 4 attacks × 5 sizes × 30 = 600 trials
"""

import os, json, time, secrets, hashlib, math, statistics, boto3
from concurrent.futures import ThreadPoolExecutor, as_completed
from botocore.config import Config
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend

SERVER      = "133.16.241.50"
ITERATIONS  = 30
FILE_SIZES  = [100, 200, 300, 400, 500]
RESULT_FILE = os.path.expanduser("~/nss_test_results/T12/T12_adversarial_detection.json")
os.makedirs(os.path.dirname(RESULT_FILE), exist_ok=True)

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F

CLOUDS = {
    "AWS":  {"port":9000,"bucket":"truenas-s3-01","ak":"minioadmin-aws",  "sk":"NestedSSS_AWS_2025!"},
    "GCP":  {"port":9010,"bucket":"truenas-s3-02","ak":"minioadmin-gcp",  "sk":"NestedSSS_GCP_2025!"},
    "Azure":{"port":9020,"bucket":"truenas-s3-03","ak":"minioadmin-azure","sk":"NestedSSS_Azure_2025!"},
}
CLOUD_LIST = list(CLOUDS.keys())
N_PIECES   = 9

# ── Crypto helpers ────────────────────────────────────────────────────────────
def shamir_split(secret_bytes, prime=P):
    s=int.from_bytes(secret_bytes,'big')%prime; a1=secrets.randbelow(prime)
    return [(i+1,(s+a1*(i+1))%prime) for i in range(3)]

def shamir_reconstruct(shares, prime=P):
    (x0,y0),(x1,y1)=shares
    t0=(y0*((-x1)%prime)%prime)*pow((x0-x1)%prime,prime-2,prime)%prime
    t1=(y1*((-x0)%prime)%prime)*pow((x1-x0)%prime,prime-2,prime)%prime
    return ((t0+t1)%prime).to_bytes(32,'big')

def parse_share(raw): return (raw[0],int.from_bytes(raw[1:],'big'))

def derive_key(mk,idx):
    return HKDF(algorithm=hashes.SHA256(),length=32,salt=mk,
                info=str(idx).encode(),backend=default_backend()).derive(mk)

# ── MinIO helpers ─────────────────────────────────────────────────────────────
def make_client(name):
    cfg=CLOUDS[name]
    return boto3.client('s3',
        endpoint_url=f"http://{SERVER}:{cfg['port']}",
        aws_access_key_id=cfg['ak'],aws_secret_access_key=cfg['sk'],
        config=Config(signature_version='s3v4',
                      retries={'max_attempts':5,'mode':'adaptive'}),
        region_name='us-east-1')

def put_obj(cname,key,data):
    cfg=CLOUDS[cname]
    make_client(cname).put_object(Bucket=cfg['bucket'],Key=key,
                                  Body=bytes(data),ContentLength=len(data))

def get_obj(cname,key):
    cfg=CLOUDS[cname]
    return make_client(cname).get_object(Bucket=cfg['bucket'],Key=key)['Body'].read()

def del_obj(cname,key):
    cfg=CLOUDS[cname]
    try: make_client(cname).delete_object(Bucket=cfg['bucket'],Key=key)
    except: pass

# ── NSS upload ────────────────────────────────────────────────────────────────
def nss_upload(file_id, data):
    """Standard NSS upload. Returns (piece_keys, nonces, ciphers, shares)."""
    n=N_PIECES; sz=math.ceil(len(data)/n)
    pieces=[data[i*sz:(i+1)*sz] for i in range(n)]
    mk=secrets.token_bytes(32)
    pkeys=[derive_key(mk,i) for i in range(n)]
    nonces=[secrets.token_bytes(12) for _ in range(n)]
    aad=[f"{file_id}:{i}".encode() for i in range(n)]
    ciphers=[AESGCM(pkeys[i]).encrypt(nonces[i],pieces[i],aad[i]) for i in range(n)]
    shares=shamir_split(mk)

    def up(ci,cname):
        start=ci*3; nxt=((ci+1)%3)*3
        for pi in range(start,start+3): put_obj(cname,f"{file_id}/piece_{pi}",ciphers[pi])
        for ki in range(nxt,nxt+3):     put_obj(cname,f"{file_id}/key_{ki}",pkeys[ki]+nonces[ki])
        sd=bytes([shares[ci][0]])+shares[ci][1].to_bytes(32,'big')
        put_obj(cname,f"{file_id}/share_{ci}",sd)

    with ThreadPoolExecutor(max_workers=3) as ex:
        for f in as_completed([ex.submit(up,i,c) for i,c in enumerate(CLOUD_LIST)]): f.result()
    return mk, pkeys, nonces, ciphers, shares

# ── NSS download (attempt) ────────────────────────────────────────────────────
def nss_download_attempt(file_id):
    """
    Attempt NSS download. Returns (success, data_or_none, exception_name, ms).
    Always measures time even on failure.
    """
    t0=time.perf_counter()
    try:
        def dl(ci,cname):
            start=ci*3; prev=CLOUD_LIST[(ci-1)%3]
            res={}
            for pi in range(start,start+3): res[f"piece_{pi}"]=get_obj(cname,f"{file_id}/piece_{pi}")
            for pi in range(start,start+3): res[f"key_{pi}"]=get_obj(prev,f"{file_id}/key_{pi}")
            res[f"share_{ci}"]=get_obj(cname,f"{file_id}/share_{ci}")
            return res
        dl_data={}
        with ThreadPoolExecutor(max_workers=3) as ex:
            for f in as_completed({ex.submit(dl,i,c):i for i,c in enumerate(CLOUD_LIST)}):
                dl_data.update(f.result())
        mk=shamir_reconstruct([parse_share(dl_data['share_0']),
                                parse_share(dl_data['share_1'])])
        out=[]
        for i in range(N_PIECES):
            kn=dl_data[f"key_{i}"]
            plain=AESGCM(kn[:32]).decrypt(kn[32:44],dl_data[f"piece_{i}"],
                                           f"{file_id}:{i}".encode())
            out.append(plain)
        ms=round((time.perf_counter()-t0)*1000,2)
        return True, b"".join(out), "None", ms
    except Exception as e:
        ms=round((time.perf_counter()-t0)*1000,2)
        return False, None, type(e).__name__, ms

def cleanup(file_id):
    for ci,cname in enumerate(CLOUD_LIST):
        start=ci*3; nxt=((ci+1)%3)*3
        for pi in range(start,start+3): del_obj(cname,f"{file_id}/piece_{pi}")
        for ki in range(nxt,nxt+3):     del_obj(cname,f"{file_id}/key_{ki}")
        del_obj(cname,f"{file_id}/share_{ci}")

# ── Attack 1: CORRUPTION ──────────────────────────────────────────────────────
def attack_corruption(file_id, file_size, it):
    """
    Flip multiple bytes at different positions in a stored ciphertext piece.
    Tests GMAC tag verification catches any modification.
    """
    data=secrets.token_bytes(file_size)
    mk,pkeys,nonces,ciphers,shares=nss_upload(file_id,data)

    target_piece = it % N_PIECES
    cloud_idx    = target_piece // 3
    cloud_name   = CLOUD_LIST[cloud_idx]

    # Get the piece, flip bytes at 3 positions
    piece_bytes = bytearray(get_obj(cloud_name, f"{file_id}/piece_{target_piece}"))
    flip_positions = [
        len(piece_bytes)//4,       # first quarter
        len(piece_bytes)//2,       # middle
        len(piece_bytes)*3//4,     # third quarter
    ]
    for pos in flip_positions:
        piece_bytes[pos] ^= 0xFF   # flip all 8 bits

    put_obj(cloud_name, f"{file_id}/piece_{target_piece}", bytes(piece_bytes))

    success, data_out, exc, ms = nss_download_attempt(file_id)
    cleanup(file_id)

    return {
        "attack_type":       "CORRUPTION",
        "piece_targeted":    target_piece,
        "cloud_targeted":    cloud_name,
        "bytes_flipped":     len(flip_positions),
        "flip_positions":    flip_positions,
        "detected":          not success,
        "detection_ms":      ms,
        "exception_type":    exc,
        "plaintext_released":0 if not success else len(data_out or b""),
    }

# ── Attack 2: REPLAY ──────────────────────────────────────────────────────────
def attack_replay(file_id, file_size, it):
    """
    Upload file version 1, save piece_0 ciphertext.
    Upload file version 2 (different content, same file_id structure).
    Replace piece_0 of v2 with piece_0 from v1.
    The AAD contains file_id so the tag should fail even with same piece index.
    """
    # Upload version 1
    data_v1=secrets.token_bytes(file_size)
    nss_upload(file_id+"_v1", data_v1)
    # Save the old piece_0 ciphertext from version 1
    old_piece_0 = get_obj(CLOUD_LIST[0], f"{file_id}_v1/piece_0")
    cleanup(file_id+"_v1")

    # Upload version 2 (fresh content, different file_id)
    data_v2=secrets.token_bytes(file_size)
    nss_upload(file_id+"_v2", data_v2)

    # Inject: replace piece_0 of v2 with the old piece_0 from v1
    # The AAD for piece_0 of v2 is f"{file_id}_v2:0"
    # The old piece was encrypted with AAD f"{file_id}_v1:0" → tag mismatch
    put_obj(CLOUD_LIST[0], f"{file_id}_v2/piece_0", old_piece_0)

    success, data_out, exc, ms = nss_download_attempt(file_id+"_v2")
    cleanup(file_id+"_v2")

    return {
        "attack_type":       "REPLAY",
        "piece_targeted":    0,
        "cloud_targeted":    CLOUD_LIST[0],
        "detected":          not success,
        "detection_ms":      ms,
        "exception_type":    exc,
        "plaintext_released":0 if not success else len(data_out or b""),
    }

# ── Attack 3: DELETION ────────────────────────────────────────────────────────
def attack_deletion(file_id, file_size, it):
    """
    Silently delete a stored piece from MinIO.
    NSS should raise an exception when the piece cannot be retrieved.
    """
    data=secrets.token_bytes(file_size)
    nss_upload(file_id, data)

    target_piece = it % N_PIECES
    cloud_idx    = target_piece // 3
    cloud_name   = CLOUD_LIST[cloud_idx]

    # Delete the piece silently
    cfg=CLOUDS[cloud_name]
    make_client(cloud_name).delete_object(
        Bucket=cfg['bucket'], Key=f"{file_id}/piece_{target_piece}")

    success, data_out, exc, ms = nss_download_attempt(file_id)
    cleanup(file_id)

    return {
        "attack_type":       "DELETION",
        "piece_targeted":    target_piece,
        "cloud_targeted":    cloud_name,
        "detected":          not success,
        "detection_ms":      ms,
        "exception_type":    exc,
        "plaintext_released":0 if not success else len(data_out or b""),
    }

# ── Attack 4: SUBSTITUTION ────────────────────────────────────────────────────
def attack_substitution(file_id, file_size, it):
    """
    Upload two different files A and B.
    Substitute piece_3 (GCP's first piece) from file B into file A's slot.
    File A's download should fail because the GMAC tag for piece_3 was
    computed with file_B's key and AAD — completely wrong for file_A.
    """
    data_a=secrets.token_bytes(file_size)
    data_b=secrets.token_bytes(file_size)

    nss_upload(file_id+"_a", data_a)
    nss_upload(file_id+"_b", data_b)

    # Get piece_3 from file B (stored at GCP, cloud index 1)
    piece_from_b = get_obj(CLOUD_LIST[1], f"{file_id}_b/piece_3")

    # Substitute into file A's slot for piece_3
    put_obj(CLOUD_LIST[1], f"{file_id}_a/piece_3", piece_from_b)

    # Attempt to download file A — should fail at piece_3 decryption
    success, data_out, exc, ms = nss_download_attempt(file_id+"_a")
    cleanup(file_id+"_a")
    cleanup(file_id+"_b")

    return {
        "attack_type":       "SUBSTITUTION",
        "piece_targeted":    3,
        "cloud_targeted":    CLOUD_LIST[1],
        "detected":          not success,
        "detection_ms":      ms,
        "exception_type":    exc,
        "plaintext_released":0 if not success else len(data_out or b""),
    }

# ── Attack registry ───────────────────────────────────────────────────────────
ATTACKS = [
    ("CORRUPTION",  attack_corruption),
    ("REPLAY",      attack_replay),
    ("DELETION",    attack_deletion),
    ("SUBSTITUTION",attack_substitution),
]

# ── Main ──────────────────────────────────────────────────────────────────────
results = {}
total   = len(ATTACKS) * len(FILE_SIZES) * ITERATIONS

print("T12 — Adversarial Detection (Active Attack Simulation)")
print(f"Attack types : {[a[0] for a in ATTACKS]}")
print(f"File sizes   : {FILE_SIZES} MB")
print(f"Iterations   : {ITERATIONS} per attack per size")
print(f"Total trials : {total}")
print(f"Output       : {RESULT_FILE}")
print("="*70)

for attack_name, attack_fn in ATTACKS:
    results[attack_name] = {}
    print(f"\n{'#'*70}")
    print(f"ATTACK: {attack_name}")
    print(f"{'#'*70}")

    for size_mb in FILE_SIZES:
        fs  = size_mb * 1024 * 1024
        sk  = f"{size_mb}mb"
        results[attack_name][sk] = []
        print(f"\n  File size: {size_mb} MB")
        print(f"  {'Iter':<6} {'Detected':>9} {'Time(ms)':>10} {'Exception':>20} {'Cloud'}")

        for it in range(1, ITERATIONS+1):
            fid = f"t12_{attack_name.lower()}_{size_mb}mb_it{it:03d}_{int(time.time())}"
            try:
                rec = attack_fn(fid, fs, it)
                rec["iteration"]    = it
                rec["file_size_mb"] = size_mb
                results[attack_name][sk].append(rec)
                print(f"  it{it:02d}   "
                      f"{'✓ YES' if rec['detected'] else '✗ NO':>9}  "
                      f"{rec['detection_ms']:>10.1f}  "
                      f"{rec['exception_type']:>20}  "
                      f"{rec['cloud_targeted']}")
            except Exception as e:
                print(f"  it{it:02d}   ERROR: {e}")
                results[attack_name][sk].append({
                    "iteration":it,"file_size_mb":size_mb,
                    "attack_type":attack_name,"error":str(e)
                })

        valid = [r for r in results[attack_name][sk] if "detected" in r]
        if valid:
            det    = sum(1 for r in valid if r["detected"])
            ms_lst = [r["detection_ms"] for r in valid]
            print(f"\n  >> {attack_name} {size_mb}MB  "
                  f"detected={det}/{len(valid)}  "
                  f"median_ms={statistics.median(ms_lst):.1f}  "
                  f"min={min(ms_lst):.1f}  max={max(ms_lst):.1f}")

    with open(RESULT_FILE,"w") as f:
        json.dump(results, f, indent=2)

# Final summary
print(f"\n{'='*70}")
print("FINAL SUMMARY")
print(f"{'='*70}")
for attack_name, _ in ATTACKS:
    for size_mb in FILE_SIZES:
        sk    = f"{size_mb}mb"
        valid = [r for r in results[attack_name][sk] if "detected" in r]
        det   = sum(1 for r in valid if r["detected"])
        print(f"  {attack_name:<15} {size_mb:>4}MB  {det}/{len(valid)} detected")

print(f"\nDone. Results: {RESULT_FILE}")
