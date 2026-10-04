"""
T11 — Proactive Secret Sharing (Periodic Re-keying)
====================================================
NSS M2 Research | Kyoto Institute of Technology
Noah Kimaru | Masuda Hideo

PURPOSE
-------
Tests proactive secret sharing — periodic rotation of SSS shares to
prevent slow-compromise attacks.

MATHEMATICAL CLARIFICATION
--------------------------
In Shamir SSS, f(0) = secret regardless of the random coefficient a1.
This means old shares (from polynomial 1) and new shares (from polynomial 2)
BOTH reconstruct the same secret when used within their own period.

Proactive re-sharing protects against a CROSS-PERIOD attacker who
accumulates 1 share per period but never has 2 from the same period:
  - Period 1: attacker gets share_0 (x=1, y=f1(1))
  - Period 2: attacker gets share_1 (x=2, y=f2(2))  ← different polynomial
  - Combining old_share_0 + new_share_1 → WRONG secret ✓

This is what T11 tests:
  correct_test: old_share_0 + new_share_1 → must NOT reconstruct master key

METRICS PER ITERATION
---------------------
  upload_ms, resharing_ms
  cross_period_invalid: True if old_share_0 + new_share_1 ≠ master_key (must be True)
  same_period_valid: True if new_share_0 + new_share_1 = master_key (must be True)
  integrity_ok: file still downloads correctly after re-sharing
"""
import os, json, time, secrets, hashlib, math, boto3, statistics
from concurrent.futures import ThreadPoolExecutor, as_completed
from botocore.config import Config
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend

SERVER      = "133.16.241.50"
ITERATIONS  = 30
FILE_SIZES  = [100,200,300,400,500,600,700,800,900,1000]
RESULT_FILE = os.path.expanduser("~/nss_test_results/T11/T11_proactive_resharing.json")
os.makedirs(os.path.dirname(RESULT_FILE), exist_ok=True)

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F

CLOUDS = {
    "AWS":  {"port":9000,"bucket":"truenas-s3-01","ak":"minioadmin-aws",  "sk":"NestedSSS_AWS_2025!"},
    "GCP":  {"port":9010,"bucket":"truenas-s3-02","ak":"minioadmin-gcp",  "sk":"NestedSSS_GCP_2025!"},
    "Azure":{"port":9020,"bucket":"truenas-s3-03","ak":"minioadmin-azure","sk":"NestedSSS_Azure_2025!"},
}
CLOUD_LIST = list(CLOUDS.keys())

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

def make_client(name):
    cfg=CLOUDS[name]
    return boto3.client('s3',endpoint_url=f"http://{SERVER}:{cfg['port']}",
        aws_access_key_id=cfg['ak'],aws_secret_access_key=cfg['sk'],
        config=Config(signature_version='s3v4',
                      retries={'max_attempts':10,'mode':'adaptive'}),
        region_name='us-east-1')

def put_obj(cname,key,data):
    cfg=CLOUDS[cname]; make_client(cname).put_object(
        Bucket=cfg['bucket'],Key=key,Body=data,ContentLength=len(data))

def get_obj(cname,key):
    cfg=CLOUDS[cname]; return make_client(cname).get_object(
        Bucket=cfg['bucket'],Key=key)['Body'].read()

def del_obj(cname,key):
    cfg=CLOUDS[cname]
    try: make_client(cname).delete_object(Bucket=cfg['bucket'],Key=key)
    except: pass

def upload_nss(file_id, data):
    n=9; sz=math.ceil(len(data)/n)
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
    return mk, shares

def download_nss(file_id):
    def dl(ci,cname):
        start=ci*3; prev=CLOUD_LIST[(ci-1)%3]
        res={}
        for pi in range(start,start+3): res[f"piece_{pi}"]=get_obj(cname,f"{file_id}/piece_{pi}")
        for pi in range(start,start+3): res[f"key_{pi}"]=get_obj(prev,f"{file_id}/key_{pi}")
        res[f"share_{ci}"]=get_obj(cname,f"{file_id}/share_{ci}")
        return res
    dl_data={}
    with ThreadPoolExecutor(max_workers=3) as ex:
        for f in as_completed({ex.submit(dl,i,c):i for i,c in enumerate(CLOUD_LIST)}): dl_data.update(f.result())
    mk=shamir_reconstruct([parse_share(dl_data['share_0']),parse_share(dl_data['share_1'])])
    out=[]
    for i in range(9):
        kn=dl_data[f"key_{i}"]; plain=AESGCM(kn[:32]).decrypt(kn[32:44],dl_data[f"piece_{i}"],f"{file_id}:{i}".encode())
        out.append(plain)
    return b"".join(out)

def cleanup(file_id):
    for ci,c in enumerate(CLOUD_LIST):
        start=ci*3; nxt=((ci+1)%3)*3
        for pi in range(start,start+3): del_obj(c,f"{file_id}/piece_{pi}")
        for ki in range(nxt,nxt+3):     del_obj(c,f"{file_id}/key_{ki}")
        del_obj(c,f"{file_id}/share_{ci}")

def run_iteration(file_id, file_size):
    data=secrets.token_bytes(file_size); orig_md5=hashlib.md5(data).hexdigest()

    # 1. Upload
    t0=time.perf_counter()
    mk, old_shares = upload_nss(file_id, data)
    upload_ms=round((time.perf_counter()-t0)*1000,2)

    # 2. Save old share 0 (simulates attacker accumulating 1 share in period 1)
    old_share_0 = old_shares[0]   # (x=1, old_y1) from polynomial 1

    # 3. Proactive re-sharing: fetch 2 shares, reconstruct, new polynomial
    t0=time.perf_counter()
    s0_raw=get_obj("AWS",f"{file_id}/share_0")
    s1_raw=get_obj("GCP",f"{file_id}/share_1")
    def ps(r): return (r[0],int.from_bytes(r[1:],'big'))
    mk_rec=shamir_reconstruct([ps(s0_raw),ps(s1_raw)])
    new_shares=shamir_split(mk_rec)  # new random polynomial, same secret

    # Push new shares to all 3 clouds (overwrite old shares)
    for ci,cname in enumerate(CLOUD_LIST):
        sd=bytes([new_shares[ci][0]])+new_shares[ci][1].to_bytes(32,'big')
        put_obj(cname,f"{file_id}/share_{ci}",sd)
    resharing_ms=round((time.perf_counter()-t0)*1000,2)

    # 4. CORRECT TEST: Cross-period attack
    # Attacker has old_share_0 (from period 1) and tries to use new_share_1 (from period 2)
    # This simulates an attacker who got 1 share per period from different time periods
    new_share_1 = new_shares[1]   # (x=2, new_y2) from polynomial 2
    mk_cross = shamir_reconstruct([old_share_0, new_share_1])
    cross_period_invalid = (mk_cross != mk_rec)  # must be True

    # 5. Same-period test: new_share_0 + new_share_1 should reconstruct correctly
    mk_same = shamir_reconstruct([new_shares[0], new_shares[1]])
    same_period_valid = (mk_same == mk_rec)  # must be True

    # 6. Verify file still downloads correctly after re-sharing
    reconstructed=download_nss(file_id)
    integrity_ok=(hashlib.md5(reconstructed).hexdigest()==orig_md5)
    cleanup(file_id)

    return {
        "upload_ms":            upload_ms,
        "resharing_ms":         resharing_ms,
        "cross_period_invalid": cross_period_invalid,
        "same_period_valid":    same_period_valid,
        "integrity_ok":         integrity_ok,
    }

# ── Main ──────────────────────────────────────────────────────────────────────
results={}
print("T11 — Proactive Secret Sharing (Periodic Re-keying)")
print(f"Sizes: {FILE_SIZES} | Iterations: {ITERATIONS}")
print(f"Output: {RESULT_FILE}")
print("="*70)
print("Testing cross-period attack: old_share_0 + new_share_1 → wrong key")

for size_mb in FILE_SIZES:
    fs=size_mb*1024*1024; sk=f"{size_mb}mb"; results[sk]=[]
    print(f"\n### FILE SIZE: {size_mb} MB ###")
    for it in range(1,ITERATIONS+1):
        fid=f"t11_{size_mb}mb_it{it:03d}_{int(time.time())}"
        try:
            rec=run_iteration(fid,fs)
            rec["iteration"]=it; rec["file_size_mb"]=size_mb
            results[sk].append(rec)
            print(f"  it{it:02d}  resharing={rec['resharing_ms']:.1f}ms  "
                  f"cross_invalid={'✓' if rec['cross_period_invalid'] else '✗'}  "
                  f"same_valid={'✓' if rec['same_period_valid'] else '✗'}  "
                  f"integrity={'✓' if rec['integrity_ok'] else '✗'}")
        except Exception as e:
            print(f"  it{it:02d}  ERROR: {e}")
            results[sk].append({"iteration":it,"file_size_mb":size_mb,"error":str(e)})
    valid=[r for r in results[sk] if "cross_period_invalid" in r]
    if valid:
        print(f"  >> {size_mb}MB  "
              f"cross_invalid={sum(1 for r in valid if r['cross_period_invalid'])}/{len(valid)}  "
              f"same_valid={sum(1 for r in valid if r['same_period_valid'])}/{len(valid)}  "
              f"integrity={sum(1 for r in valid if r['integrity_ok'])}/{len(valid)}  "
              f"resharing_med={statistics.median(r['resharing_ms'] for r in valid):.1f}ms")
    with open(RESULT_FILE,"w") as f: json.dump(results,f,indent=2)

print(f"\nDone. Results: {RESULT_FILE}")
