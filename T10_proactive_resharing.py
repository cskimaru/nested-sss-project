"""
T10 — Proactive Secret Sharing (Periodic Re-keying)
====================================================
NSS M2 Research | Kyoto Institute of Technology
Noah Kimaru | Masuda Hideo

Tests: Can NSS rotate all SSS shares periodically so that an attacker
who slowly accumulates old shares can never reach the threshold?

Each iteration: upload → proactive re-share (new polynomial, same secret)
→ verify old shares fail → verify new shares succeed.
"""
import os, json, time, secrets, hashlib, math, boto3, statistics
from concurrent.futures import ThreadPoolExecutor, as_completed
from botocore.config import Config
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend

SERVER     = "133.16.241.50"
ITERATIONS = 30
FILE_SIZES = [100,200,300,400,500,600,700,800,900,1000]
RESULT_FILE = os.path.expanduser("~/nss_test_results/T10/T10_proactive_resharing.json")
os.makedirs(os.path.dirname(RESULT_FILE), exist_ok=True)

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F

CLOUDS = {
    "AWS":  {"port":9000,"bucket":"truenas-s3-01","ak":"minioadmin-aws",  "sk":"NestedSSS_AWS_2025!"},
    "GCP":  {"port":9010,"bucket":"truenas-s3-02","ak":"minioadmin-gcp",  "sk":"NestedSSS_GCP_2025!"},
    "Azure":{"port":9020,"bucket":"truenas-s3-03","ak":"minioadmin-azure","sk":"NestedSSS_Azure_2025!"},
}
CLOUD_LIST = list(CLOUDS.keys())

def shamir_split(secret_bytes, prime=P):
    s  = int.from_bytes(secret_bytes,'big') % prime
    a1 = secrets.randbelow(prime)
    return [(i+1,(s+a1*(i+1))%prime) for i in range(3)]

def shamir_reconstruct(shares, prime=P):
    (x0,y0),(x1,y1) = shares
    t0=(y0*((-x1)%prime)%prime)*pow((x0-x1)%prime,prime-2,prime)%prime
    t1=(y1*((-x0)%prime)%prime)*pow((x1-x0)%prime,prime-2,prime)%prime
    return ((t0+t1)%prime).to_bytes(32,'big')

def parse_share(raw): return (raw[0], int.from_bytes(raw[1:],'big'))

def derive_key(master_key, idx):
    return HKDF(algorithm=hashes.SHA256(),length=32,salt=master_key,
                info=str(idx).encode(),backend=default_backend()).derive(master_key)

def make_client(name):
    cfg=CLOUDS[name]
    return boto3.client('s3',endpoint_url=f"http://{SERVER}:{cfg['port']}",
        aws_access_key_id=cfg['ak'],aws_secret_access_key=cfg['sk'],
        config=Config(signature_version='s3v4'),region_name='us-east-1')

def put_obj(cname,key,data):
    cfg=CLOUDS[cname]; make_client(cname).put_object(Bucket=cfg['bucket'],Key=key,Body=data,ContentLength=len(data))

def get_obj(cname,key):
    cfg=CLOUDS[cname]; return make_client(cname).get_object(Bucket=cfg['bucket'],Key=key)['Body'].read()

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
        kn=dl_data[f"key_{i}"]; key_i=kn[:32]; nonce_i=kn[32:44]
        plain=AESGCM(key_i).decrypt(nonce_i,dl_data[f"piece_{i}"],f"{file_id}:{i}".encode())
        out.append(plain)
    return b"".join(out), mk

def cleanup(file_id):
    for ci,cname in enumerate(CLOUD_LIST):
        start=ci*3; nxt=((ci+1)%3)*3
        for pi in range(start,start+3): del_obj(cname,f"{file_id}/piece_{pi}")
        for ki in range(nxt,nxt+3):     del_obj(cname,f"{file_id}/key_{ki}")
        del_obj(cname,f"{file_id}/share_{ci}")

def run_iteration(file_id, file_size):
    data=secrets.token_bytes(file_size)
    orig_md5=hashlib.md5(data).hexdigest()

    # 1. Upload
    t0=time.perf_counter()
    mk, old_shares = upload_nss(file_id, data)
    upload_ms=round((time.perf_counter()-t0)*1000,2)

    # 2. Save old shares (attacker's view before re-sharing)
    saved_old = [(s[0], s[1]) for s in old_shares]

    # 3. Proactive re-sharing: retrieve 2 shares, reconstruct, new polynomial
    t0=time.perf_counter()
    s0=parse_share(get_obj("AWS",f"{file_id}/share_0"))
    s1=parse_share(get_obj("GCP",f"{file_id}/share_1"))
    mk_rec=shamir_reconstruct([s0,s1])
    new_shares=shamir_split(mk_rec)  # fresh random coefficient, same secret
    # Push new shares to all 3 clouds
    for ci,cname in enumerate(CLOUD_LIST):
        sd=bytes([new_shares[ci][0]])+new_shares[ci][1].to_bytes(32,'big')
        put_obj(cname,f"{file_id}/share_{ci}",sd)
    resharing_ms=round((time.perf_counter()-t0)*1000,2)

    # 4. Verify old shares CANNOT reconstruct correct master key
    t0=time.perf_counter()
    try:
        # Old share 0 + old share 1 — these are now stale (different polynomial)
        mk_from_old=shamir_reconstruct([saved_old[0], saved_old[1]])
        old_shares_invalid = (mk_from_old != mk_rec)
    except Exception:
        old_shares_invalid = True
    old_share_test_ms=round((time.perf_counter()-t0)*1000,2)

    # 5. Verify new shares reconstruct correctly and file downloads OK
    t0=time.perf_counter()
    reconstructed, mk_new = download_nss(file_id)
    new_shares_valid = (hashlib.md5(reconstructed).hexdigest()==orig_md5)
    verify_ms=round((time.perf_counter()-t0)*1000,2)

    cleanup(file_id)

    total=upload_ms+resharing_ms+old_share_test_ms+verify_ms
    return {
        "upload_ms":        upload_ms,
        "resharing_ms":     resharing_ms,
        "old_share_test_ms":old_share_test_ms,
        "verify_ms":        verify_ms,
        "total_ms":         round(total,2),
        "old_shares_invalid":old_shares_invalid,
        "new_shares_valid":  new_shares_valid,
        "integrity_ok":      new_shares_valid,
    }

results={}
print("T10 — Proactive Secret Sharing (Periodic Re-keying)")
print(f"Sizes: {FILE_SIZES} | Iterations: {ITERATIONS}")
print("="*70)

for size_mb in FILE_SIZES:
    fs=size_mb*1024*1024; sk=f"{size_mb}mb"; results[sk]=[]
    print(f"\n### FILE SIZE: {size_mb} MB ###")
    for it in range(1,ITERATIONS+1):
        fid=f"t10_{size_mb}mb_it{it:03d}_{int(time.time())}"
        try:
            rec=run_iteration(fid,fs)
            rec["iteration"]=it; rec["file_size_mb"]=size_mb
            results[sk].append(rec)
            print(f"  it{it:02d}  resharing={rec['resharing_ms']:.1f}ms  "
                  f"old_invalid={'✓' if rec['old_shares_invalid'] else '✗'}  "
                  f"new_valid={'✓' if rec['new_shares_valid'] else '✗'}")
        except Exception as e:
            print(f"  it{it:02d}  ERROR: {e}")
            results[sk].append({"iteration":it,"file_size_mb":size_mb,"error":str(e)})
    valid=[r for r in results[sk] if "resharing_ms" in r]
    if valid:
        print(f"  >> {size_mb}MB  median_resharing={statistics.median(r['resharing_ms'] for r in valid):.1f}ms  "
              f"old_invalid={sum(1 for r in valid if r['old_shares_invalid'])}/{len(valid)}  "
              f"new_valid={sum(1 for r in valid if r['new_shares_valid'])}/{len(valid)}")
    with open(RESULT_FILE,"w") as f: json.dump(results,f,indent=2)

print(f"\nDone. Results: {RESULT_FILE}")
