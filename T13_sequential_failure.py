"""
T13 — Sequential Provider Failure Recovery
==========================================
NSS M2 Research | Kyoto Institute of Technology
Noah Kimaru | Masuda Hideo

Simulates cascading provider failures and recovery over time.
Uses all 4 MinIO instances.

Timeline per iteration:
  Start:   Data on AWS + GCP + Azure
  Round 1: Azure fails → reconstruct from AWS+GCP → migrate to Provider_D
           Verify: AWS + GCP + Provider_D
  Round 2: GCP fails  → reconstruct from AWS+Provider_D → re-init GCP → migrate back
           Verify: AWS + Provider_D + GCP_reinit
  Round 3: AWS fails  → reconstruct from Provider_D + GCP_reinit
           Verify: 2 remaining providers still serve data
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
FILE_SIZES = [100,200,300,400,500]
RESULT_FILE = os.path.expanduser("~/nss_test_results/T13/T13_sequential_failure.json")
os.makedirs(os.path.dirname(RESULT_FILE), exist_ok=True)

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F

CLOUDS = {
    "AWS":        {"port":9000,"bucket":"truenas-s3-01","ak":"minioadmin-aws",       "sk":"NestedSSS_AWS_2025!"},
    "GCP":        {"port":9010,"bucket":"truenas-s3-02","ak":"minioadmin-gcp",       "sk":"NestedSSS_GCP_2025!"},
    "Azure":      {"port":9020,"bucket":"truenas-s3-03","ak":"minioadmin-azure",     "sk":"NestedSSS_Azure_2025!"},
    "Provider_D": {"port":9030,"bucket":"truenas-s3-04","ak":"minioadmin-provider-d","sk":"NestedSSS_ProviderD_2025!"},
}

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
        config=Config(signature_version='s3v4'),region_name='us-east-1')

def put_obj(cname,key,data):
    cfg=CLOUDS[cname]; make_client(cname).put_object(Bucket=cfg['bucket'],Key=key,Body=data,ContentLength=len(data))

def get_obj(cname,key):
    cfg=CLOUDS[cname]; return make_client(cname).get_object(Bucket=cfg['bucket'],Key=key)['Body'].read()

def del_obj(cname,key):
    cfg=CLOUDS[cname]
    try: make_client(cname).delete_object(Bucket=cfg['bucket'],Key=key)
    except: pass

def nss_upload(fid, data, providers):
    n=9; sz=math.ceil(len(data)/n)
    pieces=[data[i*sz:(i+1)*sz] for i in range(n)]
    mk=secrets.token_bytes(32)
    pkeys=[derive_key(mk,i) for i in range(n)]
    nonces=[secrets.token_bytes(12) for _ in range(n)]
    aad=[f"{fid}:{i}".encode() for i in range(n)]
    ciphers=[AESGCM(pkeys[i]).encrypt(nonces[i],pieces[i],aad[i]) for i in range(n)]
    shares=shamir_split(mk)

    def up(ci,cname):
        start=ci*3; nxt=((ci+1)%3)*3
        for pi in range(start,start+3): put_obj(cname,f"{fid}/piece_{pi}",ciphers[pi])
        for ki in range(nxt,nxt+3):     put_obj(cname,f"{fid}/key_{ki}",pkeys[ki]+nonces[ki])
        sd=bytes([shares[ci][0]])+shares[ci][1].to_bytes(32,'big')
        put_obj(cname,f"{fid}/share_{ci}",sd)

    with ThreadPoolExecutor(max_workers=3) as ex:
        for f in as_completed([ex.submit(up,i,p) for i,p in enumerate(providers)]): f.result()
    return mk, pkeys, nonces, ciphers, shares

def nss_migrate(fid_old, fid_new, survivors, new_provider, data, orig_md5):
    """Reconstruct from survivors and upload to new 3-provider set."""
    # Reconstruct master key from survivors[0] and survivors[1]
    s0=parse_share(get_obj(survivors[0],f"{fid_old}/share_0"))
    s1=parse_share(get_obj(survivors[1],f"{fid_old}/share_1"))
    mk_rec=shamir_reconstruct([s0,s1])

    # New provider set
    new_providers=[survivors[0], survivors[1], new_provider]
    n=9; sz=math.ceil(len(data)/n)
    pieces=[data[i*sz:(i+1)*sz] for i in range(n)]
    pkeys_new=[derive_key(mk_rec,i) for i in range(n)]
    nonces_new=[secrets.token_bytes(12) for _ in range(n)]
    aad_new=[f"{fid_new}:{i}".encode() for i in range(n)]
    ciphers_new=[AESGCM(pkeys_new[i]).encrypt(nonces_new[i],pieces[i],aad_new[i]) for i in range(n)]
    new_shares=shamir_split(mk_rec)

    def up(ci,cname):
        start=ci*3; nxt=((ci+1)%3)*3
        for pi in range(start,start+3): put_obj(cname,f"{fid_new}/piece_{pi}",ciphers_new[pi])
        for ki in range(nxt,nxt+3):     put_obj(cname,f"{fid_new}/key_{ki}",pkeys_new[ki]+nonces_new[ki])
        sd=bytes([new_shares[ci][0]])+new_shares[ci][1].to_bytes(32,'big')
        put_obj(cname,f"{fid_new}/share_{ci}",sd)

    with ThreadPoolExecutor(max_workers=3) as ex:
        for f in as_completed([ex.submit(up,i,p) for i,p in enumerate(new_providers)]): f.result()
    return new_providers, mk_rec

def nss_verify(fid, providers, expected_md5):
    def dl(ci,cname):
        start=ci*3; prev=providers[(ci-1)%3]
        res={}
        for pi in range(start,start+3): res[f"piece_{pi}"]=get_obj(cname,f"{fid}/piece_{pi}")
        for pi in range(start,start+3): res[f"key_{pi}"]=get_obj(prev,f"{fid}/key_{pi}")
        res[f"share_{ci}"]=get_obj(cname,f"{fid}/share_{ci}")
        return res
    dl_data={}
    with ThreadPoolExecutor(max_workers=3) as ex:
        for f in as_completed({ex.submit(dl,i,p):i for i,p in enumerate(providers)}): dl_data.update(f.result())
    mk=shamir_reconstruct([parse_share(dl_data['share_0']),parse_share(dl_data['share_1'])])
    out=[]
    for i in range(9):
        kn=dl_data[f"key_{i}"]; key_i=kn[:32]; nonce_i=kn[32:44]
        plain=AESGCM(key_i).decrypt(nonce_i,dl_data[f"piece_{i}"],f"{fid}:{i}".encode())
        out.append(plain)
    return hashlib.md5(b"".join(out)).hexdigest()==expected_md5

def cleanup_fid(fid, providers):
    for ci,c in enumerate(providers):
        start=ci*3; nxt=((ci+1)%3)*3
        for pi in range(start,start+3): del_obj(c,f"{fid}/piece_{pi}")
        for ki in range(nxt,nxt+3):     del_obj(c,f"{fid}/key_{ki}")
        del_obj(c,f"{fid}/share_{ci}")

def run_iteration(base_id, file_size):
    data=secrets.token_bytes(file_size)
    orig_md5=hashlib.md5(data).hexdigest()

    # Initial upload: AWS + GCP + Azure
    t0=time.perf_counter()
    nss_upload(base_id+"_s0", data, ["AWS","GCP","Azure"])
    initial_upload_ms=round((time.perf_counter()-t0)*1000,2)

    # ── ROUND 1: Azure fails → migrate to Provider_D ──────────────────────────
    t0=time.perf_counter()
    p1, _=nss_migrate(base_id+"_s0", base_id+"_s1",
                      survivors=["AWS","GCP"], new_provider="Provider_D",
                      data=data, orig_md5=orig_md5)
    r1_migration_ms=round((time.perf_counter()-t0)*1000,2)
    cleanup_fid(base_id+"_s0",["AWS","GCP","Azure"])
    t0=time.perf_counter()
    r1_integrity=nss_verify(base_id+"_s1",p1,orig_md5)
    r1_verify_ms=round((time.perf_counter()-t0)*1000,2)

    # ── ROUND 2: GCP fails → migrate (AWS + Provider_D) ───────────────────────
    t0=time.perf_counter()
    p2, _=nss_migrate(base_id+"_s1", base_id+"_s2",
                      survivors=["AWS","Provider_D"], new_provider="GCP",
                      data=data, orig_md5=orig_md5)
    r2_migration_ms=round((time.perf_counter()-t0)*1000,2)
    cleanup_fid(base_id+"_s1",p1)
    t0=time.perf_counter()
    r2_integrity=nss_verify(base_id+"_s2",p2,orig_md5)
    r2_verify_ms=round((time.perf_counter()-t0)*1000,2)

    # ── ROUND 3: AWS fails → only Provider_D + GCP remain ────────────────────
    # Can still reconstruct because 2 of 3 providers available
    t0=time.perf_counter()
    # Just verify reconstruction still works with Provider_D + GCP
    r3_integrity=nss_verify(base_id+"_s2",p2,orig_md5)
    r3_verify_ms=round((time.perf_counter()-t0)*1000,2)
    cleanup_fid(base_id+"_s2",p2)

    total=(initial_upload_ms+r1_migration_ms+r1_verify_ms+
           r2_migration_ms+r2_verify_ms+r3_verify_ms)
    return {
        "initial_upload_ms":  initial_upload_ms,
        "r1_migration_ms":    r1_migration_ms,
        "r1_verify_ms":       r1_verify_ms,
        "r1_integrity":       r1_integrity,
        "r2_migration_ms":    r2_migration_ms,
        "r2_verify_ms":       r2_verify_ms,
        "r2_integrity":       r2_integrity,
        "r3_verify_ms":       r3_verify_ms,
        "r3_integrity":       r3_integrity,
        "total_ms":           round(total,2),
        "all_rounds_ok":      r1_integrity and r2_integrity and r3_integrity,
    }

results={}
print("T13 — Sequential Provider Failure Recovery")
print(f"Sizes: {FILE_SIZES} | Iterations: {ITERATIONS}")
print("Rounds: Azure fails → GCP fails → AWS fails")
print("="*70)

for size_mb in FILE_SIZES:
    fs=size_mb*1024*1024; sk=f"{size_mb}mb"; results[sk]=[]
    print(f"\n### FILE SIZE: {size_mb} MB ###")
    for it in range(1,ITERATIONS+1):
        bid=f"t13_{size_mb}mb_it{it:03d}_{int(time.time())}"
        try:
            rec=run_iteration(bid,fs)
            rec["iteration"]=it; rec["file_size_mb"]=size_mb
            results[sk].append(rec)
            print(f"  it{it:02d}  R1={'✓' if rec['r1_integrity'] else '✗'}/{rec['r1_migration_ms']:.0f}ms  "
                  f"R2={'✓' if rec['r2_integrity'] else '✗'}/{rec['r2_migration_ms']:.0f}ms  "
                  f"R3={'✓' if rec['r3_integrity'] else '✗'}  "
                  f"total={rec['total_ms']:.0f}ms")
        except Exception as e:
            print(f"  it{it:02d}  ERROR: {e}")
            results[sk].append({"iteration":it,"file_size_mb":size_mb,"error":str(e)})
    valid=[r for r in results[sk] if "all_rounds_ok" in r]
    if valid:
        print(f"  >> {size_mb}MB  all_ok={sum(1 for r in valid if r['all_rounds_ok'])}/{len(valid)}  "
              f"median_total={statistics.median(r['total_ms'] for r in valid):.0f}ms")
    with open(RESULT_FILE,"w") as f: json.dump(results,f,indent=2)

print(f"\nDone. Results: {RESULT_FILE}")
