"""
T9 — Top-up: 700, 800, 900, 1000 MB only
Appends to existing T9_provider_replacement.json
Runs 30 iterations per size to complete the dataset.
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
FILE_SIZES = [500, 600, 700, 800, 900, 1000]  # top-up only
RESULT_FILE = os.path.expanduser("~/nss_test_results/T9/T9_provider_replacement.json")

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
        config=Config(signature_version="s3v4", retries={"max_attempts":10,"mode":"adaptive"}),region_name='us-east-1')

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

def nss_download(fid, providers):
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
    return b"".join(out)

def cleanup(fid, providers):
    for ci,c in enumerate(providers):
        start=ci*3; nxt=((ci+1)%3)*3
        for pi in range(start,start+3): del_obj(c,f"{fid}/piece_{pi}")
        for ki in range(nxt,nxt+3):     del_obj(c,f"{fid}/key_{ki}")
        del_obj(c,f"{fid}/share_{ci}")

def run_iteration(fid, file_size):
    data=secrets.token_bytes(file_size)
    orig_md5=hashlib.md5(data).hexdigest()
    P_orig=["AWS","GCP","Azure"]; P_new=["AWS","GCP","Provider_D"]

    t0=time.perf_counter()
    nss_upload(fid+"_orig",data,P_orig)
    upload_ms=round((time.perf_counter()-t0)*1000,2)

    rec=nss_download(fid+"_orig",P_orig)
    integrity_before=(hashlib.md5(rec).hexdigest()==orig_md5)

    t0=time.perf_counter()
    s0=parse_share(get_obj("AWS",f"{fid}_orig/share_0"))
    s1=parse_share(get_obj("GCP",f"{fid}_orig/share_1"))
    mk_rec=shamir_reconstruct([s0,s1])
    key_recon_ms=round((time.perf_counter()-t0)*1000,2)

    t0=time.perf_counter()
    new_shares=shamir_split(mk_rec)
    resharing_ms=round((time.perf_counter()-t0)*1000,2)

    t0=time.perf_counter()
    n=9; sz=math.ceil(file_size/n)
    pieces=[data[i*sz:(i+1)*sz] for i in range(n)]
    pkeys_new=[derive_key(mk_rec,i) for i in range(n)]
    nonces_new=[secrets.token_bytes(12) for _ in range(n)]
    aad_new=[f"{fid}_new:{i}".encode() for i in range(n)]
    ciphers_new=[AESGCM(pkeys_new[i]).encrypt(nonces_new[i],pieces[i],aad_new[i]) for i in range(n)]
    def up_new(ci,cname):
        start=ci*3; nxt=((ci+1)%3)*3
        for pi in range(start,start+3): put_obj(cname,f"{fid}_new/piece_{pi}",ciphers_new[pi])
        for ki in range(nxt,nxt+3):     put_obj(cname,f"{fid}_new/key_{ki}",pkeys_new[ki]+nonces_new[ki])
        sd=bytes([new_shares[ci][0]])+new_shares[ci][1].to_bytes(32,'big')
        put_obj(cname,f"{fid}_new/share_{ci}",sd)
    with ThreadPoolExecutor(max_workers=3) as ex:
        for f in as_completed([ex.submit(up_new,i,p) for i,p in enumerate(P_new)]): f.result()
    new_upload_ms=round((time.perf_counter()-t0)*1000,2)

    cleanup(fid+"_orig",P_orig)

    t0=time.perf_counter()
    def dl_new(ci,cname):
        start=ci*3; prev=P_new[(ci-1)%3]
        res={}
        for pi in range(start,start+3): res[f"piece_{pi}"]=get_obj(cname,f"{fid}_new/piece_{pi}")
        for pi in range(start,start+3): res[f"key_{pi}"]=get_obj(prev,f"{fid}_new/key_{pi}")
        res[f"share_{ci}"]=get_obj(cname,f"{fid}_new/share_{ci}")
        return res
    dl_data={}
    with ThreadPoolExecutor(max_workers=3) as ex:
        for f in as_completed({ex.submit(dl_new,i,p):i for i,p in enumerate(P_new)}): dl_data.update(f.result())
    mk2=shamir_reconstruct([parse_share(dl_data['share_0']),parse_share(dl_data['share_1'])])
    out=[]
    for i in range(9):
        kn=dl_data[f"key_{i}"]; key_i=kn[:32]; nonce_i=kn[32:44]
        plain=AESGCM(key_i).decrypt(nonce_i,dl_data[f"piece_{i}"],f"{fid}_new:{i}".encode())
        out.append(plain)
    final=b"".join(out)
    verify_ms=round((time.perf_counter()-t0)*1000,2)
    integrity_after=(hashlib.md5(final).hexdigest()==orig_md5)

    cleanup(fid+"_new",P_new)

    total=upload_ms+key_recon_ms+resharing_ms+new_upload_ms+verify_ms
    return {
        "upload_ms":upload_ms,"key_reconstruction_ms":key_recon_ms,
        "resharing_ms":resharing_ms,"new_upload_ms":new_upload_ms,
        "verification_ms":verify_ms,"total_migration_ms":round(total,2),
        "integrity_before":integrity_before,"integrity_after":integrity_after,
    }

# Load existing results and APPEND
if os.path.exists(RESULT_FILE):
    with open(RESULT_FILE) as f:
        results = json.load(f)
    print(f"Loaded existing results from {RESULT_FILE}")
    for sz in FILE_SIZES:
        sk=f"{sz}mb"
        existing=len(results.get(sk,[]))
        print(f"  {sk}: {existing} existing iterations")
else:
    results={}
    print("No existing file — starting fresh")

print(f"\nT9 Top-up: {FILE_SIZES} MB only — 30 iterations each")
print("="*70)

for size_mb in FILE_SIZES:
    sk=f"{size_mb}mb"
    if sk not in results: results[sk]=[]
    existing=len(results[sk])
    needed=max(0, ITERATIONS - existing)
    print(f"\n### FILE SIZE: {size_mb} MB — existing={existing}, adding={needed} ###")
    if needed == 0:
        print(f"  Already have {ITERATIONS} iterations — skipping.")
        continue

    for it in range(existing+1, existing+needed+1):
        fid=f"t9_topup_{size_mb}mb_it{it:03d}_{int(time.time())}"
        try:
            rec=run_iteration(fid, size_mb*1024*1024)
            rec["iteration"]=it; rec["file_size_mb"]=size_mb
            results[sk].append(rec)
            time.sleep(2)
            print(f"  it{it:02d}  total={rec['total_migration_ms']:.0f}ms  "
                  f"recon={rec['key_reconstruction_ms']:.1f}ms  "
                  f"before={'✓' if rec['integrity_before'] else '✗'}  "
                  f"after={'✓' if rec['integrity_after'] else '✗'}")
        except Exception as e:
            print(f"  it{it:02d}  ERROR: {e}")
            results[sk].append({"iteration":it,"file_size_mb":size_mb,"error":str(e)})

    valid=[r for r in results[sk] if "total_migration_ms" in r]
    print(f"  >> {size_mb}MB  total_valid={len(valid)}  "
          f"integrity_after={sum(1 for r in valid if r['integrity_after'])}/{len(valid)}")
    with open(RESULT_FILE,"w") as f: json.dump(results,f,indent=2)

print(f"\nDone. Results saved to: {RESULT_FILE}")
