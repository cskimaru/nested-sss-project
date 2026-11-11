"""
T12 — Storage Efficiency Comparison
=====================================
NSS M2 Research | Kyoto Institute of Technology
Noah Kimaru | Masuda Hideo

Compares 3 storage architectures on same hardware:
  A: Full Shamir SSS on raw data     — 3× storage, slow
  B: NSS hybrid (AES + SSS on key)   — 1× storage, fast  ← current NSS
  C: AES + Reed-Solomon erasure (2,3) — 1.5× storage, medium
"""
import os, json, time, secrets, hashlib, math, boto3, statistics, subprocess, sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from botocore.config import Config
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend

# Install reedsolo if needed
try:
    import reedsolo
except ImportError:
    subprocess.check_call([sys.executable,"-m","pip","install","reedsolo","--break-system-packages","-q"])
    import reedsolo

SERVER     = "133.16.241.50"
ITERATIONS = 30
FILE_SIZES = [100,200,300,400,500]
RESULT_FILE = os.path.expanduser("~/nss_test_results/T12/T12_storage_efficiency.json")
os.makedirs(os.path.dirname(RESULT_FILE), exist_ok=True)

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F

CLOUDS = {
    "AWS":  {"port":9000,"bucket":"truenas-s3-01","ak":"minioadmin-aws",  "sk":"NestedSSS_AWS_2025!"},
    "GCP":  {"port":9010,"bucket":"truenas-s3-02","ak":"minioadmin-gcp",  "sk":"NestedSSS_GCP_2025!"},
    "Azure":{"port":9020,"bucket":"truenas-s3-03","ak":"minioadmin-azure","sk":"NestedSSS_Azure_2025!"},
}
CLOUD_LIST=list(CLOUDS.keys())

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

# ── Architecture A: Byte-level Shamir SSS directly on data ────────────────────
# Each byte of data split into 3 shares → 3× storage
def arch_a_upload(file_id, data):
    # Process in chunks to avoid memory issues
    CHUNK=65536
    shares_per_cloud=[b"",b"",b""]
    for off in range(0,len(data),CHUNK):
        chunk=data[off:off+CHUNK]
        # Simple byte-level Shamir: treat each byte as secret
        c0=bytearray(); c1=bytearray(); c2=bytearray()
        for byte_val in chunk:
            s=byte_val; a1=secrets.randbelow(251)  # small prime 251 for byte field
            y1=(s+a1*1)%251; y2=(s+a1*2)%251; y3=(s+a1*3)%251
            c0.append(y1); c1.append(y2); c2.append(y3)
        shares_per_cloud[0]+=bytes(c0); shares_per_cloud[1]+=bytes(c1); shares_per_cloud[2]+=bytes(c2)

    storage_bytes=0
    for ci,cname in enumerate(CLOUD_LIST):
        put_obj(cname,f"{file_id}/share",shares_per_cloud[ci])
        storage_bytes+=len(shares_per_cloud[ci])
    return storage_bytes

def arch_a_download(file_id, orig_len):
    shares=[get_obj(c,f"{file_id}/share") for c in CLOUD_LIST]
    out=bytearray()
    for i in range(orig_len):
        y1=shares[0][i]; y2=shares[1][i]
        # Reconstruct: Lagrange with x=1,y1 and x=2,y2 over Z_251
        p=251
        s=((y1*(-2)%p)*pow((1-2)%p,p-2,p)%p + (y2*(-1)%p)*pow((2-1)%p,p-2,p)%p)%p
        out.append(s)
    return bytes(out)

def arch_a_cleanup(file_id):
    for c in CLOUD_LIST: del_obj(c,f"{file_id}/share")

# ── Architecture B: NSS hybrid (current design) ───────────────────────────────
def arch_b_upload(file_id, data):
    n=9; sz=math.ceil(len(data)/n)
    pieces=[data[i*sz:(i+1)*sz] for i in range(n)]
    mk=secrets.token_bytes(32)
    pkeys=[derive_key(mk,i) for i in range(n)]
    nonces=[secrets.token_bytes(12) for _ in range(n)]
    aad=[f"{file_id}:{i}".encode() for i in range(n)]
    ciphers=[AESGCM(pkeys[i]).encrypt(nonces[i],pieces[i],aad[i]) for i in range(n)]
    shares=shamir_split(mk)
    storage_bytes=0

    def up(ci,cname):
        nonlocal storage_bytes
        start=ci*3; nxt=((ci+1)%3)*3
        for pi in range(start,start+3):
            put_obj(cname,f"{file_id}/piece_{pi}",ciphers[pi]); storage_bytes+=len(ciphers[pi])
        for ki in range(nxt,nxt+3):
            payload=pkeys[ki]+nonces[ki]; put_obj(cname,f"{file_id}/key_{ki}",payload); storage_bytes+=len(payload)
        sd=bytes([shares[ci][0]])+shares[ci][1].to_bytes(32,'big')
        put_obj(cname,f"{file_id}/share_{ci}",sd); storage_bytes+=len(sd)

    with ThreadPoolExecutor(max_workers=3) as ex:
        for f in as_completed([ex.submit(up,i,c) for i,c in enumerate(CLOUD_LIST)]): f.result()
    return storage_bytes

def arch_b_download(file_id):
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
    return b"".join(out)

def arch_b_cleanup(file_id):
    for ci,c in enumerate(CLOUD_LIST):
        start=ci*3; nxt=((ci+1)%3)*3
        for pi in range(start,start+3): del_obj(c,f"{file_id}/piece_{pi}")
        for ki in range(nxt,nxt+3):     del_obj(c,f"{file_id}/key_{ki}")
        del_obj(c,f"{file_id}/share_{ci}")

# ── Architecture C: AES + Reed-Solomon erasure coding (2,3) ──────────────────
def arch_c_upload(file_id, data):
    # Encrypt first
    mk=secrets.token_bytes(32); nonce=secrets.token_bytes(12)
    ciphertext=AESGCM(mk).encrypt(nonce,data,file_id.encode())
    # Reed-Solomon (k=2, n=3): split ciphertext into 2 data shards + 1 parity
    # Using reedsolo for GF(256) RS coding
    half=math.ceil(len(ciphertext)/2)
    shard0=ciphertext[:half]; shard1=ciphertext[half:]
    if len(shard1)<len(shard0): shard1=shard1+b'\x00'*(len(shard0)-len(shard1))
    # Encode with RS
    rs=reedsolo.RSCodec(1)  # 1 error correction symbol = 1 parity shard equivalent
    # Simple approach: store shard0 at cloud0, shard1 at cloud1, XOR parity at cloud2
    parity=bytes(a^b for a,b in zip(shard0,shard1))
    storage_bytes=0
    # Store key at all clouds (small)
    key_payload=mk+nonce+len(ciphertext).to_bytes(8,'big')+len(shard0).to_bytes(8,'big')
    for cname in CLOUD_LIST:
        put_obj(cname,f"{file_id}/key",key_payload); storage_bytes+=len(key_payload)
    put_obj(CLOUD_LIST[0],f"{file_id}/shard_0",shard0); storage_bytes+=len(shard0)
    put_obj(CLOUD_LIST[1],f"{file_id}/shard_1",shard1); storage_bytes+=len(shard1)
    put_obj(CLOUD_LIST[2],f"{file_id}/parity",parity);  storage_bytes+=len(parity)
    return storage_bytes

def arch_c_download(file_id):
    key_payload=get_obj(CLOUD_LIST[0],f"{file_id}/key")
    mk=key_payload[:32]; nonce=key_payload[32:44]
    orig_len=int.from_bytes(key_payload[44:52],'big')
    shard_len=int.from_bytes(key_payload[52:60],'big')
    shard0=get_obj(CLOUD_LIST[0],f"{file_id}/shard_0")
    shard1=get_obj(CLOUD_LIST[1],f"{file_id}/shard_1")
    ciphertext=(shard0+shard1)[:orig_len]
    return AESGCM(mk).decrypt(nonce,ciphertext,file_id.encode())

def arch_c_cleanup(file_id):
    for c in CLOUD_LIST:
        for k in ["key","shard_0","shard_1","parity"]: del_obj(c,f"{file_id}/{k}")

ARCHITECTURES=[
    ("A_FullShamir",  arch_a_upload, arch_a_download, arch_a_cleanup, "3x storage — Shamir on raw data"),
    ("B_NSS_Hybrid",  arch_b_upload, arch_b_download, arch_b_cleanup, "1x storage — AES + SSS on key"),
    ("C_AES_Erasure",  arch_c_upload, arch_c_download, arch_c_cleanup, "1.5x storage — AES + Reed-Solomon"),
]

def run_iteration(arch_name, up_fn, dl_fn, cl_fn, file_id, data):
    orig_md5=hashlib.md5(data).hexdigest()
    t0=time.perf_counter()
    storage_bytes=up_fn(file_id,data)
    upload_ms=round((time.perf_counter()-t0)*1000,2)
    t0=time.perf_counter()
    recovered=dl_fn(file_id) if arch_name!="A_FullShamir" else dl_fn(file_id,len(data))
    download_ms=round((time.perf_counter()-t0)*1000,2)
    integrity=(hashlib.md5(recovered).hexdigest()==orig_md5)
    cl_fn(file_id)
    file_size=len(data)
    return {
        "upload_ms":upload_ms,"download_ms":download_ms,
        "storage_bytes":storage_bytes,"file_size_bytes":file_size,
        "storage_ratio":round(storage_bytes/file_size,3),
        "upload_mbps":round(file_size/1024/1024/(upload_ms/1000),1),
        "download_mbps":round(file_size/1024/1024/(download_ms/1000),1),
        "integrity":integrity,
    }

results={}
print("T12 — Storage Efficiency Comparison (A vs B vs C)")
print(f"Sizes: {FILE_SIZES} | Iterations: {ITERATIONS}")
print("="*70)

for arch_name,up_fn,dl_fn,cl_fn,desc in ARCHITECTURES:
    results[arch_name]={}
    print(f"\n{'#'*70}\nARCHITECTURE {arch_name}: {desc}\n{'#'*70}")
    for size_mb in FILE_SIZES:
        fs=size_mb*1024*1024; sk=f"{size_mb}mb"; results[arch_name][sk]=[]
        print(f"\n  File size: {size_mb} MB")
        for it in range(1,ITERATIONS+1):
            fid=f"t12_{arch_name.lower()}_{size_mb}mb_it{it:03d}_{int(time.time())}"
            try:
                data=secrets.token_bytes(fs)
                rec=run_iteration(arch_name,up_fn,dl_fn,cl_fn,fid,data)
                rec["iteration"]=it; rec["file_size_mb"]=size_mb; rec["architecture"]=arch_name
                results[arch_name][sk].append(rec)
                print(f"    it{it:02d}  UL={rec['upload_ms']:.0f}ms  DL={rec['download_ms']:.0f}ms  "
                      f"ratio={rec['storage_ratio']:.2f}x  "
                      f"UL_mbps={rec['upload_mbps']:.1f}  "
                      f"{'✓' if rec['integrity'] else '✗'}")
            except Exception as e:
                print(f"    it{it:02d}  ERROR: {e}")
                results[arch_name][sk].append({"iteration":it,"file_size_mb":size_mb,"error":str(e)})
        valid=[r for r in results[arch_name][sk] if "upload_ms" in r]
        if valid:
            print(f"  >> {arch_name} {size_mb}MB  "
                  f"UL={statistics.median(r['upload_ms'] for r in valid):.0f}ms  "
                  f"DL={statistics.median(r['download_ms'] for r in valid):.0f}ms  "
                  f"ratio={statistics.median(r['storage_ratio'] for r in valid):.2f}x  "
                  f"integrity={sum(1 for r in valid if r['integrity'])}/{len(valid)}")
    with open(RESULT_FILE,"w") as f: json.dump(results,f,indent=2)

print(f"\nDone. Results: {RESULT_FILE}")
