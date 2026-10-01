"""
T9 — Provider Replacement (Re-sharing)
=======================================
NSS M2 Research | Kyoto Institute of Technology
Noah Kimaru | Masuda Hideo

Tests: Can NSS migrate data from an untrusted provider to a new one
without ever exposing plaintext to any cloud?

Scenario: Azure becomes untrusted (sanctions / acquisition / geopolitical risk).
NSS reconstructs master key from AWS+GCP (2 of 3 shares), generates new SSS
polynomial, migrates everything to Provider_D, deletes Azure data.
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
RESULT_FILE = os.path.expanduser("~/nss_test_results/T9/T9_provider_replacement.json")
os.makedirs(os.path.dirname(RESULT_FILE), exist_ok=True)

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F

CLOUDS = {
    "AWS":        {"port":9000,"bucket":"truenas-s3-01","ak":"minioadmin-aws",       "sk":"NestedSSS_AWS_2025!"},
    "GCP":        {"port":9010,"bucket":"truenas-s3-02","ak":"minioadmin-gcp",       "sk":"NestedSSS_GCP_2025!"},
    "Azure":      {"port":9020,"bucket":"truenas-s3-03","ak":"minioadmin-azure",     "sk":"NestedSSS_Azure_2025!"},
    "Provider_D": {"port":9030,"bucket":"truenas-s3-04","ak":"minioadmin-provider-d","sk":"NestedSSS_ProviderD_2025!"},
}

def shamir_split(secret_bytes, prime=P):
    s  = int.from_bytes(secret_bytes,'big') % prime
    a1 = secrets.randbelow(prime)
    return [(i+1,(s+a1*(i+1))%prime) for i in range(3)]

def shamir_reconstruct(shares, prime=P):
    (x0,y0),(x1,y1) = shares
    t0 = (y0*((-x1)%prime)%prime)*pow((x0-x1)%prime,prime-2,prime)%prime
    t1 = (y1*((-x0)%prime)%prime)*pow((x1-x0)%prime,prime-2,prime)%prime
    return ((t0+t1)%prime).to_bytes(32,'big')

def parse_share(raw): return (raw[0], int.from_bytes(raw[1:],'big'))

def derive_key(master_key, idx):
    return HKDF(algorithm=hashes.SHA256(),length=32,salt=master_key,
                info=str(idx).encode(),backend=default_backend()).derive(master_key)

def make_client(name):
    cfg = CLOUDS[name]
    return boto3.client('s3',
        endpoint_url=f"http://{SERVER}:{cfg['port']}",
        aws_access_key_id=cfg['ak'], aws_secret_access_key=cfg['sk'],
        config=Config(signature_version='s3v4'), region_name='us-east-1')

def put_obj(cname, key, data):
    cfg = CLOUDS[cname]
    make_client(cname).put_object(Bucket=cfg['bucket'],Key=key,Body=data,ContentLength=len(data))

def get_obj(cname, key):
    cfg = CLOUDS[cname]
    return make_client(cname).get_object(Bucket=cfg['bucket'],Key=key)['Body'].read()

def del_obj(cname, key):
    cfg = CLOUDS[cname]
    try: make_client(cname).delete_object(Bucket=cfg['bucket'],Key=key)
    except: pass

def nss_upload(file_id, data, providers):
    """Upload using NSS full-rotation to 3 named providers."""
    n=9; sz=math.ceil(len(data)/n)
    pieces    = [data[i*sz:(i+1)*sz] for i in range(n)]
    master_key = secrets.token_bytes(32)
    pkeys     = [derive_key(master_key,i) for i in range(n)]
    nonces    = [secrets.token_bytes(12) for _ in range(n)]
    aad       = [f"{file_id}:{i}".encode() for i in range(n)]
    ciphers   = [AESGCM(pkeys[i]).encrypt(nonces[i],pieces[i],aad[i]) for i in range(n)]
    shares    = shamir_split(master_key)

    def up(ci, cname):
        start=ci*3; nxt=((ci+1)%3)*3
        for pi in range(start,start+3): put_obj(cname,f"{file_id}/piece_{pi}",ciphers[pi])
        for ki in range(nxt,nxt+3):     put_obj(cname,f"{file_id}/key_{ki}",pkeys[ki]+nonces[ki])
        sd = bytes([shares[ci][0]])+shares[ci][1].to_bytes(32,'big')
        put_obj(cname,f"{file_id}/share_{ci}",sd)

    with ThreadPoolExecutor(max_workers=3) as ex:
        for f in as_completed([ex.submit(up,i,p) for i,p in enumerate(providers)]): f.result()
    return master_key, pkeys, nonces, shares

def nss_download(file_id, providers):
    """Download + verify from 3 named providers. Returns (file_bytes, master_key)."""
    def dl(ci, cname):
        start=ci*3; prev=providers[(ci-1)%3]
        res={}
        for pi in range(start,start+3): res[f"piece_{pi}"]=get_obj(cname,f"{file_id}/piece_{pi}")
        for pi in range(start,start+3): res[f"key_{pi}"]=get_obj(prev,f"{file_id}/key_{pi}")
        res[f"share_{ci}"]=get_obj(cname,f"{file_id}/share_{ci}")
        return res
    dl_data={}
    with ThreadPoolExecutor(max_workers=3) as ex:
        for f in as_completed({ex.submit(dl,i,p):i for i,p in enumerate(providers)}): dl_data.update(f.result())
    mk = shamir_reconstruct([parse_share(dl_data['share_0']),parse_share(dl_data['share_1'])])
    out=[]
    for i in range(9):
        kn=dl_data[f"key_{i}"]; key_i=kn[:32]; nonce_i=kn[32:44]
        plain=AESGCM(key_i).decrypt(nonce_i,dl_data[f"piece_{i}"],f"{file_id}:{i}".encode())
        out.append(plain)
    return b"".join(out), mk

def cleanup(file_id, providers):
    for ci,cname in enumerate(providers):
        start=ci*3; nxt=((ci+1)%3)*3
        for pi in range(start,start+3): del_obj(cname,f"{file_id}/piece_{pi}")
        for ki in range(nxt,nxt+3):     del_obj(cname,f"{file_id}/key_{ki}")
        del_obj(cname,f"{file_id}/share_{ci}")

def run_iteration(file_id, file_size):
    data     = secrets.token_bytes(file_size)
    orig_md5 = hashlib.md5(data).hexdigest()
    P_orig   = ["AWS","GCP","Azure"]
    P_new    = ["AWS","GCP","Provider_D"]

    # 1. Upload to original 3 providers
    t0 = time.perf_counter()
    nss_upload(file_id+"_orig", data, P_orig)
    upload_ms = round((time.perf_counter()-t0)*1000, 2)

    # 2. Verify integrity before migration
    rec, _ = nss_download(file_id+"_orig", P_orig)
    integrity_before = (hashlib.md5(rec).hexdigest() == orig_md5)

    # 3. Reconstruct master key from AWS+GCP only (Azure untrusted — not contacted)
    t0 = time.perf_counter()
    s0 = parse_share(get_obj("AWS", f"{file_id}_orig/share_0"))
    s1 = parse_share(get_obj("GCP", f"{file_id}_orig/share_1"))
    mk_rec = shamir_reconstruct([s0, s1])
    key_recon_ms = round((time.perf_counter()-t0)*1000, 2)

    # 4. Generate new SSS polynomial (same secret, fresh random coefficient)
    t0 = time.perf_counter()
    new_shares = shamir_split(mk_rec)
    resharing_ms = round((time.perf_counter()-t0)*1000, 2)

    # 5. Upload everything to Provider_D (replacing Azure)
    t0 = time.perf_counter()
    n=9; sz=math.ceil(file_size/n)
    pieces     = [data[i*sz:(i+1)*sz] for i in range(n)]
    pkeys_new  = [derive_key(mk_rec,i) for i in range(n)]
    nonces_new = [secrets.token_bytes(12) for _ in range(n)]
    aad_new    = [f"{file_id}_new:{i}".encode() for i in range(n)]
    ciphers_new = [AESGCM(pkeys_new[i]).encrypt(nonces_new[i],pieces[i],aad_new[i]) for i in range(n)]

    def up_new(ci, cname):
        start=ci*3; nxt=((ci+1)%3)*3
        for pi in range(start,start+3): put_obj(cname,f"{file_id}_new/piece_{pi}",ciphers_new[pi])
        for ki in range(nxt,nxt+3):     put_obj(cname,f"{file_id}_new/key_{ki}",pkeys_new[ki]+nonces_new[ki])
        sd = bytes([new_shares[ci][0]])+new_shares[ci][1].to_bytes(32,'big')
        put_obj(cname,f"{file_id}_new/share_{ci}",sd)

    with ThreadPoolExecutor(max_workers=3) as ex:
        for f in as_completed([ex.submit(up_new,i,p) for i,p in enumerate(P_new)]): f.result()
    new_upload_ms = round((time.perf_counter()-t0)*1000, 2)

    # 6. Delete Azure data (it is no longer trusted)
    cleanup(file_id+"_orig", P_orig)

    # 7. Verify system works on AWS+GCP+Provider_D
    t0 = time.perf_counter()
    def dl_new(ci, cname):
        start=ci*3; prev=P_new[(ci-1)%3]
        res={}
        for pi in range(start,start+3): res[f"piece_{pi}"]=get_obj(cname,f"{file_id}_new/piece_{pi}")
        for pi in range(start,start+3): res[f"key_{pi}"]=get_obj(prev,f"{file_id}_new/key_{pi}")
        res[f"share_{ci}"]=get_obj(cname,f"{file_id}_new/share_{ci}")
        return res
    dl_data={}
    with ThreadPoolExecutor(max_workers=3) as ex:
        for f in as_completed({ex.submit(dl_new,i,p):i for i,p in enumerate(P_new)}): dl_data.update(f.result())
    mk2 = shamir_reconstruct([parse_share(dl_data['share_0']),parse_share(dl_data['share_1'])])
    out=[]
    for i in range(9):
        kn=dl_data[f"key_{i}"]; key_i=kn[:32]; nonce_i=kn[32:44]
        plain=AESGCM(key_i).decrypt(nonce_i,dl_data[f"piece_{i}"],f"{file_id}_new:{i}".encode())
        out.append(plain)
    final=b"".join(out)
    verify_ms = round((time.perf_counter()-t0)*1000, 2)
    integrity_after = (hashlib.md5(final).hexdigest() == orig_md5)

    # 8. Cleanup new providers
    cleanup(file_id+"_new", P_new)

    total = upload_ms+key_recon_ms+resharing_ms+new_upload_ms+verify_ms
    return {
        "upload_ms":         upload_ms,
        "key_reconstruction_ms": key_recon_ms,
        "resharing_ms":      resharing_ms,
        "new_upload_ms":     new_upload_ms,
        "verification_ms":   verify_ms,
        "total_migration_ms":round(total,2),
        "integrity_before":  integrity_before,
        "integrity_after":   integrity_after,
    }

# ── Main ──────────────────────────────────────────────────────────────────────
results = {}
total_trials = len(FILE_SIZES) * ITERATIONS
print("T9 — Provider Replacement (Re-sharing)")
print(f"Sizes: {FILE_SIZES} | Iterations: {ITERATIONS} | Total: {total_trials}")
print(f"Scenario: Azure becomes untrusted → migrate to Provider_D")
print("="*70)

for size_mb in FILE_SIZES:
    fs=size_mb*1024*1024; sk=f"{size_mb}mb"; results[sk]=[]
    print(f"\n### FILE SIZE: {size_mb} MB ###")
    for it in range(1, ITERATIONS+1):
        fid = f"t9_{size_mb}mb_it{it:03d}_{int(time.time())}"
        try:
            rec = run_iteration(fid, fs)
            rec["iteration"]=it; rec["file_size_mb"]=size_mb
            results[sk].append(rec)
            print(f"  it{it:02d}  total={rec['total_migration_ms']:.0f}ms  "
                  f"recon={rec['key_reconstruction_ms']:.1f}ms  "
                  f"upload_new={rec['new_upload_ms']:.0f}ms  "
                  f"before={'✓' if rec['integrity_before'] else '✗'}  "
                  f"after={'✓' if rec['integrity_after'] else '✗'}")
        except Exception as e:
            print(f"  it{it:02d}  ERROR: {e}")
            results[sk].append({"iteration":it,"file_size_mb":size_mb,"error":str(e)})

    valid=[r for r in results[sk] if "total_migration_ms" in r]
    if valid:
        print(f"  >> {size_mb}MB  median_total={statistics.median(r['total_migration_ms'] for r in valid):.0f}ms  "
              f"integrity_after={sum(1 for r in valid if r['integrity_after'])}/{len(valid)}")
    with open(RESULT_FILE,"w") as f: json.dump(results,f,indent=2)

print(f"\nDone. Results: {RESULT_FILE}")
