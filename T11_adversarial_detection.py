"""
T11 — Adversarial Detection (Active Attack Simulation)
=======================================================
NSS M2 Research | Kyoto Institute of Technology
Noah Kimaru | Masuda Hideo

Tests 4 active attack types a malicious provider might attempt:
  1. CORRUPTION  — provider flips bytes in a stored piece
  2. REPLAY      — provider returns an old version of a piece
  3. DELETION    — provider silently deletes a stored piece
  4. SUBSTITUTION — provider substitutes a piece from a different file

All should be detected by AES-256-GCM tag verification before
any plaintext is released.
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
FILE_SIZES = [100,200,300,400,500]  # 5 sizes × 4 attacks × 30 = 600 trials
RESULT_FILE = os.path.expanduser("~/nss_test_results/T11/T11_adversarial.json")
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
    return mk, pkeys, nonces, ciphers, shares

def attempt_download(file_id):
    """Attempt NSS download. Returns (success, data_or_none, exception_name, ms)."""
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
            for f in as_completed({ex.submit(dl,i,c):i for i,c in enumerate(CLOUD_LIST)}): dl_data.update(f.result())
        mk=shamir_reconstruct([parse_share(dl_data['share_0']),parse_share(dl_data['share_1'])])
        out=[]
        for i in range(9):
            kn=dl_data[f"key_{i}"]; key_i=kn[:32]; nonce_i=kn[32:44]
            plain=AESGCM(key_i).decrypt(nonce_i,dl_data[f"piece_{i}"],f"{file_id}:{i}".encode())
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

def run_corruption(file_id, file_size, it):
    data=secrets.token_bytes(file_size)
    mk,pkeys,nonces,ciphers,shares=upload_nss(file_id,data)
    target_piece=it%9
    cloud_idx=target_piece//3; cname=CLOUD_LIST[cloud_idx]
    cfg=CLOUDS[cname]
    cipher_bytes=bytearray(get_obj(cname,f"{file_id}/piece_{target_piece}"))
    flip_pos=len(cipher_bytes)//2; cipher_bytes[flip_pos]^=0xFF
    put_obj(cname,f"{file_id}/piece_{target_piece}",bytes(cipher_bytes))
    success,_,exc,ms=attempt_download(file_id)
    cleanup(file_id)
    return {"attack_type":"CORRUPTION","piece_targeted":target_piece,
            "detected":not success,"detection_ms":ms,"exception_type":exc}

def run_replay(file_id, file_size, it):
    # Upload version 1
    data_v1=secrets.token_bytes(file_size)
    mk,pkeys,nonces,ciphers_v1,shares=upload_nss(file_id+"_v1",data_v1)
    # Save piece 0 from version 1
    old_piece=get_obj(CLOUD_LIST[0],f"{file_id}_v1/piece_0")
    cleanup(file_id+"_v1")

    # Upload version 2 (fresh content)
    data_v2=secrets.token_bytes(file_size)
    upload_nss(file_id+"_v2",data_v2)

    # Attacker substitutes piece_0 of v2 with piece_0 of v1
    put_obj(CLOUD_LIST[0],f"{file_id}_v2/piece_0",old_piece)
    success,_,exc,ms=attempt_download(file_id+"_v2")
    cleanup(file_id+"_v2")
    return {"attack_type":"REPLAY","piece_targeted":0,
            "detected":not success,"detection_ms":ms,"exception_type":exc}

def run_deletion(file_id, file_size, it):
    data=secrets.token_bytes(file_size)
    upload_nss(file_id,data)
    target_piece=it%9; cloud_idx=target_piece//3; cname=CLOUD_LIST[cloud_idx]
    cfg=CLOUDS[cname]
    make_client(cname).delete_object(Bucket=cfg['bucket'],Key=f"{file_id}/piece_{target_piece}")
    success,_,exc,ms=attempt_download(file_id)
    cleanup(file_id)
    return {"attack_type":"DELETION","piece_targeted":target_piece,
            "detected":not success,"detection_ms":ms,"exception_type":exc}

def run_substitution(file_id, file_size, it):
    data_a=secrets.token_bytes(file_size)
    data_b=secrets.token_bytes(file_size)
    upload_nss(file_id+"_a",data_a)
    upload_nss(file_id+"_b",data_b)
    # Substitute piece_3 from file B into file A's slot
    piece_from_b=get_obj(CLOUD_LIST[1],f"{file_id}_b/piece_3")
    put_obj(CLOUD_LIST[1],f"{file_id}_a/piece_3",piece_from_b)
    success,_,exc,ms=attempt_download(file_id+"_a")
    cleanup(file_id+"_a"); cleanup(file_id+"_b")
    return {"attack_type":"SUBSTITUTION","piece_targeted":3,
            "detected":not success,"detection_ms":ms,"exception_type":exc}

ATTACKS = [
    ("CORRUPTION",  run_corruption),
    ("REPLAY",      run_replay),
    ("DELETION",    run_deletion),
    ("SUBSTITUTION",run_substitution),
]

results={}
print("T11 — Adversarial Detection (4 Attack Types)")
print(f"Sizes: {FILE_SIZES} | Iterations: {ITERATIONS} | Total: {len(FILE_SIZES)*ITERATIONS*4} trials")
print("="*70)

for attack_name, attack_fn in ATTACKS:
    results[attack_name]={}
    print(f"\n{'#'*70}\nATTACK: {attack_name}\n{'#'*70}")
    for size_mb in FILE_SIZES:
        fs=size_mb*1024*1024; sk=f"{size_mb}mb"; results[attack_name][sk]=[]
        print(f"\n  File size: {size_mb} MB")
        for it in range(1,ITERATIONS+1):
            fid=f"t11_{attack_name.lower()}_{size_mb}mb_it{it:03d}_{int(time.time())}"
            try:
                rec=attack_fn(fid,fs,it)
                rec["iteration"]=it; rec["file_size_mb"]=size_mb
                results[attack_name][sk].append(rec)
                print(f"    it{it:02d}  detected={'✓' if rec['detected'] else '✗ MISS'}  "
                      f"time={rec['detection_ms']}ms  exc={rec['exception_type']}")
            except Exception as e:
                print(f"    it{it:02d}  ERROR: {e}")
                results[attack_name][sk].append({"iteration":it,"file_size_mb":size_mb,"error":str(e)})
        valid=[r for r in results[attack_name][sk] if "detected" in r]
        if valid:
            det=sum(1 for r in valid if r['detected'])
            ms_list=[r['detection_ms'] for r in valid]
            print(f"  >> {attack_name} {size_mb}MB  detected={det}/{len(valid)}  "
                  f"median_ms={statistics.median(ms_list):.1f}")
    with open(RESULT_FILE,"w") as f: json.dump(results,f,indent=2)

print(f"\nDone. Results: {RESULT_FILE}")
