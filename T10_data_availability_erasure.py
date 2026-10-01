"""
T10 — Data Availability via Erasure Coding (NSS-EC)
NSS M2 Research | Kyoto Institute of Technology | Noah Kimaru | Masuda Hideo

Key storage (redundant):
  AWS   stores: key_primary for pieces 3,4,5 + key_backup for pieces 0,1,2
  GCP   stores: key_primary for pieces 6,7,8 + key_backup for pieces 3,4,5
  Azure stores: key_primary for pieces 0,1,2 + key_backup for pieces 6,7,8

When any 1 cloud is offline, every key is still reachable from a surviving cloud.
"""
import os,json,time,secrets,hashlib,math,statistics,boto3
from concurrent.futures import ThreadPoolExecutor,as_completed
from botocore.config import Config
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend

SERVER="133.16.241.50"; ITERATIONS=30
FILE_SIZES=[100,200,300,400,500,600,700,800,900,1000]
RESULT_FILE=os.path.expanduser("~/nss_test_results/T10/T10_data_availability_erasure.json")
os.makedirs(os.path.dirname(RESULT_FILE),exist_ok=True)
P=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
CL=["AWS","GCP","Azure"]
CLOUDS={"AWS":{"port":9000,"bucket":"truenas-s3-01","ak":"minioadmin-aws","sk":"NestedSSS_AWS_2025!"},
        "GCP":{"port":9010,"bucket":"truenas-s3-02","ak":"minioadmin-gcp","sk":"NestedSSS_GCP_2025!"},
        "Azure":{"port":9020,"bucket":"truenas-s3-03","ak":"minioadmin-azure","sk":"NestedSSS_Azure_2025!"}}

def ss(sb,p=P):
    s=int.from_bytes(sb,'big')%p; a=secrets.randbelow(p)
    return [(i+1,(s+a*(i+1))%p) for i in range(3)]

def sr(sh,p=P):
    (x0,y0),(x1,y1)=sh
    t0=(y0*((-x1)%p)%p)*pow((x0-x1)%p,p-2,p)%p
    t1=(y1*((-x0)%p)%p)*pow((x1-x0)%p,p-2,p)%p
    return ((t0+t1)%p).to_bytes(32,'big')

def ps(r): return (r[0],int.from_bytes(r[1:],'big'))

def dk(mk,i):
    return HKDF(algorithm=hashes.SHA256(),length=32,salt=mk,
                info=str(i).encode(),backend=default_backend()).derive(mk)

def mc(n):
    c=CLOUDS[n]
    return boto3.client('s3',endpoint_url=f"http://{SERVER}:{c['port']}",
        aws_access_key_id=c['ak'],aws_secret_access_key=c['sk'],
        config=Config(signature_version='s3v4',retries={'max_attempts':10,'mode':'adaptive'}),
        region_name='us-east-1')

def put(cn,k,d): c=CLOUDS[cn]; mc(cn).put_object(Bucket=c['bucket'],Key=k,Body=bytes(d),ContentLength=len(d))
def get(cn,k): c=CLOUDS[cn]; return mc(cn).get_object(Bucket=c['bucket'],Key=k)['Body'].read()
def rm(cn,k): c=CLOUDS[cn];
def rm(cn,k):
    c=CLOUDS[cn]
    try: mc(cn).delete_object(Bucket=c['bucket'],Key=k)
    except: pass

def enc(d):
    ol=len(d)
    if ol%2: d=d+b'\x00'
    h=len(d)//2; s0=d[:h]; s1=d[h:]
    par=bytes(a^b for a,b in zip(s0,s1))
    hdr=ol.to_bytes(8,'big')+h.to_bytes(8,'big')
    return hdr+s0,hdr+s1,hdr+par

def dec(sa,sb,ia,ib):
    ol=int.from_bytes(sa[:8],'big'); pa=sa[16:]; pb=sb[16:]
    ids=frozenset([ia,ib])
    if ids==frozenset([0,1]): return (pa+pb)[:ol]
    elif ids==frozenset([0,2]):
        s0=pa if ia==0 else pb; p=pb if ia==0 else pa
        return (s0+bytes(a^b for a,b in zip(s0,p)))[:ol]
    elif ids==frozenset([1,2]):
        s1=pa if ia==1 else pb; p=pb if ia==1 else pa
        return (bytes(a^b for a,b in zip(s1,p))+s1)[:ol]
    raise ValueError(f"bad ids {ia},{ib}")

def upload(fid,data):
    n=9; sz=math.ceil(len(data)/n)
    pieces=[data[i*sz:(i+1)*sz] for i in range(n)]
    mk=secrets.token_bytes(32)
    pkeys=[dk(mk,i) for i in range(n)]
    nonces=[secrets.token_bytes(12) for _ in range(n)]
    aad=[f"{fid}:{i}".encode() for i in range(n)]
    ciphers=[AESGCM(pkeys[i]).encrypt(nonces[i],pieces[i],aad[i]) for i in range(n)]
    shds=[enc(c) for c in ciphers]
    shs=ss(mk); sb=0

    def upc(ci,cn):
        nonlocal sb
        nxt=((ci+1)%3)*3; start=ci*3
        for pi in range(n): put(cn,f"{fid}/s{ci}_p{pi}",shds[pi][ci]); sb+=len(shds[pi][ci])
        # primary keys (full rotation) — keys for next cloud's pieces
        for ki in range(nxt,nxt+3):
            kd=pkeys[ki]+nonces[ki]; put(cn,f"{fid}/kp{ki}",kd); sb+=len(kd)
        # backup keys — keys for own pieces (ci*3 to ci*3+2)
        for ki in range(start,start+3):
            kd=pkeys[ki]+nonces[ki]; put(cn,f"{fid}/kb{ki}",kd); sb+=len(kd)
        sd=bytes([shs[ci][0]])+shs[ci][1].to_bytes(32,'big')
        put(cn,f"{fid}/sh{ci}",sd); sb+=len(sd)

    with ThreadPoolExecutor(max_workers=3) as ex:
        for f in as_completed([ex.submit(upc,i,c) for i,c in enumerate(CL)]): f.result()
    return mk,pkeys,nonces,sb

def download(fid,offline=None):
    oi=CL.index(offline) if offline else -1
    avail=[(i,c) for i,c in enumerate(CL) if i!=oi]
    aids=[i for i,_ in avail]
    sd={}; shd={}

    def fc(ci,cn):
        for pi in range(9): shd[(ci,pi)]=get(cn,f"{fid}/s{ci}_p{pi}")
        sd[ci]=get(cn,f"{fid}/sh{ci}")

    with ThreadPoolExecutor(max_workers=len(avail)) as ex:
        for f in as_completed([ex.submit(fc,ci,c) for ci,c in avail]): f.result()

    # Fetch keys using primary→backup fallback
    kd={}
    def fk(pi):
        pci=(pi//3-1)%3   # primary key cloud
        bci=pi//3          # backup key cloud
        if pci!=oi:
            kd[pi]=get(CL[pci],f"{fid}/kp{pi}")
        elif bci!=oi:
            kd[pi]=get(CL[bci],f"{fid}/kb{pi}")
        else:
            raise RuntimeError(f"Cannot find key_{pi} — all sources offline")

    with ThreadPoolExecutor(max_workers=4) as ex:
        for f in as_completed([ex.submit(fk,pi) for pi in range(9)]): f.result()

    mk=sr([ps(sd[aids[0]]),ps(sd[aids[1]])])
    out=[]
    for pi in range(9):
        sa=shd[(aids[0],pi)]; sb2=shd[(aids[1],pi)]
        cipher=dec(sa,sb2,aids[0],aids[1])
        kn=kd[pi]
        plain=AESGCM(kn[:32]).decrypt(kn[32:44],cipher,f"{fid}:{pi}".encode())
        out.append(plain)
    return b"".join(out)

def cleanup(fid):
    for ci,cn in enumerate(CL):
        for pi in range(9): rm(cn,f"{fid}/s{ci}_p{pi}")
        nxt=((ci+1)%3)*3; start=ci*3
        for ki in range(nxt,nxt+3): rm(cn,f"{fid}/kp{ki}")
        for ki in range(start,start+3): rm(cn,f"{fid}/kb{ki}")
        rm(cn,f"{fid}/sh{ci}")

def run_iter(fid,fs,it):
    data=secrets.token_bytes(fs); md5=hashlib.md5(data).hexdigest()
    off=CL[it%3]
    t0=time.perf_counter(); mk,pk,nc,sb=upload(fid,data); upl=round((time.perf_counter()-t0)*1000,2)
    t0=time.perf_counter(); no=download(fid); ndl=round((time.perf_counter()-t0)*1000,2)
    in_n=(hashlib.md5(no).hexdigest()==md5)
    t0=time.perf_counter(); dg=download(fid,offline=off); ddl=round((time.perf_counter()-t0)*1000,2)
    in_d=(hashlib.md5(dg).hexdigest()==md5)
    cleanup(fid)
    rat=round(sb/fs,3)
    return {"upload_ms":upl,"normal_dl_ms":ndl,"degraded_dl_ms":ddl,
            "storage_bytes":sb,"file_size_bytes":fs,"storage_ratio":rat,
            "overhead_pct":round((rat-1)*100,1),
            "integrity_normal":in_n,"integrity_degraded":in_d,"offline_cloud":off}

results={}
print("T10 — Data Availability via Erasure Coding (NSS-EC)")
print(f"Files:{FILE_SIZES} | Iter:{ITERATIONS} | Total:{len(FILE_SIZES)*ITERATIONS}")
print("="*70)

for smb in FILE_SIZES:
    fs=smb*1024*1024; sk=f"{smb}mb"; results[sk]=[]
    print(f"\n### FILE SIZE: {smb} MB ###")
    print(f"  {'It':<5} {'UL':>8} {'Norm':>8} {'Deg':>8} {'Ratio':>7} N D Offline")
    for it in range(1,ITERATIONS+1):
        fid=f"t10_{smb}mb_it{it:03d}_{int(time.time())}"
        try:
            r=run_iter(fid,fs,it); r["iteration"]=it; r["file_size_mb"]=smb
            results[sk].append(r)
            print(f"  it{it:02d}  {r['upload_ms']:>8.0f} {r['normal_dl_ms']:>8.0f} "
                  f"{r['degraded_dl_ms']:>8.0f} {r['storage_ratio']:>7.2f}x "
                  f"{'✓' if r['integrity_normal'] else '✗'} "
                  f"{'✓' if r['integrity_degraded'] else '✗'} "
                  f"{r['offline_cloud']}")
        except Exception as e:
            print(f"  it{it:02d}  ERROR: {e}")
            results[sk].append({"iteration":it,"file_size_mb":smb,"error":str(e)})
    valid=[r for r in results[sk] if "integrity_normal" in r]
    if valid:
        print(f"  >> {smb}MB norm={sum(1 for r in valid if r['integrity_normal'])}/{len(valid)} "
              f"deg={sum(1 for r in valid if r['integrity_degraded'])}/{len(valid)} "
              f"ratio={statistics.median(r['storage_ratio'] for r in valid):.2f}x")
    with open(RESULT_FILE,"w") as f: json.dump(results,f,indent=2)

print(f"\nDone. Results: {RESULT_FILE}")
