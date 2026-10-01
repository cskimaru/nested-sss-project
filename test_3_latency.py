#!/usr/bin/env python3
"""
NSS Test 3 — Performance Under Network Latency
===============================================
Latency: 0–1000ms in 100ms intervals | Parallel mode | 1000MB file
10 runs per latency level | 110 total runs | ~3 hours
"""

import sys, os, time, json, hashlib, secrets, statistics
sys.path.insert(0, 'src')

from pathlib import Path
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
import boto3
from botocore.client import Config

LATENCY_LEVELS_MS = [0,100,200,300,400,500,600,700,800,900,1000]
RUNS_PER_LEVEL    = 100
FILE_SIZES_MB     = [100,200,300,400,500,600,700,800,900,1000]
RESULTS_DIR       = Path("results_comprehensive/test_3_latency")
TMP_DIR           = Path("/tmp/nss_test3")

CLOUD_CONFIGS = [
    {"endpoint":"http://133.16.241.50:9000","bucket":"truenas-s3-01",
     "key":"minioadmin-aws",  "secret":"NestedSSS_AWS_2025!"},
    {"endpoint":"http://133.16.241.50:9010","bucket":"truenas-s3-02",
     "key":"minioadmin-gcp",  "secret":"NestedSSS_GCP_2025!"},
    {"endpoint":"http://133.16.241.50:9020","bucket":"truenas-s3-03",
     "key":"minioadmin-azure","secret":"NestedSSS_Azure_2025!"},
]

RESULTS_DIR.mkdir(parents=True, exist_ok=True)
TMP_DIR.mkdir(parents=True, exist_ok=True)

class LatencyS3Client:
    def __init__(self, config, latency_ms=0):
        self.client = boto3.client('s3',
            endpoint_url=config['endpoint'],
            aws_access_key_id=config['key'],
            aws_secret_access_key=config['secret'],
            config=Config(signature_version='s3v4',
                          connect_timeout=30, read_timeout=300),
            region_name='us-east-1')
        self.bucket    = config['bucket']
        self.latency_s = latency_ms / 1000.0

    def _delay(self):
        if self.latency_s > 0:
            time.sleep(self.latency_s)

    def put(self, key, data):
        self._delay()
        self.client.put_object(Bucket=self.bucket, Key=key, Body=data)

    def get(self, key):
        self._delay()
        return self.client.get_object(Bucket=self.bucket, Key=key)['Body'].read()

    def list_and_delete_prefix(self, prefix):
        paginator = self.client.get_paginator('list_objects_v2')
        for page in paginator.paginate(Bucket=self.bucket, Prefix=prefix):
            objects = page.get('Contents', [])
            if objects:
                self.client.delete_objects(
                    Bucket=self.bucket,
                    Delete={'Objects':[{'Key':o['Key']} for o in objects]})

def clean_all():
    total = 0
    for cfg in CLOUD_CONFIGS:
        c = LatencyS3Client(cfg, 0)
        paginator = c.client.get_paginator('list_objects_v2')
        for page in paginator.paginate(Bucket=c.bucket):
            objects = page.get('Contents',[])
            if objects:
                c.client.delete_objects(Bucket=c.bucket,
                    Delete={'Objects':[{'Key':o['Key']} for o in objects]})
                total += len(objects)
    return total

def clean_after_run(clients, fname):
    for c in clients:
        c.list_and_delete_prefix(fname)

def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()

def sha256_file(path):
    h = hashlib.sha256()
    with open(path,'rb') as f:
        for chunk in iter(lambda: f.read(8*1024*1024), b''):
            h.update(chunk)
    return h.hexdigest()

def clean_local(*paths):
    for p in paths:
        try:
            if p and Path(p).exists(): Path(p).unlink()
        except: pass

def fmt_time(s):
    h,m=int(s//3600),int((s%3600)//60)
    return f"{h}h {m:02d}m" if h else f"{m}m {int(s%60):02d}s"

def nss_upload(data, fname, clients):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from crypto.shamir_sss import ShamirSSS
    import numpy as np

    ps = len(data)//9
    pieces = [data[i*ps:(i+1)*ps] for i in range(8)]
    pieces.append(data[8*ps:])
    keys   = [secrets.token_bytes(32) for _ in range(9)]
    nonces = [secrets.token_bytes(12) for _ in range(9)]
    enc    = [nonces[i]+AESGCM(keys[i]).encrypt(nonces[i],pieces[i],None)
              for i in range(9)]

    mk = __import__('numpy').frombuffer(keys[0],dtype=__import__('numpy').uint8).copy()
    for k in keys[1:]:
        mk = __import__('numpy').bitwise_xor(mk,__import__('numpy').frombuffer(k,dtype=__import__('numpy').uint8))
    master_key = mk.tobytes()

    sss    = ShamirSSS(threshold=2, total_shares=3)
    shares = sss.split_secret(master_key)
    key_dist = {c: list(range(((c+1)%3)*3,((c+1)%3+1)*3)) for c in range(3)}

    def upload_cloud(cloud_id):
        c = clients[cloud_id]
        pids = list(range(cloud_id*3,(cloud_id+1)*3))
        for p in pids: c.put(f"{fname}.piece_{p}.bin", enc[p])
        meta = {"filename":fname,"file_size":len(data),"cloud_id":cloud_id,
                "piece_indices":pids,"key_indices":key_dist[cloud_id],
                "keys":{str(i):keys[i].hex() for i in key_dist[cloud_id]},
                "mk_share":{"x":shares[cloud_id][0],"y":str(shares[cloud_id][1])},
                "total_pieces":9,"threshold":2,"timestamp":datetime.now().isoformat()}
        c.put(f"{fname}.meta_{cloud_id}.json", json.dumps(meta,indent=2).encode())

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=3) as ex:
        list(ex.map(upload_cloud, range(3)))
    return time.perf_counter()-t0

def nss_download(fname, dst, clients):
    from crypto.shamir_sss import ShamirSSS
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    all_keys={}; mk_shares=[]; piece_loc={}
    for cid in range(3):
        raw = clients[cid].get(f"{fname}.meta_{cid}.json")
        if raw:
            meta = json.loads(raw.decode())
            for ki,kv in meta["keys"].items(): all_keys[int(ki)]=bytes.fromhex(kv)
            mk_shares.append((meta["mk_share"]["x"],int(meta["mk_share"]["y"])))
            for p in meta["piece_indices"]: piece_loc[p]=cid

    sss = ShamirSSS(threshold=2, total_shares=3)
    sss.reconstruct_secret(mk_shares[:2], length=32)

    def get_piece(args):
        pidx,cid=args
        return pidx, clients[cid].get(f"{fname}.piece_{pidx}.bin")

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=9) as ex:
        downloaded = dict(ex.map(get_piece, piece_loc.items()))
    dl_time = time.perf_counter()-t0

    decrypted={}
    for pidx,blob in downloaded.items():
        decrypted[pidx]=AESGCM(all_keys[pidx]).decrypt(blob[:12],blob[12:],None)
    recovered = b"".join(decrypted[i] for i in sorted(decrypted))
    with open(dst,'wb') as f: f.write(recovered)
    return dl_time

def run_single(data, orig_hash, latency_ms, run, clients, size_mb):
    fname = f"t3_lat{latency_ms}ms_r{run}.bin"
    src   = TMP_DIR/fname
    dst   = TMP_DIR/f"t3_lat{latency_ms}ms_r{run}_dl.bin"
    res   = {}
    try:
        with open(src,'wb') as f: f.write(data)
        up_t = nss_upload(data, fname, clients)
        res['upload_sec']  = up_t
        res['upload_mbps'] = round(size_mb/up_t,2)
        dl_t = nss_download(fname, str(dst), clients)
        res['download_sec']  = dl_t
        res['download_mbps'] = round(size_mb/dl_t,2)
        res['integrity'] = sha256_file(str(dst))==orig_hash if dst.exists() else False
        res['rtt_sec']   = round(up_t+dl_t,3)
        res['success']   = res['integrity']
    except Exception as e:
        print(f"      ERROR: {e}")
        return None
    finally:
        clean_local(str(src),str(dst))
        clean_after_run(clients, fname)
    return res

def main():
    t_start = time.time()
    print()
    print("="*72)
    print("  NSS TEST 3 — Performance Under Network Latency")
    print("  0–1000ms in 100ms intervals | 1000MB | 10 runs each")
    print("="*72)
    print(f"  Levels: {LATENCY_LEVELS_MS}")
    print(f"  Start:  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("="*72)

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    print("\n  Cleaning MinIO...")
    n = clean_all()
    print(f"  ✓ {n} objects removed. Ready.\n")

    all_results=[]
    total_runs=len(LATENCY_LEVELS_MS)*len(FILE_SIZES_MB)*RUNS_PER_LEVEL; run_count=0

    for latency_ms in LATENCY_LEVELS_MS:
        clients = [LatencyS3Client(c, latency_ms) for c in CLOUD_CONFIGS]
        for size_mb in FILE_SIZES_MB:
            print(f"\n{'━'*72}")
            print(f"  LATENCY: {latency_ms}ms | SIZE: {size_mb}MB")
            print(f"{'━'*72}")
            print(f"  {'R':>3} | {'Upload MB/s':>11} | {'Download MB/s':>13} | {'RTT s':>6} | INT")
            print(f"  {'-'*52}")

            for run in range(1, RUNS_PER_LEVEL+1):
                run_count += 1
                elapsed = time.time()-t_start
                eta = (elapsed/run_count)*(total_runs-run_count) if run_count>1 else 0

                data      = secrets.token_bytes(size_mb*1024*1024)
                orig_hash = sha256_bytes(data)

                r = run_single(data, orig_hash, latency_ms, run, clients, size_mb)
                del data

            if r is None:
                print(f"  {run:3d} | FAILED")
                continue

            print(f"  {run:3d} | {r['upload_mbps']:>10.1f}  | "
                  f"{r['download_mbps']:>12.1f}  | {r['rtt_sec']:>5.1f}  | "
                  f"{'✓' if r['integrity'] else '✗'}  ETA:{fmt_time(eta)}")

            record={'latency_ms':latency_ms,'size_mb':size_mb,'run':run,
                    'timestamp':datetime.now().isoformat(),**r}
            all_results.append(record)
            with open(RESULTS_DIR/"results.json",'w') as f:
                json.dump(all_results,f,indent=2)

    total_time = time.time()-t_start
    print()
    print("="*72)
    print("  TEST 3 COMPLETE")
    print("="*72)
    print(f"  Duration: {fmt_time(total_time)}")
    print()
    print(f"  {'Latency':>8} | {'Upload':>9} | {'Download':>10} | {'RTT':>6} | OK")
    print(f"  {'-'*50}")

    for lat in LATENCY_LEVELS_MS:
        recs = [r for r in all_results if r['latency_ms']==lat]
        if not recs: continue
        up  = statistics.mean([r['upload_mbps']   for r in recs])
        dn  = statistics.mean([r['download_mbps'] for r in recs])
        rtt = statistics.mean([r['rtt_sec']        for r in recs])
        ok  = sum(1 for r in recs if r['integrity'])
        print(f"  {lat:>6}ms | {up:>8.1f}  | {dn:>9.1f}  | {rtt:>5.1f}  | {ok}/{len(recs)}")

    r0   = [r for r in all_results if r['latency_ms']==0]
    r1k  = [r for r in all_results if r['latency_ms']==1000]
    all_ok = sum(1 for r in all_results if r.get('integrity'))
    print(f"\n  PAPER FINDINGS:")
    if r0 and r1k:
        u0=statistics.mean([r['upload_mbps'] for r in r0])
        u1=statistics.mean([r['upload_mbps'] for r in r1k])
        d0=statistics.mean([r['download_mbps'] for r in r0])
        d1=statistics.mean([r['download_mbps'] for r in r1k])
        print(f"    Upload:   0ms={u0:.1f} MB/s → 1000ms={u1:.1f} MB/s ({((u0-u1)/u0*100):.1f}% drop)")
        print(f"    Download: 0ms={d0:.1f} MB/s → 1000ms={d1:.1f} MB/s ({((d0-d1)/d0*100):.1f}% drop)")
    print(f"    Integrity: {all_ok}/{len(all_results)} PASSED")
    print(f"\n  Graph: X=latency_ms Y=upload_mbps/download_mbps")
    print(f"  File:  {RESULTS_DIR}/results.json")
    print("="*72)

if __name__=="__main__":
    main()
