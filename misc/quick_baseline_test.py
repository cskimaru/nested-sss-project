#!/usr/bin/env python3
"""Quick baseline - 5 iterations per size/mode for comparison"""
import sys, os, time, csv
sys.path.insert(0, 'src')
from core.nested_sss import NestedSecretSharing

nss = NestedSecretSharing()
sizes = [100, 200, 500, 1000]
modes = ['parallel', 'sequential']
iterations = 5

results = []
print("\n" + "="*60)
print("  QUICK BASELINE — 5 iterations per size/mode")
print("="*60)

for size_mb in sizes:
    for mode in modes:
        print(f"\n  {size_mb}MB | {mode.upper()} | {iterations} iterations")
        
        # Create test file
        testfile = f'/tmp/quick_test_{size_mb}mb.bin'
        with open(testfile, 'wb') as f:
            f.write(os.urandom(size_mb * 1024 * 1024))
        
        fname = os.path.basename(testfile)
        
        for i in range(iterations):
            # Upload
            t0 = time.perf_counter()
            nss.upload(testfile, mode=mode)
            up_sec = time.perf_counter() - t0
            up_mbps = size_mb / up_sec
            
            # Download
            dl_path = f'/tmp/dl_{size_mb}_{mode}_{i}.bin'
            t0 = time.perf_counter()
            nss.download(fname, dl_path, mode=mode)
            dn_sec = time.perf_counter() - t0
            dn_mbps = size_mb / dn_sec
            
            print(f"    iter {i+1}: up={up_mbps:.1f} MB/s  dn={dn_mbps:.1f} MB/s")
            
            results.append({
                'size_mb': size_mb,
                'mode': mode,
                'iteration': i+1,
                'upload_sec': round(up_sec, 4),
                'upload_mbps': round(up_mbps, 2),
                'download_sec': round(dn_sec, 4),
                'download_mbps': round(dn_mbps, 2),
            })
            
            os.remove(dl_path)
        
        # Cleanup MinIO
        for c_idx in range(3):
            try:
                from botocore.client import Config
                import boto3
                clouds = [
                    {'endpoint': 'http://133.16.241.50:9000', 'bucket': 'truenas-s3-01',
                     'key': 'minioadmin-aws', 'secret': 'NestedSSS_AWS_2025!'},
                    {'endpoint': 'http://133.16.241.50:9010', 'bucket': 'truenas-s3-02',
                     'key': 'minioadmin-gcp', 'secret': 'NestedSSS_GCP_2025!'},
                    {'endpoint': 'http://133.16.241.50:9020', 'bucket': 'truenas-s3-03',
                     'key': 'minioadmin-azure', 'secret': 'NestedSSS_Azure_2025!'},
                ]
                c = clouds[c_idx]
                cl = boto3.client('s3', endpoint_url=c['endpoint'],
                                 aws_access_key_id=c['key'],
                                 aws_secret_access_key=c['secret'],
                                 config=Config(signature_version='s3v4'))
                resp = cl.list_objects_v2(Bucket=c['bucket'])
                for obj in resp.get('Contents', []):
                    if fname in obj['Key']:
                        cl.delete_object(Bucket=c['bucket'], Key=obj['Key'])
            except: pass

# Stats
print("\n" + "="*60)
print("  SUMMARY")
print("="*60)
for size_mb in sizes:
    for mode in modes:
        subset = [r for r in results if r['size_mb']==size_mb and r['mode']==mode]
        up_vals = [r['upload_mbps'] for r in subset]
        dn_vals = [r['download_mbps'] for r in subset]
        up_mean = sum(up_vals)/len(up_vals)
        dn_mean = sum(dn_vals)/len(dn_vals)
        up_min = min(up_vals)
        up_max = max(up_vals)
        print(f"  {size_mb:4d}MB {mode:10s}: up={up_mean:5.1f} MB/s (min={up_min:.1f} max={up_max:.1f})  dn={dn_mean:5.1f} MB/s")

# Save CSV
csv_path = 'results/quick_baseline_5iter.csv'
with open(csv_path, 'w', newline='') as f:
    writer = csv.DictWriter(f, fieldnames=['size_mb','mode','iteration','upload_sec','upload_mbps','download_sec','download_mbps'])
    writer.writeheader()
    writer.writerows(results)

print(f"\n  ✓ Saved: {csv_path}")
