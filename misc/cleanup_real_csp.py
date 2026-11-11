"""
Deletes ALL objects from all 3 real CSP buckets (Wasabi, B2, R2).
Run this before starting a fresh T10 experiment.
"""
import os, sys, boto3
sys.path.insert(0, os.path.expanduser("~"))
from real_csp_config import CLOUDS as CSP_CONFIG
from botocore.config import Config

for name, c in CSP_CONFIG.items():
    client = boto3.client(
        's3',
        endpoint_url=c['endpoint'],
        aws_access_key_id=c['ak'],
        aws_secret_access_key=c['sk'],
        config=Config(signature_version='s3v4'),
        region_name=c.get('region', 'auto'),
    )
    paginator = client.get_paginator('list_objects_v2')
    deleted = 0
    for page in paginator.paginate(Bucket=c['bucket']):
        for obj in page.get('Contents', []):
            client.delete_object(Bucket=c['bucket'], Key=obj['Key'])
            deleted += 1
    print(f"{name}: deleted {deleted} objects")

print("Done — all buckets clean.")
