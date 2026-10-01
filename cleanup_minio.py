#!/usr/bin/env python3
"""
Clean all MinIO buckets - delete all test objects
"""
from minio import Minio

# Load all 3 cloud configs
configs = []
for i in range(3):
    config = {}
    with open(f'config/cloud_{i}.conf') as f:
        for line in f:
            if '=' in line:
                k, v = line.strip().split('=', 1)
                config[k] = v
    configs.append(config)

# Create MinIO clients
clients = [
    Minio(cfg['endpoint'], access_key=cfg['access_key'], 
          secret_key=cfg['secret_key'], secure=False)
    for cfg in configs
]

print("="*70)
print("CLEANING ALL MinIO BUCKETS")
print("="*70)

total_deleted = 0

for i, (client, cfg) in enumerate(zip(clients, configs)):
    print(f"\nCloud {i} ({cfg['endpoint']}, bucket: {cfg['bucket']}):")
    
    try:
        # List all objects
        objects = list(client.list_objects(cfg['bucket'], recursive=True))
        
        if not objects:
            print("  ✓ Already empty")
            continue
            
        print(f"  Found {len(objects)} objects")
        
        # Delete all objects
        deleted = 0
        for obj in objects:
            try:
                client.remove_object(cfg['bucket'], obj.object_name)
                deleted += 1
                if deleted % 10 == 0:
                    print(f"  Deleted {deleted}/{len(objects)}...")
            except Exception as e:
                print(f"  ⚠ Failed to delete {obj.object_name}: {e}")
        
        print(f"  ✓ Deleted {deleted} objects")
        total_deleted += deleted
        
    except Exception as e:
        print(f"  ✗ Error accessing bucket: {e}")

print("="*70)
print(f"CLEANUP COMPLETE: {total_deleted} total objects deleted")
print("="*70)
