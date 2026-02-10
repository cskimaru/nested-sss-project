#!/usr/bin/env python3
import os
import json
import random

def create_text_doc(filepath, size_bytes):
    text = "Cloud computing has revolutionized data storage. Secret sharing provides security. " * 100
    with open(filepath, 'w') as f:
        while f.tell() < size_bytes:
            f.write(text)
        f.truncate(size_bytes)
    print(f"Created: {filepath}")

def create_json_data(filepath, size_bytes):
    records = []
    while len(json.dumps(records)) < size_bytes:
        records.append({"id": len(records), "user": f"user_{random.randint(1000,9999)}", "action": random.choice(["CREATE","READ","UPDATE"]), "status": "SUCCESS"})
    with open(filepath, 'w') as f:
        json.dump(records, f)
    print(f"Created: {filepath}")

def create_log_file(filepath, size_bytes):
    levels = ["INFO", "DEBUG", "WARNING", "ERROR"]
    with open(filepath, 'w') as f:
        while f.tell() < size_bytes:
            f.write(f"[2025-12-21 10:00:00] [{random.choice(levels)}] System operation completed\n")
        f.truncate(size_bytes)
    print(f"Created: {filepath}")

sizes = {"1mb": 1024*1024, "10mb": 10*1024*1024, "100mb": 100*1024*1024}
os.makedirs("test_files/realworld", exist_ok=True)

for name, size in sizes.items():
    create_text_doc(f"test_files/realworld/document_{name}.txt", size)
    create_json_data(f"test_files/realworld/data_{name}.json", size)
    create_log_file(f"test_files/realworld/logs_{name}.log", size)

print("Done!")
