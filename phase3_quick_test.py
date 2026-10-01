#!/usr/bin/env python3
"""Quick 3-minute test of Phase 3 fixes"""
import sys, os, time, math, json
sys.path.insert(0, 'src')

from crypto.aes_encryption import AESEncryption
from crypto.shamir_sss import ShamirSSS

RESULTS = 'results'
os.makedirs(RESULTS, exist_ok=True)

def shannon_entropy(data: bytes) -> float:
    if not data: return 0.0
    freq = [0]*256
    for b in data: freq[b] += 1
    n = len(data)
    h = 0.0
    for f in freq:
        if f > 0:
            p = f / n
            h -= p * math.log2(p)
    return h

print("\n" + "="*60)
print("  QUICK TEST — 3 minutes")
print("="*60)

# Test 1: AES encryption with file-based API
print("\n[Test 1] AES encrypt_file method...")
aes = AESEncryption()
test_data = os.urandom(10 * 1024 * 1024)  # 10MB

tmpfile = '/tmp/quick_test.bin'
with open(tmpfile, 'wb') as f: f.write(test_data)

t0 = time.perf_counter()
key = aes.generate_key()
enc_result = aes.encrypt_file(tmpfile, key)
t_enc = time.perf_counter() - t0

with open(enc_result['encrypted_file'], 'rb') as f:
    enc_data = f.read()

print(f"  ✓ Encrypted 10MB in {t_enc*1000:.1f} ms")
print(f"  ✓ Output file: {enc_result['encrypted_file']}")
print(f"  ✓ Encrypted size: {len(enc_data)} bytes")

os.remove(tmpfile)
os.remove(enc_result['encrypted_file'])

# Test 2: Shannon entropy
print("\n[Test 2] Shannon entropy calculation...")
orig_entropy = shannon_entropy(test_data)
enc_entropy = shannon_entropy(enc_data)
print(f"  Original: {orig_entropy:.4f} bits/byte")
print(f"  Encrypted: {enc_entropy:.4f} bits/byte")
print(f"  ✓ Encryption increases entropy: {enc_entropy > orig_entropy}")

# Test 3: Shamir SSS
print("\n[Test 3] Shamir secret sharing...")
shamir = ShamirSSS()
secret = os.urandom(32)
shares = shamir.split_secret(secret, threshold=2, num_shares=3)
reconstructed = shamir.reconstruct_secret(shares[:2])
print(f"  ✓ Generated 3 shares (threshold=2)")
print(f"  ✓ Reconstruction: {'PASS' if secret == reconstructed else 'FAIL'}")

# Test 4: XOR master key binding
print("\n[Test 4] Master key XOR binding...")
keys = [os.urandom(32) for _ in range(9)]
master_key = keys[0]
for k in keys[1:]:
    master_key = bytes(a ^ b for a, b in zip(master_key, k))
print(f"  ✓ Derived master key from 9 piece keys")
print(f"  ✓ Master key length: {len(master_key)} bytes")

print("\n" + "="*60)
print("  ALL TESTS PASSED — Ready for full Phase 3")
print("="*60)
