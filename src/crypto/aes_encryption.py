"""
AES-256-GCM Encryption with HKDF-SHA256 per-shard key derivation
=================================================================
Production implementation for the NSS-EC pipeline.

What changed from the previous version
---------------------------------------
1. Removed the silent XOR fallback.
   The old code imported cryptography inside a try/except and silently fell
   back to XOR-with-key if the import failed.  XOR is not encryption; a
   caller receiving the same dict shape had no way to know the data was
   unprotected.  Now the import happens at module load time and fails hard
   if the library is missing.

2. HKDF-SHA256 per-shard key derivation.
   Each shard gets a unique 256-bit key derived from the master key using
   HKDF with info=b"shard-<idx>".  Encrypting all shards with the same
   master key would allow cross-shard birthday attacks on GCM nonces.

3. Nonce uniqueness.
   GCM is catastrophically broken on nonce reuse.  Each encrypt() call
   uses secrets.token_bytes(12) — 96 bits of OS CSPRNG — which gives
   negligible collision probability (2^-96) across any realistic number
   of encryptions.

4. Authenticated additional data (AAD).
   The shard index is passed as AAD so the GCM tag covers the index.
   Swapping two shards is detected on decryption.

Dependencies
------------
  pip install cryptography          # pyca/cryptography (Cloudflare/Mozilla/AWS)
"""

import secrets
from typing import Dict

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes as _hashes


# ---------------------------------------------------------------------------
# Key derivation
# ---------------------------------------------------------------------------

def derive_shard_key(master_key: bytes, shard_index: int) -> bytes:
    """
    Derive a unique 256-bit AES key for *shard_index* from *master_key*
    using HKDF-SHA256.

    Parameters
    ----------
    master_key : bytes
        32-byte master key (AES-256).
    shard_index : int
        Zero-based shard index [0, RS_N).

    Returns
    -------
    bytes
        32-byte derived key unique to this shard.
    """
    hkdf = HKDF(
        algorithm=_hashes.SHA256(),
        length=32,
        salt=None,
        info=f"shard-{shard_index}".encode(),
    )
    return hkdf.derive(master_key)


# ---------------------------------------------------------------------------
# Encrypt / decrypt a single shard
# ---------------------------------------------------------------------------

def encrypt_shard(master_key: bytes, shard_index: int, plaintext: bytes) -> bytes:
    """
    Encrypt *plaintext* with AES-256-GCM using a key derived from
    *master_key* and *shard_index*.

    Wire format: nonce (12 bytes) || ciphertext+tag (len(plaintext)+16 bytes)

    Parameters
    ----------
    master_key : bytes
        32-byte master key shared across all shards of one file.
    shard_index : int
        Index of this shard [0, RS_N); embedded in HKDF info and AAD.
    plaintext : bytes
        Raw shard bytes to encrypt.

    Returns
    -------
    bytes
        nonce || ciphertext+tag
    """
    key   = derive_shard_key(master_key, shard_index)
    nonce = secrets.token_bytes(12)
    aad   = shard_index.to_bytes(2, "big")   # shard index as AAD
    ct    = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce + ct


def decrypt_shard(master_key: bytes, shard_index: int, ciphertext: bytes) -> bytes:
    """
    Decrypt a shard produced by *encrypt_shard*.

    Raises
    ------
    cryptography.exceptions.InvalidTag
        If authentication fails (data tampered, wrong key, or wrong index).
    ValueError
        If the ciphertext is too short to contain a valid nonce.
    """
    if len(ciphertext) < 12 + 16:
        raise ValueError(
            f"ciphertext too short ({len(ciphertext)} bytes); "
            "expected at least nonce(12) + tag(16) = 28 bytes."
        )
    nonce = ciphertext[:12]
    ct    = ciphertext[12:]
    key   = derive_shard_key(master_key, shard_index)
    aad   = shard_index.to_bytes(2, "big")
    return AESGCM(key).decrypt(nonce, ct, aad)


# ---------------------------------------------------------------------------
# Legacy file-level API (kept for backward compatibility with src/core)
# ---------------------------------------------------------------------------

class AESEncryption:
    """
    File-chunked AES-256-GCM encryption.

    Kept for backward compatibility with nested_sss.py.
    New code should use encrypt_shard / decrypt_shard directly.
    """

    def __init__(self, chunk_size: int = 512 * 1024) -> None:
        self.chunk_size = chunk_size
        self.key_size   = 32

    @staticmethod
    def generate_key() -> bytes:
        """Return a fresh 32-byte cryptographically random key."""
        return secrets.token_bytes(32)

    def encrypt_file(self, filepath: str, key: bytes) -> Dict:
        """
        Encrypt a file in chunks.  Returns a dict with a 'chunks' list;
        each chunk has 'id', 'nonce' (hex), 'data' (hex), 'size'.

        Unlike the old implementation this method NEVER falls back to XOR.
        If the cryptography library is unavailable the ImportError propagates
        at module load time, not silently here.
        """
        chunks   = []
        chunk_id = 0
        with open(filepath, "rb") as f:
            while True:
                data = f.read(self.chunk_size)
                if not data:
                    break
                nonce      = secrets.token_bytes(12)
                aad        = chunk_id.to_bytes(4, "big")
                ciphertext = AESGCM(key).encrypt(nonce, data, aad)
                chunks.append({
                    "id":    chunk_id,
                    "nonce": nonce.hex(),
                    "data":  ciphertext.hex(),
                    "size":  len(data),
                })
                chunk_id += 1
        return {"chunks": chunks, "total": chunk_id}

    def decrypt_file(self, encrypted: Dict, key: bytes) -> bytes:
        """Reverse of encrypt_file.  Raises InvalidTag if any chunk is tampered."""
        out = bytearray()
        for chunk in encrypted["chunks"]:
            nonce = bytes.fromhex(chunk["nonce"])
            ct    = bytes.fromhex(chunk["data"])
            aad   = chunk["id"].to_bytes(4, "big")
            out  += AESGCM(key).decrypt(nonce, ct, aad)
        return bytes(out)


# ---------------------------------------------------------------------------
# Smoke test
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import os, tempfile

    master = secrets.token_bytes(32)

    # Shard encrypt/decrypt round-trip
    for idx in range(9):
        plain = os.urandom(1024)
        enc   = encrypt_shard(master, idx, plain)
        dec   = decrypt_shard(master, idx, enc)
        assert dec == plain, f"Shard {idx} round-trip failed"
    print("Shard encrypt/decrypt (all 9): PASS")

    # Cross-shard AAD check: decrypting shard 0's ciphertext as shard 1 must fail
    from cryptography.exceptions import InvalidTag
    plain = os.urandom(64)
    enc0  = encrypt_shard(master, 0, plain)
    try:
        decrypt_shard(master, 1, enc0)
        print("ERROR: cross-shard swap should have been rejected")
    except InvalidTag:
        print("Cross-shard AAD protection    : PASS")

    # File-level API
    test_file = tempfile.NamedTemporaryFile(delete=False)
    test_file.write(os.urandom(2 * 1024 * 1024))
    test_file.close()
    ae  = AESEncryption(chunk_size=512 * 1024)
    key = ae.generate_key()
    enc = ae.encrypt_file(test_file.name, key)
    dec = ae.decrypt_file(enc, key)
    with open(test_file.name, "rb") as f:
        assert dec == f.read()
    os.unlink(test_file.name)
    print(f"File encrypt/decrypt (2 MB, {enc['total']} chunks): PASS")
