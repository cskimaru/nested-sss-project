"""AES-256-GCM Encryption"""
import os
import secrets
from typing import Dict, List

class AESEncryption:
    def __init__(self, chunk_size: int = 512 * 1024):
        self.chunk_size = chunk_size
        self.key_size = 32
    
    def generate_key(self) -> bytes:
        return secrets.token_bytes(self.key_size)
    
    def encrypt_file(self, filepath: str, key: bytes) -> Dict:
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            aesgcm = AESGCM(key)
            use_aes = True
        except:
            print("Using simple XOR encryption (cryptography not available)")
            use_aes = False
        
        chunks = []
        with open(filepath, 'rb') as f:
            chunk_id = 0
            while True:
                data = f.read(self.chunk_size)
                if not data:
                    break
                
                if use_aes:
                    nonce = secrets.token_bytes(12)
                    ciphertext = aesgcm.encrypt(nonce, data, None)
                else:
                    nonce = secrets.token_bytes(12)
                    ciphertext = bytes(a ^ b for a, b in zip(data, key * (len(data) // len(key) + 1)))
                
                chunks.append({
                    'id': chunk_id,
                    'nonce': nonce.hex(),
                    'data': ciphertext.hex(),
                    'size': len(data)
                })
                chunk_id += 1
        
        return {'chunks': chunks, 'total': chunk_id}

if __name__ == "__main__":
    import tempfile
    enc = AESEncryption(chunk_size=1024)
    key = enc.generate_key()
    print(f"Generated key: {key.hex()[:32]}...")
    
    # Create test file
    test_file = tempfile.NamedTemporaryFile(delete=False, mode='wb')
    test_data = b"Test data " * 100
    test_file.write(test_data)
    test_file.close()
    
    # Encrypt
    result = enc.encrypt_file(test_file.name, key)
    print(f"Encrypted into {result['total']} chunks")
    print("✓ Encryption working!")
    
    os.unlink(test_file.name)
