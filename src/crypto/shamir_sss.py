"""
Shamir's Secret Sharing Scheme
Pure Python implementation using only standard library
"""
import secrets
import json
from typing import List, Tuple


class ShamirSSS:
    """Shamir's (k,n) threshold secret sharing"""
    
    PRIME = 2**256 - 189  # Large prime for 256-bit field
    
    def __init__(self, threshold: int, total_shares: int):
        self.k = threshold
        self.n = total_shares
        
    def split_secret(self, secret: bytes) -> List[Tuple[int, int]]:
        """Split secret into n shares"""
        secret_int = int.from_bytes(secret, 'big')
        
        # Create polynomial: f(x) = secret + a1*x + a2*x^2 + ...
        coeffs = [secret_int] + [secrets.randbelow(self.PRIME) 
                                  for _ in range(self.k - 1)]
        
        # Generate shares: (x, f(x))
        shares = []
        for x in range(1, self.n + 1):
            y = self._eval_poly(coeffs, x)
            shares.append((x, y))
        
        return shares
    
    def reconstruct_secret(self, shares: List[Tuple[int, int]], 
                          length: int = 32) -> bytes:
        """Reconstruct secret from k shares using Lagrange interpolation"""
        if len(shares) < self.k:
            raise ValueError(f"Need {self.k} shares, got {len(shares)}")
        
        shares = shares[:self.k]
        secret = 0
        
        # Lagrange interpolation at x=0
        for i, (xi, yi) in enumerate(shares):
            num = 1
            den = 1
            for j, (xj, _) in enumerate(shares):
                if i != j:
                    num = (num * (-xj)) % self.PRIME
                    den = (den * (xi - xj)) % self.PRIME
            
            # Modular inverse
            den_inv = pow(den, self.PRIME - 2, self.PRIME)
            coeff = (num * den_inv) % self.PRIME
            secret = (secret + yi * coeff) % self.PRIME
        
        return secret.to_bytes(length, 'big')
    
    def _eval_poly(self, coeffs: List[int], x: int) -> int:
        """Evaluate polynomial at x using Horner's method"""
        result = 0
        for c in reversed(coeffs):
            result = (result * x + c) % self.PRIME
        return result


if __name__ == "__main__":
    # Test
    sss = ShamirSSS(threshold=2, total_shares=3)
    key = secrets.token_bytes(32)
    print(f"Original key: {key.hex()}")
    
    shares = sss.split_secret(key)
    print(f"Generated {len(shares)} shares")
    
    reconstructed = sss.reconstruct_secret(shares[:2])
    print(f"Reconstructed: {reconstructed.hex()}")
    print(f"Match: {key == reconstructed}")
