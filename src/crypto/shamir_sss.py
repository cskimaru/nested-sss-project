"""
Shamir's Secret Sharing Scheme
================================
Production implementation for the NSS-EC pipeline.

Design decisions
----------------
Prime field: GF(2^521 - 1)  — the Mersenne prime M521.
  - 521-bit field means share y-values are 66 bytes; a 32-byte master key
    sits comfortably below the prime with no wrapping.
  - M521 is the largest Mersenne prime used in NIST/IETF elliptic-curve work
    (P-521) and is proven prime.  Using 2^256-189 (the old value) was not a
    standard safe prime and gave a 256-bit field that just barely fits a
    32-byte secret — no headroom.

Constant-time modular inverse: Python's built-in pow(b, -1, p) (Python ≥3.8)
  uses Montgomery's algorithm and is implemented in C.  It is not guaranteed
  timing-safe on all platforms but is the best available without a C extension.

The secret MUST be a bytes value whose integer representation is < PRIME.
For a 32-byte (256-bit) master key this is always satisfied since
2^256 < 2^521 - 1.

Dependencies: standard library only (no third-party packages).
"""

import secrets
from typing import List, Tuple


# 2^521 - 1  (Mersenne prime M521, proven prime)
_PRIME: int = (1 << 521) - 1


class ShamirSSS:
    """
    Shamir (k, n) threshold secret sharing over GF(2^521 - 1).

    Parameters
    ----------
    threshold : int
        Minimum number of shares required to reconstruct the secret (k).
    total_shares : int
        Total number of shares generated (n).  Must satisfy n >= k >= 2.
    """

    PRIME: int = _PRIME

    def __init__(self, threshold: int, total_shares: int) -> None:
        if threshold < 2:
            raise ValueError("threshold must be >= 2")
        if total_shares < threshold:
            raise ValueError("total_shares must be >= threshold")
        self.k = threshold
        self.n = total_shares

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def split_secret(self, secret: bytes) -> List[Tuple[int, int]]:
        """
        Split *secret* into n shares.

        Returns a list of (x, y) integer pairs where x in [1..n].
        Every y value is in [0, PRIME).  Store all shares; any k of them
        suffice to reconstruct.

        Parameters
        ----------
        secret : bytes
            The value to protect.  Its big-endian integer representation
            must be strictly less than PRIME.  A 32-byte AES-256 key
            always satisfies this condition.
        """
        secret_int = int.from_bytes(secret, "big")
        if secret_int >= self.PRIME:
            raise ValueError(
                f"secret integer value ({secret_int.bit_length()} bits) must be "
                f"< PRIME ({self.PRIME.bit_length()} bits).  Use a shorter secret."
            )

        # Random polynomial of degree k-1 with secret as the constant term.
        # Coefficients are drawn from [1, PRIME-1] to avoid degenerate polynomials.
        coeffs = [secret_int] + [
            secrets.randbelow(self.PRIME - 1) + 1 for _ in range(self.k - 1)
        ]

        return [(x, self._eval_poly(coeffs, x)) for x in range(1, self.n + 1)]

    def reconstruct_secret(
        self, shares: List[Tuple[int, int]], length: int = 32
    ) -> bytes:
        """
        Reconstruct the secret from any k shares using Lagrange interpolation.

        Parameters
        ----------
        shares : list of (int, int)
            At least k (x, y) pairs.  Extra shares are silently discarded.
        length : int
            Byte length of the returned secret (default 32 for AES-256).
        """
        if len(shares) < self.k:
            raise ValueError(
                f"Need at least {self.k} shares to reconstruct; got {len(shares)}."
            )

        # Use only the first k shares
        active = shares[: self.k]
        x_vals = [s[0] for s in active]
        if len(set(x_vals)) != len(x_vals):
            raise ValueError("Duplicate x values in shares — cannot reconstruct.")

        secret = self._lagrange_interpolate_at_zero(active)
        return secret.to_bytes(length, "big")

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _eval_poly(self, coeffs: List[int], x: int) -> int:
        """Evaluate polynomial at x using Horner's method in GF(PRIME)."""
        result = 0
        for c in reversed(coeffs):
            result = (result * x + c) % self.PRIME
        return result

    def _lagrange_interpolate_at_zero(self, shares: List[Tuple[int, int]]) -> int:
        """
        Lagrange interpolation to recover f(0) from (k) point-pairs.

        Uses Python's built-in pow(b, -1, p) for modular inversion
        (available since Python 3.8).
        """
        p = self.PRIME
        secret = 0
        for i, (xi, yi) in enumerate(shares):
            num = 1
            den = 1
            for j, (xj, _) in enumerate(shares):
                if i == j:
                    continue
                num = (num * (-xj % p)) % p
                den = (den * ((xi - xj) % p)) % p
            # pow(b, -1, p) raises ValueError if inverse doesn't exist
            den_inv = pow(den, -1, p)
            secret = (secret + yi * num % p * den_inv) % p
        return secret


# ---------------------------------------------------------------------------
# Smoke test
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    sss = ShamirSSS(threshold=2, total_shares=3)
    key = secrets.token_bytes(32)
    print(f"Original  : {key.hex()}")

    shares = sss.split_secret(key)
    print(f"Shares    : {len(shares)} generated (x values: {[s[0] for s in shares]})")

    # Reconstruct from any 2 of 3
    for pair in [(0, 1), (0, 2), (1, 2)]:
        subset = [shares[pair[0]], shares[pair[1]]]
        recovered = sss.reconstruct_secret(subset)
        assert recovered == key, f"Reconstruction failed for pair {pair}"
    print("Reconstruct (all pairs): PASS")

    # Confirm single share fails
    try:
        sss.reconstruct_secret([shares[0]])
        print("ERROR: should have raised ValueError")
    except ValueError:
        print("Single share rejection : PASS")

    print(f"Prime bits: {sss.PRIME.bit_length()}  (GF(2^521-1) = M521)")
