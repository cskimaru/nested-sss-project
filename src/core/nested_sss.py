#!/usr/bin/env python3
"""
Nested Secret Sharing System for Secure Multi-Cloud Data Storage
================================================================
Implements a hybrid cryptographic architecture combining:

  Layer 1 - Computational Security:
      AES-256-GCM authenticated encryption applied independently to
      each of the 9 data pieces, each using a unique 256-bit key.

  Layer 2 - Information-Theoretic Security:
      Shamir's (2,3) threshold secret sharing applied to the Master Key.
      With fewer than 2 shares, an adversary gains zero information
      about the Master Key, regardless of computational resources.

  Master Key Derivation:
      MK = K0 XOR K1 XOR K2 XOR ... XOR K8
      (bitwise XOR of all 9 piece keys, binding both layers together)

  Key-Data Separation (Cross-Distribution):
      No cloud stores keys for its own data pieces.
      Cloud c holds encrypted pieces {c*3, c*3+1, c*3+2} but stores
      keys only for pieces belonging to OTHER clouds, ensuring that
      total compromise of any single cloud cannot decrypt that cloud's data.

Infrastructure:
      Three MinIO instances on TrueNAS (133.16.241.50) simulating
      AWS S3 (:9000), GCP GCS (:9010), and Azure Blob (:9020).

Author : [Author]
Project: SNPD 2026 - Okayama, Japan
"""

import os
import sys
import json
import time
import random
import hashlib
import logging
import secrets
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from concurrent.futures import ThreadPoolExecutor, as_completed

import numpy as np
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes as _hashes
import yaml

sys.path.insert(0, str(Path(__file__).parent.parent))
from crypto.shamir_sss import ShamirSSS
from storage.s3_client_optimized import OptimizedS3Client as S3Client


# ---------------------------------------------------------------------------
# System Parameters
# ---------------------------------------------------------------------------
NUM_CLOUDS       = 3      # Simulated cloud providers
PIECES_PER_CLOUD = 3      # Pieces distributed per cloud
TOTAL_PIECES     = NUM_CLOUDS * PIECES_PER_CLOUD   # 9
THRESHOLD        = 2      # Shamir reconstruction threshold (k of n)
KEY_BYTES        = 32     # AES-256: 256-bit keys
NONCE_BYTES      = 12     # GCM standard nonce length


# ---------------------------------------------------------------------------
# AES-256-GCM  -  Computational Security Layer
# ---------------------------------------------------------------------------
class AESLayer:
    """
    Authenticated encryption using AES-256-GCM.

    Provides both confidentiality and integrity for each data piece.
    The GCM authentication tag ensures any bit-level tampering is
    detected and raises an InvalidTag exception on decryption.
    """

    @staticmethod
    def generate_key() -> bytes:
        """Return a cryptographically random 256-bit key."""
        return secrets.token_bytes(KEY_BYTES)

    @staticmethod
    def encrypt(plaintext: bytes, key: bytes) -> bytes:
        """
        Encrypt plaintext with AES-256-GCM.
        Output format: nonce (12 B) || ciphertext || GCM tag (16 B)
        """
        nonce = secrets.token_bytes(NONCE_BYTES)
        return nonce + AESGCM(key).encrypt(nonce, plaintext, None)

    @staticmethod
    def decrypt(blob: bytes, key: bytes) -> bytes:
        """
        Decrypt an AES-256-GCM blob.
        Raises InvalidTag if ciphertext or key have been altered,
        providing integrity verification.
        """
        return AESGCM(key).decrypt(blob[:NONCE_BYTES], blob[NONCE_BYTES:], None)


# ---------------------------------------------------------------------------
# Nested Secret Sharing System
# ---------------------------------------------------------------------------
class NestedSecretSharing:
    """
    Hybrid multi-cloud secret sharing system.

    Upload pipeline
    ---------------
    1. Split   : Divide file into TOTAL_PIECES equal binary pieces.
    2. Encrypt : AES-256-GCM each piece with its own unique key Ki.
    3. MK      : Derive Master Key via HKDF-SHA256(K0 || K1 || ... || K8).
    4. SSS     : Apply Shamir(2,3) to MK producing three shares.
    5. Dist    : Cross-distribute keys so cloud c never holds keys
                 for its own pieces.
    6. Store   : Upload encrypted pieces + cross-keys + SSS share
                 to each respective cloud.

    Download pipeline
    -----------------
    1. Fetch   : Retrieve metadata from all available clouds.
    2. SSS     : Reconstruct MK from any 2 of 3 shares.
    3. Verify  : Recompute HKDF(all recovered Ki) and compare to Shamir MK.
    4. Pull    : Download encrypted pieces from each cloud.
    5. Decrypt : AES-256-GCM decrypt each piece with its key.
    6. Join    : Concatenate pieces in index order to recover file.
    """

    def __init__(self, config_path: str = "config"):
        self.config_path = Path(config_path)
        self.sss    = ShamirSSS(threshold=THRESHOLD, total_shares=NUM_CLOUDS)
        self.clouds = self._load_clouds()
        self.log    = self._init_logger()
        self.log.info(
            f"NestedSecretSharing initialised | "
            f"clouds={NUM_CLOUDS} pieces={TOTAL_PIECES} "
            f"threshold={THRESHOLD}-of-{NUM_CLOUDS}"
        )

    # ------------------------------------------------------------------
    # Initialisation helpers
    # ------------------------------------------------------------------

    def _load_clouds(self) -> List[S3Client]:
        with open(self.config_path / "csp_endpoints.yaml") as f:
            cfg = yaml.safe_load(f)
        return [
            S3Client(ep["endpoint_url"], ep["access_key"],
                     ep["secret_key"],   ep["bucket"])
            for ep in cfg["endpoints"]
        ]

    def _init_logger(self) -> logging.Logger:
        Path("logs").mkdir(exist_ok=True)
        stamp    = datetime.now().strftime("%Y%m%d_%H%M%S")
        log_file = f"logs/nss_{stamp}.log"
        logger   = logging.getLogger(f"NSS_{stamp}")
        logger.setLevel(logging.INFO)
        fmt = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
        logger.addHandler(logging.FileHandler(log_file))
        logger.addHandler(logging.StreamHandler())
        for h in logger.handlers:
            h.setFormatter(fmt)
        return logger

    # ------------------------------------------------------------------
    # Core cryptographic helpers
    # ------------------------------------------------------------------

    def _split_data(self, data: bytes) -> List[bytes]:
        """
        Partition data into TOTAL_PIECES contiguous binary segments.
        The final piece absorbs any remainder from integer division.
        """
        piece_size = len(data) // TOTAL_PIECES
        return [
            data[i * piece_size:] if i == TOTAL_PIECES - 1
            else data[i * piece_size:(i + 1) * piece_size]
            for i in range(TOTAL_PIECES)
        ]

    def _derive_master_key(self, keys: List[bytes]) -> bytes:
        """
        Derive Master Key from all piece keys using HKDF-SHA256.

        Design
        ------
        Input keying material (IKM) is the concatenation of K0 || K1 || ... || K8
        in index order.  HKDF-SHA256 extracts a uniformly random 256-bit output
        from this IKM:

            MK = HKDF-SHA256(IKM = K0 || K1 || ... || K8,
                             info = b"nss-master-key",
                             length = 32)

        Why not XOR?
        ------------
        XOR of independent uniform random keys is itself uniform, so there is no
        statistical weakness.  However:
          - HKDF is the IETF/NIST-recommended key derivation function (RFC 5869).
          - HKDF provides domain separation via the info field, preventing MK from
            being confused with any other derived value.
          - HKDF is composable: if any Ki is ever reused (e.g. in a re-keying
            scenario), XOR allows cancellation (Ki XOR Ki = 0) which can leak
            information about the residual XOR.  HKDF does not have this property.
          - Reviewers and auditors recognise HKDF; custom XOR derivation requires
            additional justification.

        Backward compatibility note: MK values computed by this method differ
        from the old XOR-based values.  Any data encrypted with the old scheme
        must be re-uploaded after upgrading.
        """
        ikm = b"".join(keys)
        hkdf = HKDF(
            algorithm=_hashes.SHA256(),
            length=KEY_BYTES,
            salt=None,
            info=b"nss-master-key",
        )
        return hkdf.derive(ikm)

    def _cross_distribute_keys(self, keys: List[bytes]) -> Dict[int, List[int]]:
        """
        Cross-distribute piece keys using a deterministic rotation scheme.
        Cloud c stores keys for Cloud (c+1) % NUM_CLOUDS pieces.

        Distribution:
          Cloud 0 (AWS)   -> stores keys for pieces [3,4,5]  (Cloud 1 / GCP)
          Cloud 1 (GCP)   -> stores keys for pieces [6,7,8]  (Cloud 2 / Azure)
          Cloud 2 (Azure) -> stores keys for pieces [0,1,2]  (Cloud 0 / AWS)

        Guarantees:
          - All 9 keys stored exactly once across the three clouds.
          - No cloud holds keys for its own data pieces.
          - Deterministic and independently verifiable by reviewers.
        """
        distribution: Dict[int, List[int]] = {}
        for cloud in range(NUM_CLOUDS):
            next_cloud = (cloud + 1) % NUM_CLOUDS
            distribution[cloud] = list(range(
                next_cloud * PIECES_PER_CLOUD,
                (next_cloud + 1) * PIECES_PER_CLOUD
            ))
        return distribution

    def _verify_master_key(self, keys: Dict[int, bytes],
                            reconstructed_mk: bytes) -> bool:
        """
        Recompute Master Key from recovered piece keys and compare to the
        Shamir-reconstructed value.  Confirms end-to-end cryptographic
        binding between the computational and information-theoretic layers.
        """
        if len(keys) < TOTAL_PIECES:
            return False
        ordered  = [keys[i] for i in range(TOTAL_PIECES)]
        computed = self._derive_master_key(ordered)
        return computed == reconstructed_mk

    # ------------------------------------------------------------------
    # Upload
    # ------------------------------------------------------------------

    def upload(self, filepath: str, mode: str = "parallel") -> Dict:
        """
        Upload a file using the Nested Secret Sharing scheme.

        Parameters
        ----------
        filepath : str
            Path to the source file.
        mode : str
            "parallel"   - all cloud I/O executed concurrently.
            "sequential" - cloud operations processed one at a time.

        Returns
        -------
        metrics : dict
            filename, file_size_bytes, mode, success,
            throughput_mbps, total_time_sec, timings (per step).
        """
        t_start = time.perf_counter()

        with open(filepath, "rb") as f:
            data = f.read()

        filename  = Path(filepath).name
        file_size = len(data)
        self.log.info(
            f"UPLOAD START | {filename} | "
            f"{file_size/1024/1024:.3f} MB | mode={mode}"
        )

        # Step 1 - Split data into 9 pieces
        t0      = time.perf_counter()
        pieces  = self._split_data(data)
        t_split = time.perf_counter() - t0

        # Step 2 - Generate 9 unique AES-256 keys and encrypt each piece
        #          COMPUTATIONAL SECURITY LAYER
        t0        = time.perf_counter()
        keys      = [AESLayer.generate_key() for _ in range(TOTAL_PIECES)]
        encrypted = [AESLayer.encrypt(pieces[i], keys[i])
                     for i in range(TOTAL_PIECES)]
        t_encrypt = time.perf_counter() - t0

        # Step 3 - Derive Master Key and apply Shamir SSS
        #          INFORMATION-THEORETIC SECURITY LAYER
        #          MK = K0 XOR K1 XOR ... XOR K8
        #          Shamir(2,3) splits MK into 3 shares, one per cloud
        t0         = time.perf_counter()
        master_key = self._derive_master_key(keys)
        mk_shares  = self.sss.split_secret(master_key)
        t_sss      = time.perf_counter() - t0

        # Step 4 - Cross-distribute keys
        #          No cloud receives keys for its own pieces
        key_dist = self._cross_distribute_keys(keys)

        # Step 5 - Upload encrypted pieces and metadata to each cloud
        def _upload_cloud(cloud_id: int) -> Dict:
            piece_indices = list(range(
                cloud_id * PIECES_PER_CLOUD,
                (cloud_id + 1) * PIECES_PER_CLOUD
            ))
            for p in piece_indices:
                if not self.clouds[cloud_id].put_object(
                        f"{filename}.piece_{p}.bin", encrypted[p]):
                    return {"cloud": cloud_id, "success": False}

            meta = {
                "filename":      filename,
                "file_size":     file_size,
                "cloud_id":      cloud_id,
                "piece_indices": piece_indices,
                "key_indices":   key_dist[cloud_id],
                "keys":          {str(i): keys[i].hex()
                                  for i in key_dist[cloud_id]},
                "mk_share":      {
                    "x": mk_shares[cloud_id][0],
                    "y": str(mk_shares[cloud_id][1])
                },
                "total_pieces":  TOTAL_PIECES,
                "threshold":     THRESHOLD,
                "timestamp":     datetime.now().isoformat(),
            }
            ok = self.clouds[cloud_id].put_object(
                f"{filename}.meta_{cloud_id}.json",
                json.dumps(meta, indent=2).encode()
            )
            return {"cloud": cloud_id, "success": ok}

        t0 = time.perf_counter()
        if mode == "parallel":
            with ThreadPoolExecutor(max_workers=NUM_CLOUDS) as ex:
                cloud_results = list(ex.map(_upload_cloud, range(NUM_CLOUDS)))
        else:
            cloud_results = [_upload_cloud(c) for c in range(NUM_CLOUDS)]
        t_upload = time.perf_counter() - t0

        total_time = time.perf_counter() - t_start
        throughput = (file_size / 1024 / 1024) / total_time

        metrics = {
            "filename":         filename,
            "file_size_bytes":  file_size,
            "mode":             mode,
            "success":          all(r["success"] for r in cloud_results),
            "throughput_mbps":  round(throughput, 4),
            "total_time_sec":   round(total_time, 4),
            "timings": {
                "split_sec":    round(t_split,   6),
                "encrypt_sec":  round(t_encrypt, 6),
                "sss_sec":      round(t_sss,     6),
                "upload_sec":   round(t_upload,  4),
            },
        }
        self.log.info(
            f"UPLOAD COMPLETE | {filename} | "
            f"{throughput:.2f} MB/s | {total_time:.4f}s | "
            f"success={metrics['success']}"
        )
        return metrics

    # ------------------------------------------------------------------
    # Download
    # ------------------------------------------------------------------

    def download(self, filename: str, output_path: str = None,
                 mode: str = "parallel") -> Dict:
        """
        Recover a file from the distributed cloud storage.

        Parameters
        ----------
        filename    : str   Original filename used as object-key prefix.
        output_path : str   Destination path for the recovered file.
        mode        : str   "parallel" or "sequential".

        Returns
        -------
        metrics : dict
            filename, file_size_bytes, mode, success,
            throughput_mbps, total_time_sec, timings,
            integrity_verified.
        """
        t_start = time.perf_counter()
        self.log.info(f"DOWNLOAD START | {filename} | mode={mode}")

        # Step 1 - Fetch metadata from all clouds
        t0              = time.perf_counter()
        all_keys:       Dict[int, bytes] = {}
        mk_shares:      List[Tuple]      = []
        piece_location: Dict[int, int]   = {}
        file_size = 0

        for cloud_id in range(NUM_CLOUDS):
            raw = self.clouds[cloud_id].get_object(
                f"{filename}.meta_{cloud_id}.json"
            )
            if raw:
                meta      = json.loads(raw.decode())
                file_size = meta["file_size"]
                for ki, kv in meta["keys"].items():
                    all_keys[int(ki)] = bytes.fromhex(kv)
                mk_shares.append((
                    meta["mk_share"]["x"],
                    int(meta["mk_share"]["y"])
                ))
                for p in meta["piece_indices"]:
                    piece_location[p] = cloud_id
        t_meta = time.perf_counter() - t0

        if len(mk_shares) < THRESHOLD:
            raise RuntimeError(
                f"Insufficient clouds: need {THRESHOLD}, "
                f"retrieved {len(mk_shares)}"
            )

        # Step 2 - Reconstruct Master Key via Shamir SSS
        #          INFORMATION-THEORETIC LAYER VERIFICATION
        t0         = time.perf_counter()
        master_key = self.sss.reconstruct_secret(
            mk_shares[:THRESHOLD], length=KEY_BYTES
        )
        t_sss      = time.perf_counter() - t0

        # Step 3 - Download encrypted pieces
        def _get_piece(args) -> Tuple[int, Optional[bytes]]:
            piece_idx, cloud_id = args
            return piece_idx, self.clouds[cloud_id].get_object(
                f"{filename}.piece_{piece_idx}.bin"
            )

        t0 = time.perf_counter()
        if mode == "parallel":
            with ThreadPoolExecutor(max_workers=TOTAL_PIECES) as ex:
                downloaded = dict(ex.map(_get_piece, piece_location.items()))
        else:
            downloaded = {
                p: self.clouds[c].get_object(f"{filename}.piece_{p}.bin")
                for p, c in piece_location.items()
            }
        t_download = time.perf_counter() - t0

        # Step 4 - Decrypt each piece
        #          COMPUTATIONAL SECURITY LAYER
        t0 = time.perf_counter()
        decrypted: Dict[int, bytes] = {}
        for piece_idx, blob in downloaded.items():
            if blob is None:
                raise RuntimeError(f"Piece {piece_idx} could not be retrieved")
            if piece_idx not in all_keys:
                raise RuntimeError(f"Key for piece {piece_idx} not found")
            decrypted[piece_idx] = AESLayer.decrypt(blob, all_keys[piece_idx])
        t_decrypt = time.perf_counter() - t0

        # Step 5 - Reassemble pieces in index order and save
        recovered = b"".join(decrypted[i] for i in sorted(decrypted))

        if output_path is None:
            output_path = f"recovered_{filename}"
        with open(output_path, "wb") as f:
            f.write(recovered)

        # Step 6 - Verify Master Key binding (cryptographic end-to-end check)
        integrity = self._verify_master_key(all_keys, master_key)

        total_time = time.perf_counter() - t_start
        throughput = (len(recovered) / 1024 / 1024) / total_time

        metrics = {
            "filename":           filename,
            "file_size_bytes":    len(recovered),
            "mode":               mode,
            "success":            True,
            "integrity_verified": integrity,
            "throughput_mbps":    round(throughput, 4),
            "total_time_sec":     round(total_time, 4),
            "timings": {
                "metadata_sec": round(t_meta,     6),
                "sss_sec":      round(t_sss,      6),
                "download_sec": round(t_download, 4),
                "decrypt_sec":  round(t_decrypt,  6),
            },
        }
        self.log.info(
            f"DOWNLOAD COMPLETE | {filename} | "
            f"{throughput:.2f} MB/s | {total_time:.4f}s | "
            f"integrity={integrity}"
        )
        return metrics

    # ------------------------------------------------------------------
    # Convenience: full round-trip with SHA-256 verification
    # ------------------------------------------------------------------

    def verify_roundtrip(self, filepath: str, mode: str = "parallel") -> Dict:
        """
        Upload a file, download it, and verify byte-for-byte integrity
        using SHA-256. Returns combined upload and download metrics.
        """
        with open(filepath, "rb") as f:
            original_hash = hashlib.sha256(f.read()).hexdigest()

        filename    = Path(filepath).name
        output_path = f"/tmp/verify_{filename}"

        up = self.upload(filepath, mode=mode)
        dn = self.download(filename, output_path, mode=mode)

        with open(output_path, "rb") as f:
            recovered_hash = hashlib.sha256(f.read()).hexdigest()

        os.unlink(output_path)

        return {
            "filename":         filename,
            "mode":             mode,
            "original_sha256":  original_hash,
            "recovered_sha256": recovered_hash,
            "match":            original_hash == recovered_hash,
            "upload":           up,
            "download":         dn,
        }


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------
def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Nested Secret Sharing System - Secure Multi-Cloud Storage"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_up = sub.add_parser("upload",   help="Upload a file")
    p_up.add_argument("file")
    p_up.add_argument("--mode", choices=["parallel", "sequential"],
                      default="parallel")

    p_dn = sub.add_parser("download", help="Download a file")
    p_dn.add_argument("filename")
    p_dn.add_argument("--output", default=None)
    p_dn.add_argument("--mode", choices=["parallel", "sequential"],
                      default="parallel")

    p_vt = sub.add_parser("verify",
                           help="Upload, download, and verify integrity")
    p_vt.add_argument("file")
    p_vt.add_argument("--mode", choices=["parallel", "sequential"],
                      default="parallel")

    args = parser.parse_args()
    nss  = NestedSecretSharing()

    if args.command == "upload":
        print(json.dumps(nss.upload(args.file, mode=args.mode), indent=2))

    elif args.command == "download":
        print(json.dumps(
            nss.download(args.filename, args.output, mode=args.mode), indent=2
        ))

    elif args.command == "verify":
        m = nss.verify_roundtrip(args.file, mode=args.mode)
        print(json.dumps(m, indent=2))
        print("\n" + ("INTEGRITY VERIFIED" if m["match"] else "INTEGRITY FAILED"))


if __name__ == "__main__":
    main()
