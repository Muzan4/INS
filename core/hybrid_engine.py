"""
core/hybrid_engine.py
=====================
Orchestrates the full Hybrid Encryption pipeline and manages the .hyv bundle format.

The Hybrid Cryptographic Pattern
---------------------------------
Why do we combine RSA and AES instead of using one or the other alone?

  ┌─────────────────────────────────────────────────────────────────────────┐
  │  PROBLEM WITH RSA-ONLY:                                                 │
  │    RSA-2048 can encrypt at most (256 - 42) = 214 bytes per operation.  │
  │    A 1 MB file would require ~4,884 separate RSA operations.           │
  │    RSA has no native authenticated encryption (integrity check).        │
  │    Speed: ~0.001 MB/s (software). Impractical for any real file.       │
  │                                                                         │
  │  PROBLEM WITH AES-ONLY:                                                 │
  │    Symmetric key must be shared securely over the network.              │
  │    No built-in key exchange mechanism.                                  │
  │                                                                         │
  │  HYBRID SOLUTION (best of both worlds):                                 │
  │    1. Generate a random AES-256 key (session key) per file.            │
  │    2. Encrypt the FILE with AES-256-GCM (fast, authenticated).         │
  │    3. Encrypt the SESSION KEY with RSA-OAEP (secure key transport).    │
  │    4. Bundle: [RSA(session_key)] + [IV] + [AES(file)]                  │
  │    5. Recipient: RSA-decrypt the session key → AES-decrypt the file.   │
  │                                                                         │
  │  Result: Security of RSA + Speed of AES + Integrity of GCM             │
  └─────────────────────────────────────────────────────────────────────────┘

.hyv Bundle Format
------------------
A .hyv file is structured as two concatenated sections:

  [ 4 bytes: header length (big-endian uint32) ]
  [ N bytes: JSON header (UTF-8)               ]
  [ M bytes: raw AES-GCM ciphertext            ]

JSON Header fields:
  version              : "1.0"
  algorithm            : "AES-256-GCM + RSA-2048-OAEP-SHA256"
  original_filename    : "document.pdf"
  original_size        : 204800           (bytes, int)
  encrypted_session_key: "<base64>"       (RSA-encrypted AES key)
  iv                   : "<base64>"       (12-byte GCM nonce)
  timestamp            : "2024-01-01T12:00:00"
"""

import base64
import json
import os
import struct
import time
from datetime import datetime
from pathlib import Path
from typing import Callable, Optional

from core.aes_engine import AESEngine
from core.rsa_engine import RSAEngine
from core.audit_logger import AuditLogger

log = AuditLogger.get_instance()

# Magic bytes at the very start of every .hyv file for identification
HYV_MAGIC   = b"HYV1"
FORMAT_VER  = "1.0"
ALGORITHM   = "AES-256-GCM + RSA-2048-OAEP-SHA256"


class HybridEngine:
    """
    Top-level orchestrator that ties RSAEngine and AESEngine together.

    Responsibilities:
      - Coordinate the full encrypt/decrypt pipelines
      - Build and parse the .hyv binary bundle format
      - Expose a benchmark suite for performance comparison
    """

    def __init__(self, rsa_engine: RSAEngine):
        self.rsa = rsa_engine
        self.aes = AESEngine()

    # ── Encryption Pipeline ───────────────────────────────────────────────────
    def encrypt_file(
        self,
        src_path: str,
        output_dir: str,
        progress_cb: Optional[Callable[[float], None]] = None
    ) -> dict:
        """
        Full hybrid encryption pipeline for a single file.

        Pipeline Steps:
          1. Validate inputs.
          2. Generate a fresh AES-256 session key (random, one-time-use).
          3. Encrypt the source file with AES-256-GCM (chunked, with progress).
          4. Encrypt the session key with RSA-2048-OAEP-SHA256.
          5. Assemble the JSON header with all metadata (base64-encoded blobs).
          6. Write the .hyv bundle: magic + header length + header + ciphertext.
          7. Return an info dict for the UI's Cryptographic Envelope display.

        Parameters
        ----------
        src_path   : str — absolute path to the file to encrypt
        output_dir : str — directory where the .hyv bundle is written
        progress_cb: callable(float) | None — progress 0.0→1.0

        Returns
        -------
        dict with keys:
          original_filename, original_size, session_key_hex, iv_hex,
          encrypted_key_b64, output_path, ciphertext_size
        """
        if not self.rsa.is_public_key_loaded():
            raise ValueError("Public key is not loaded. Cannot encrypt.")

        src = Path(src_path)
        if not src.exists():
            raise FileNotFoundError(f"Source file not found: {src_path}")

        log.info(f"═══ HYBRID ENCRYPTION START: {src.name} ═══")
        log.info(f"Source: {src_path} ({src.stat().st_size:,} bytes)")

        t_start = time.perf_counter()

        # ── Step 1: Generate AES session key ─────────────────────────────────
        log.info("Step 1/4 — Generating one-time AES-256 session key …")
        session_key = self.aes.generate_session_key()
        if progress_cb:
            progress_cb(0.05)

        # ── Step 2: Encrypt file with AES-256-GCM ────────────────────────────
        log.info("Step 2/4 — Encrypting file with AES-256-GCM …")

        def aes_progress(p: float):
            if progress_cb:
                progress_cb(0.05 + 0.55 * p)   # 5% → 60%

        ciphertext, iv, _ = self.aes.encrypt_file(
            str(src), session_key, aes_progress
        )

        # ── Step 3: RSA-encrypt the session key ──────────────────────────────
        log.info("Step 3/4 — Encrypting session key with RSA-2048-OAEP …")
        encrypted_session_key = self.rsa.encrypt_session_key(session_key)
        if progress_cb:
            progress_cb(0.80)

        # ── Step 4: Build and write the .hyv bundle ───────────────────────────
        log.info("Step 4/4 — Assembling .hyv cryptographic bundle …")

        header = {
            "version"              : FORMAT_VER,
            "algorithm"            : ALGORITHM,
            "original_filename"    : src.name,
            "original_size"        : src.stat().st_size,
            "encrypted_session_key": base64.b64encode(encrypted_session_key).decode(),
            "iv"                   : base64.b64encode(iv).decode(),
            "timestamp"            : datetime.now().isoformat(),
        }

        header_json  = json.dumps(header, indent=2).encode("utf-8")
        header_len   = struct.pack(">I", len(header_json))   # 4-byte big-endian

        out_path = Path(output_dir) / (src.stem + ".hyv")
        with open(out_path, "wb") as f:
            f.write(HYV_MAGIC)          # 4 bytes: file signature
            f.write(header_len)         # 4 bytes: length of JSON header
            f.write(header_json)        # variable: JSON metadata
            f.write(ciphertext)         # variable: AES ciphertext + GCM tag

        t_elapsed = time.perf_counter() - t_start

        if progress_cb:
            progress_cb(1.0)

        log.success(f"═══ ENCRYPTION COMPLETE in {t_elapsed:.3f}s ═══")
        log.success(f"Output: {out_path}  ({out_path.stat().st_size:,} bytes)")

        return {
            "original_filename"    : src.name,
            "original_size"        : src.stat().st_size,
            "session_key_hex"      : session_key.hex(),
            "iv_hex"               : iv.hex(),
            "encrypted_key_b64"    : base64.b64encode(encrypted_session_key).decode()[:64] + "…",
            "output_path"          : str(out_path),
            "ciphertext_size"      : len(ciphertext),
            "elapsed_seconds"      : round(t_elapsed, 4),
        }

    # ── Decryption Pipeline ───────────────────────────────────────────────────
    def decrypt_file(
        self,
        hyv_path: str,
        output_dir: str,
        progress_cb: Optional[Callable[[float], None]] = None
    ) -> dict:
        """
        Full hybrid decryption pipeline for a .hyv bundle.

        Pipeline Steps:
          1. Open and validate the .hyv magic signature.
          2. Parse the JSON header to recover metadata.
          3. RSA-decrypt the encrypted session key → raw AES key.
          4. AES-GCM-decrypt the ciphertext (auth tag verified automatically).
          5. Write the restored file to output_dir.
          6. Return result dict for the UI integrity card.

        Parameters
        ----------
        hyv_path   : str — absolute path to the .hyv bundle
        output_dir : str — directory to write the decrypted file
        progress_cb: callable(float) | None

        Returns
        -------
        dict with keys:
          original_filename, original_size, restored_path,
          integrity_ok, elapsed_seconds
        """
        if not self.rsa.is_private_key_loaded():
            raise ValueError("Private key is not loaded. Cannot decrypt.")

        hyv = Path(hyv_path)
        if not hyv.exists():
            raise FileNotFoundError(f".hyv bundle not found: {hyv_path}")

        log.info(f"═══ HYBRID DECRYPTION START: {hyv.name} ═══")

        t_start = time.perf_counter()

        with open(hyv, "rb") as f:
            # ── Step 1: Verify magic signature ────────────────────────────────
            magic = f.read(4)
            if magic != HYV_MAGIC:
                raise ValueError(
                    f"Invalid .hyv file: expected magic {HYV_MAGIC!r}, "
                    f"got {magic!r}. File may be corrupted or wrong format."
                )
            log.crypto("Magic signature HYV1 verified ✓")

            # ── Step 2: Parse JSON header ─────────────────────────────────────
            file_size = hyv.stat().st_size
            header_len_bytes = f.read(4)
            if len(header_len_bytes) < 4:
                raise ValueError("Corrupted .hyv file: truncated header length field.")

            header_len = struct.unpack(">I", header_len_bytes)[0]

            if header_len > (file_size - 8):
                raise ValueError(
                    f"Corrupted .hyv file: declared header length ({header_len} bytes) "
                    f"is larger than the remaining file size ({file_size - 8} bytes)."
                )

            header_json = f.read(header_len)
            header = json.loads(header_json.decode("utf-8"))

            log.info(f"Header parsed — original file: {header['original_filename']} "
                     f"({header['original_size']:,} bytes)")
            log.crypto(f"Algorithm: {header['algorithm']}")
            log.crypto(f"Encrypted at: {header['timestamp']}")

            # Remainder is the raw AES ciphertext
            ciphertext = f.read()

        if progress_cb:
            progress_cb(0.25)

        # ── Step 3: RSA-decrypt the session key ───────────────────────────────
        log.info("Step 1/3 — Decrypting session key with RSA private key …")
        enc_session_key = base64.b64decode(header["encrypted_session_key"])
        session_key = self.rsa.decrypt_session_key(enc_session_key)
        iv = base64.b64decode(header["iv"])

        if progress_cb:
            progress_cb(0.50)

        # ── Step 4: AES-GCM decrypt (authentication verified here) ────────────
        log.info("Step 2/3 — Decrypting ciphertext + verifying GCM integrity tag …")

        def aes_progress(p: float):
            if progress_cb:
                progress_cb(0.50 + 0.40 * p)

        # InvalidTag exception propagates up if the file was tampered
        plaintext = self.aes.decrypt(ciphertext, session_key, iv, aes_progress)

        # ── Step 5: Write restored file ───────────────────────────────────────
        log.info("Step 3/3 — Writing restored file …")
        out_path = Path(output_dir) / header["original_filename"]
        out_path.write_bytes(plaintext)

        t_elapsed = time.perf_counter() - t_start

        if progress_cb:
            progress_cb(1.0)

        log.success(f"═══ DECRYPTION COMPLETE in {t_elapsed:.3f}s ═══")
        log.success(f"Restored: {out_path}  ({len(plaintext):,} bytes)")

        return {
            "original_filename": header["original_filename"],
            "original_size"    : header["original_size"],
            "restored_path"    : str(out_path),
            "integrity_ok"     : True,   # if we got here, GCM tag was valid
            "elapsed_seconds"  : round(t_elapsed, 4),
        }

    # ── Benchmark Suite ───────────────────────────────────────────────────────
    def run_benchmark(self, payload_sizes_kb: list[int] = None) -> dict:
        """
        Compare RSA-only vs Hybrid encryption speed across different payload sizes.

        Why RSA-only fails for file encryption:
          RSA-2048 with OAEP-SHA256 can encrypt at most ~190 bytes per call.
          To encrypt a file, you would need ceil(N / 190) separate RSA calls.
          For a 100 KB file: 524 RSA operations  ≈  very slow.
          For a 1  MB file: 5,243 RSA operations ≈  ridiculously slow.

        This benchmark demonstrates the speed advantage empirically.

        Parameters
        ----------
        payload_sizes_kb : list[int]
            List of test payload sizes in kilobytes.
            Default: [1, 10, 100, 1000]

        Returns
        -------
        dict with benchmark results per payload size.
        """
        if payload_sizes_kb is None:
            payload_sizes_kb = [1, 10, 100, 1000]

        if not self.rsa.is_keypair_complete():
            raise ValueError("A complete RSA key pair is required for benchmarking.")

        log.info("═══ BENCHMARK SUITE START ═══")
        results = {}

        for size_kb in payload_sizes_kb:
            size_bytes = size_kb * 1024
            payload    = os.urandom(size_bytes)
            label      = f"{size_kb} KB"

            log.info(f"Benchmarking payload: {label} ({size_bytes:,} bytes)")

            # ── Hybrid timing ─────────────────────────────────────────────────
            t0 = time.perf_counter()

            session_key = self.aes.generate_session_key()
            iv          = self.aes.generate_iv()
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            aesgcm = AESGCM(session_key)
            ct = aesgcm.encrypt(iv, payload, None)
            self.rsa.encrypt_session_key(session_key)

            hybrid_time = time.perf_counter() - t0

            # ── RSA-only "simulation" ─────────────────────────────────────────
            # We cannot actually encrypt large data with RSA.
            # Instead we measure how long N sequential RSA operations take,
            # where N = ceil(size_bytes / 190) — the number of chunks needed.
            MAX_RSA_PLAINTEXT = 190   # bytes (OAEP-SHA256, RSA-2048)
            num_rsa_ops = max(1, (size_bytes + MAX_RSA_PLAINTEXT - 1) // MAX_RSA_PLAINTEXT)

            # To keep benchmark fast, cap at 20 real RSA ops and extrapolate
            sample_ops  = min(num_rsa_ops, 20)
            dummy_chunk = os.urandom(MAX_RSA_PLAINTEXT)

            t0 = time.perf_counter()
            for _ in range(sample_ops):
                self.rsa.encrypt_session_key(dummy_chunk[:32])
            sample_time = time.perf_counter() - t0

            # Extrapolate: full RSA-only time for this payload
            rsa_only_time = (sample_time / sample_ops) * num_rsa_ops

            speedup = rsa_only_time / hybrid_time if hybrid_time > 0 else float("inf")

            log.success(
                f"  {label}: Hybrid={hybrid_time*1000:.1f}ms | "
                f"RSA-only≈{rsa_only_time*1000:.1f}ms | "
                f"Speedup={speedup:.0f}×"
            )

            results[label] = {
                "size_bytes"    : size_bytes,
                "hybrid_ms"     : round(hybrid_time  * 1000, 2),
                "rsa_only_ms"   : round(rsa_only_time * 1000, 2),
                "speedup"       : round(speedup, 1),
                "rsa_ops_needed": num_rsa_ops,
            }

        log.info("═══ BENCHMARK SUITE COMPLETE ═══")
        return results

    # ── Bundle Inspector ──────────────────────────────────────────────────────
    @staticmethod
    def inspect_bundle(hyv_path: str) -> dict:
        """
        Read and return the JSON header from a .hyv file without decrypting.
        Useful for the UI to display bundle metadata before decryption.
        """
        hyv = Path(hyv_path)
        with open(hyv, "rb") as f:
            magic = f.read(4)
            if magic != HYV_MAGIC:
                raise ValueError(f"Not a valid .hyv file (bad magic bytes: {magic!r})")
            header_len = struct.unpack(">I", f.read(4))[0]
            header = json.loads(f.read(header_len).decode("utf-8"))
        return header
