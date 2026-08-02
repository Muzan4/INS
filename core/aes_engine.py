"""
core/aes_engine.py
==================
AES-256 in GCM (Galois/Counter Mode) — authenticated symmetric encryption.

Cryptographic Background
------------------------
AES (Advanced Encryption Standard) is a symmetric block cipher (128-bit blocks)
operating on the key schedule derived from a 256-bit (32-byte) key.

GCM Mode combines two primitives:
  1. Counter Mode (CTR): converts AES into a stream cipher.
       Enc(block_i) = AES_Key( IV || counter_i ) XOR plaintext_i
       This is fully parallelizable — ideal for large files.

  2. GHASH (Galois Field authentication):
       Computes a 128-bit Authentication Tag over the ciphertext.
       Any bit-level tampering → tag verification fails → decryption aborted.
       This gives us AEAD (Authenticated Encryption with Associated Data).

  3. Initialization Vector (IV / Nonce):
       96-bit (12-byte) random nonce — MUST be unique per (key, message) pair.
       Reusing an IV with the same key is catastrophic; os.urandom guarantees
       cryptographically strong randomness.

Why AES-256-GCM beats RSA for bulk data:
  - AES operates at CPU speed (hardware AES-NI acceleration, GBs/sec).
  - RSA-2048 maximum plaintext per operation ≈ 190 bytes. Period.
  - Hence the Hybrid pattern: RSA wraps the tiny key, AES wraps the data.
"""

import os
from typing import Callable, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from core.audit_logger import AuditLogger

log = AuditLogger.get_instance()

# Chunk size for reading files in streaming fashion (64 KiB per read)
# Balances memory usage vs. syscall overhead.
CHUNK_SIZE = 64 * 1024  # 65 536 bytes


class AESEngine:
    """
    Handles AES-256-GCM encryption and decryption.

    The cryptography library's AESGCM class wraps the low-level OpenSSL
    EVP_AEAD interface, giving us:
      - Authenticated encryption  (confidentiality + integrity + authenticity)
      - Hardware AES-NI acceleration where available
      - Automatic IV/nonce management validation

    Design: stateless — all methods take explicit key/IV arguments,
    so the engine can be safely reused across threads.
    """

    # ── Session Key Generation ─────────────────────────────────────────────────
    @staticmethod
    def generate_session_key() -> bytes:
        """
        Generate a cryptographically secure 256-bit (32-byte) AES key.

        os.urandom() is backed by the OS CSPRNG:
          - Linux: getrandom() syscall → /dev/urandom
          - Windows: CryptGenRandom()
          - macOS: arc4random()

        These sources are seeded from hardware entropy (CPU jitter, IRQ timing,
        hardware RNG if available) and are safe for key material.

        Returns
        -------
        bytes
            32 random bytes suitable for AES-256.
        """
        key = os.urandom(32)  # 32 bytes = 256 bits
        log.crypto(f"AES-256 session key generated: {key.hex()[:16]}… "
                   f"({len(key)} bytes)")
        return key

    @staticmethod
    def generate_iv() -> bytes:
        """
        Generate a 96-bit (12-byte) IV/nonce for GCM mode.

        NIST SP 800-38D recommends 96-bit IVs for GCM as they avoid the
        counter-wrap problem present with longer IVs (which require an extra
        GHASH computation to derive the effective IV).

        Returns
        -------
        bytes
            12 random bytes.
        """
        iv = os.urandom(12)   # 96 bits — optimal for AES-GCM per NIST
        log.crypto(f"IV (nonce) generated: {iv.hex()} ({len(iv)*8} bits)")
        return iv

    # ── Encryption ────────────────────────────────────────────────────────────
    @staticmethod
    def encrypt(
        plaintext: bytes,
        session_key: bytes,
        iv: bytes,
        progress_cb: Optional[Callable[[float], None]] = None
    ) -> bytes:
        """
        Encrypt arbitrary plaintext with AES-256-GCM.

        AES-GCM encryption flow:
          1. Initialise the GCM counter starting at IV || 0x00000001.
          2. For each 128-bit plaintext block:
               ciphertext_block = plaintext_block XOR AES_K(IV || counter)
               counter += 1
          3. Compute GHASH over all ciphertext blocks → 128-bit auth tag.
          4. Return ciphertext || auth_tag  (tag appended automatically by AESGCM).

        Parameters
        ----------
        plaintext    : bytes   — original file bytes (any length)
        session_key  : bytes   — 32-byte AES-256 key
        iv           : bytes   — 12-byte random IV (unique per encryption)
        progress_cb  : callable(float) | None  — receives 0.0→1.0 progress

        Returns
        -------
        bytes
            Ciphertext with 16-byte GCM authentication tag appended.
        """
        log.crypto(f"AES-256-GCM encrypting {len(plaintext):,} bytes …")

        if progress_cb:
            progress_cb(0.1)  # signal "started"

        # AESGCM automatically appends the 16-byte authentication tag
        aesgcm = AESGCM(session_key)
        ciphertext = aesgcm.encrypt(iv, plaintext, associated_data=None)

        if progress_cb:
            progress_cb(0.9)  # signal "almost done"

        tag_size = 16  # GCM tag is always 128 bits (16 bytes)
        log.crypto(f"Encryption complete. Output: {len(ciphertext):,} bytes "
                   f"(data + {tag_size}-byte GCM auth tag)")
        return ciphertext

    # ── File-level Streaming Encrypt ──────────────────────────────────────────
    @staticmethod
    def encrypt_file(
        file_path: str,
        session_key: bytes,
        progress_cb: Optional[Callable[[float], None]] = None
    ) -> tuple[bytes, bytes, bytes]:
        """
        Read a file in chunks, then encrypt it as one AES-GCM payload.

        The file is read in CHUNK_SIZE (64 KiB) pieces to handle very large
        files without loading them fully into RAM before the read loop.
        After accumulation, one AESGCM.encrypt() call processes everything,
        which lets OpenSSL use its optimised GHASH pipeline.

        For truly huge files (>1 GB) a streaming GCM approach with individual
        chunk tags would be used, but AESGCM handles typical project files fine.

        Parameters
        ----------
        file_path   : str                 — absolute path to the source file
        session_key : bytes               — 32-byte AES-256 session key
        progress_cb : callable | None     — receives 0.0→1.0 progress values

        Returns
        -------
        (ciphertext, iv, session_key) tuple of bytes
            Note: session_key is returned for convenience (packaging in .hyv).
        """
        log.info(f"Reading file: {file_path}")

        # ── Step 1: Read file in chunks ───────────────────────────────────────
        chunks = []
        file_size = os.path.getsize(file_path)
        bytes_read = 0

        with open(file_path, "rb") as f:
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                chunks.append(chunk)
                bytes_read += len(chunk)

                if progress_cb and file_size > 0:
                    # Progress covers 0%→50% during reading
                    progress_cb(0.5 * bytes_read / file_size)

        plaintext = b"".join(chunks)
        log.info(f"File read complete: {len(plaintext):,} bytes in "
                 f"{len(chunks)} chunk(s)")

        # ── Step 2: Generate a fresh IV for this encryption ───────────────────
        iv = AESEngine.generate_iv()

        # ── Step 3: Encrypt with AES-256-GCM ─────────────────────────────────
        def mid_progress(p: float):
            # Encryption covers 50%→100%
            if progress_cb:
                progress_cb(0.5 + 0.5 * p)

        ciphertext = AESEngine.encrypt(plaintext, session_key, iv, mid_progress)

        if progress_cb:
            progress_cb(1.0)

        return ciphertext, iv, session_key

    # ── Decryption ────────────────────────────────────────────────────────────
    @staticmethod
    def decrypt(
        ciphertext: bytes,
        session_key: bytes,
        iv: bytes,
        progress_cb: Optional[Callable[[float], None]] = None
    ) -> bytes:
        """
        Decrypt and verify an AES-256-GCM ciphertext.

        GCM decryption flow:
          1. Extract the last 16 bytes as the received authentication tag.
          2. Decrypt ciphertext (CTR mode) → candidate plaintext.
          3. Recompute GHASH over the ciphertext.
          4. Compare computed tag vs. received tag (constant-time comparison).
             MATCH   → return plaintext  ✓
             MISMATCH → raise InvalidTag (file has been tampered with)  ✗

        This is the INTEGRITY GUARANTEE: even a single bit change in the
        ciphertext or the IV causes decryption to fail loudly.

        Parameters
        ----------
        ciphertext   : bytes   — encrypted data WITH 16-byte tag appended
        session_key  : bytes   — 32-byte AES-256 session key
        iv           : bytes   — original 12-byte IV used during encryption
        progress_cb  : callable(float) | None

        Returns
        -------
        bytes
            Original plaintext if and only if authentication succeeds.

        Raises
        ------
        cryptography.exceptions.InvalidTag
            If the authentication tag does not match (file tampered or corrupted).
        """
        log.crypto(f"AES-256-GCM decrypting {len(ciphertext):,} bytes "
                   f"(includes 16-byte auth tag) …")

        if progress_cb:
            progress_cb(0.1)

        aesgcm = AESGCM(session_key)

        # This will raise InvalidTag automatically if authentication fails
        plaintext = aesgcm.decrypt(iv, ciphertext, associated_data=None)

        if progress_cb:
            progress_cb(1.0)

        log.success(f"AES-GCM authentication tag VERIFIED ✓ "
                    f"→ {len(plaintext):,} bytes recovered")
        return plaintext
