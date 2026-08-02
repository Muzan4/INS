"""
core/rsa_engine.py
==================
RSA-2048 key management using OAEP + SHA-256 padding.

Cryptographic Background
------------------------
RSA (Rivest–Shamir–Adleman) is an asymmetric algorithm based on the
mathematical difficulty of factoring the product of two large primes.

  - Key size: 2048 bits  →  provides ~112 bits of security strength.
  - Padding:  OAEP (Optimal Asymmetric Encryption Padding) with SHA-256
              prevents many classical RSA attacks (e.g., chosen-plaintext).
  - Use case: We ONLY use RSA to encrypt the tiny AES session key (~32 bytes).
              RSA cannot efficiently encrypt large data directly, which is
              exactly WHY the Hybrid approach is superior (see hybrid_engine.py).

Key Fingerprint
---------------
A fingerprint is the SHA-256 hash of the key's DER-encoded binary form.
It uniquely identifies a key without exposing any sensitive material.
"""

import hashlib
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend

from core.audit_logger import AuditLogger

log = AuditLogger.get_instance()


class RSAEngine:
    """
    Manages RSA-2048 key lifecycle and OAEP encryption/decryption of small
    payloads (specifically: AES session keys).

    Attributes
    ----------
    private_key : rsa.RSAPrivateKey | None
        Currently loaded private key object.
    public_key  : rsa.RSAPublicKey | None
        Currently loaded public key object.
    """

    def __init__(self):
        self.private_key = None
        self.public_key  = None

    # ── Key Generation ────────────────────────────────────────────────────────
    def generate_keypair(self, bits: int = 2048) -> tuple:
        """
        Generate a fresh RSA key pair.

        Mathematical note:
          1. Pick two large random primes  p  and  q.
          2. Compute  n = p * q  (the modulus, 2048 bits).
          3. Compute  φ(n) = (p-1)(q-1)  (Euler's totient).
          4. Choose public exponent  e = 65537  (a safe Fermat prime).
          5. Compute private exponent  d  such that  e*d ≡ 1 (mod φ(n)).
          Public key  → (e, n)    |   Private key → (d, n)

        Parameters
        ----------
        bits : int
            Key size in bits. Default 2048.

        Returns
        -------
        (private_key, public_key) tuple of cryptography library objects.
        """
        log.crypto(f"Generating RSA-{bits} key pair (e=65537) …")

        # public_exponent=65537 is the standard safe value (Fermat prime F4)
        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=bits,
            backend=default_backend()
        )
        self.public_key = self.private_key.public_key()

        log.success(f"RSA-{bits} key pair generated successfully.")
        log.crypto(f"Public key fingerprint  : {self.get_public_fingerprint()}")
        log.crypto(f"Private key fingerprint : {self.get_private_fingerprint()}")

        return self.private_key, self.public_key

    # ── Serialisation / PEM Export ────────────────────────────────────────────
    def save_private_key(self, path: str) -> None:
        """
        Serialize the private key to PKCS#8 PEM format and write to disk.
        The key is saved WITHOUT a passphrase for simplicity in this demo.
        In production, always encrypt private keys at rest.
        """
        if self.private_key is None:
            raise ValueError("No private key loaded. Generate or load a key first.")

        pem_bytes = self.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        Path(path).write_bytes(pem_bytes)
        log.success(f"Private key saved → {path}")

    def save_public_key(self, path: str) -> None:
        """Serialize the public key to SubjectPublicKeyInfo PEM and write to disk."""
        if self.public_key is None:
            raise ValueError("No public key loaded. Generate or load a key first.")

        pem_bytes = self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        Path(path).write_bytes(pem_bytes)
        log.success(f"Public key saved  → {path}")

    # ── PEM Loading ───────────────────────────────────────────────────────────
    def load_private_key(self, path: str) -> None:
        """Load a PEM-encoded private key from disk into self.private_key."""
        pem_bytes = Path(path).read_bytes()
        self.private_key = serialization.load_pem_private_key(
            pem_bytes,
            password=None,
            backend=default_backend()
        )
        # Derive the public key from the loaded private key
        self.public_key = self.private_key.public_key()
        log.success(f"Private key loaded from {path}")
        log.crypto(f"Private key fingerprint : {self.get_private_fingerprint()}")

    def load_public_key(self, path: str) -> None:
        """Load a PEM-encoded public key from disk into self.public_key."""
        pem_bytes = Path(path).read_bytes()
        self.public_key = serialization.load_pem_public_key(
            pem_bytes,
            backend=default_backend()
        )
        log.success(f"Public key loaded from {path}")
        log.crypto(f"Public key fingerprint  : {self.get_public_fingerprint()}")

    # ── OAEP Encryption / Decryption ──────────────────────────────────────────
    def encrypt_session_key(self, session_key_bytes: bytes) -> bytes:
        """
        Encrypt a session key using RSA-OAEP-SHA256.

        OAEP Padding Process:
          1. Hash the label (empty string) with SHA-256 → lHash.
          2. Pad the message to the block size using DB = lHash || PS || 0x01 || M.
          3. Apply MGF1 (Mask Generation Function) to a random seed.
          4. XOR DB with the mask → maskedDB.
          5. XOR seed with MGF1(maskedDB) → maskedSeed.
          6. EM = 0x00 || maskedSeed || maskedDB  →  RSA encrypt this.

        This randomized padding ensures the same plaintext never produces
        the same ciphertext — protecting against replay and oracle attacks.

        Parameters
        ----------
        session_key_bytes : bytes
            Raw AES-256 key (32 bytes).

        Returns
        -------
        bytes
            RSA-encrypted ciphertext (~256 bytes for a 2048-bit key).
        """
        if self.public_key is None:
            raise ValueError("No public key available for encryption.")

        log.crypto("Encrypting AES session key with RSA-2048-OAEP-SHA256 …")

        ciphertext = self.public_key.encrypt(
            session_key_bytes,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        log.crypto(f"Encrypted session key size: {len(ciphertext)} bytes "
                   f"(RSA-{self.public_key.key_size} block)")
        return ciphertext

    def decrypt_session_key(self, ciphertext: bytes) -> bytes:
        """
        Decrypt an OAEP-padded RSA ciphertext back to the raw session key.

        The RSA decryption operation:
          M = C^d mod n
          where C = ciphertext, d = private exponent, n = modulus.

        Then OAEP un-padding verifies integrity and extracts the plaintext.

        Parameters
        ----------
        ciphertext : bytes
            The RSA-encrypted session key.

        Returns
        -------
        bytes
            The original AES-256 session key (32 bytes).
        """
        if self.private_key is None:
            raise ValueError("No private key available for decryption.")

        log.crypto("Decrypting AES session key with RSA private key …")

        plaintext = self.private_key.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        log.crypto(f"Session key recovered: {len(plaintext)} bytes ✓")
        return plaintext

    # ── Fingerprint Utilities ─────────────────────────────────────────────────
    def get_public_fingerprint(self) -> str:
        """
        Return the SHA-256 fingerprint (colon-separated hex) of the public key.
        Fingerprint = SHA-256( DER-encoded public key bytes )
        """
        if self.public_key is None:
            return "No key loaded"
        der = self.public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        digest = hashlib.sha256(der).hexdigest().upper()
        # Format as XX:XX:XX … (groups of 2, first 8 groups for display)
        return ":".join(digest[i:i+2] for i in range(0, 16, 2)) + " …"

    def get_private_fingerprint(self) -> str:
        """
        Return a truncated fingerprint of the private key's corresponding public key.
        We NEVER hash or display private key material directly.
        """
        if self.private_key is None:
            return "No key loaded"
        # Use the public key component — safe to display
        return self.get_public_fingerprint()

    def is_keypair_complete(self) -> bool:
        """Return True if both public and private keys are available."""
        return self.private_key is not None and self.public_key is not None

    def is_public_key_loaded(self) -> bool:
        return self.public_key is not None

    def is_private_key_loaded(self) -> bool:
        return self.private_key is not None
