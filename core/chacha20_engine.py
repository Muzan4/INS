from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
import os


class ChaCha20Engine:
    KEY_SIZE = 32
    NONCE_SIZE = 12

    @staticmethod
    def generate_key():
        """Generate a 256-bit ChaCha20 key."""
        return ChaCha20Poly1305.generate_key()

    @staticmethod
    def generate_nonce():
        """Generate a 96-bit nonce."""
        return os.urandom(ChaCha20Engine.NONCE_SIZE)

    @staticmethod
    def encrypt(plaintext: bytes, key: bytes, nonce: bytes, associated_data=None):
        """Encrypt and authenticate plaintext."""
        cipher = ChaCha20Poly1305(key)
        return cipher.encrypt(nonce, plaintext, associated_data)

    @staticmethod
    def decrypt(ciphertext: bytes, key: bytes, nonce: bytes, associated_data=None):
        """Decrypt and authenticate ciphertext."""
        cipher = ChaCha20Poly1305(key)
        return cipher.decrypt(nonce, ciphertext, associated_data)