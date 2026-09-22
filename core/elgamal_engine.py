import secrets


class ElGamalEngine:
    """
    Educational ElGamal public-key encryption implementation.
    Uses a 256-bit prime for a lightweight project demonstration.
    """

    # A known 256-bit prime (secp256k1 field prime)
    P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    G = 2

    @classmethod
    def generate_keys(cls):
        """Generate an ElGamal private/public key pair."""
        private_key = secrets.randbelow(cls.P - 2) + 1
        public_key = pow(cls.G, private_key, cls.P)

        return private_key, public_key

    @classmethod
    def encrypt(cls, message: bytes, public_key: int):
        """
        Encrypt a byte message using the recipient's public key.

        Returns:
            (c1, c2) ciphertext components.
        """
        message_int = int.from_bytes(message, byteorder="big")

        if message_int >= cls.P:
            raise ValueError("Message is too large for the selected ElGamal group.")

        k = secrets.randbelow(cls.P - 2) + 1

        c1 = pow(cls.G, k, cls.P)
        shared_secret = pow(public_key, k, cls.P)
        c2 = (message_int * shared_secret) % cls.P

        return c1, c2

    @classmethod
    def decrypt(cls, ciphertext, private_key: int) -> bytes:
        """
        Decrypt an ElGamal ciphertext using the private key.
        """
        c1, c2 = ciphertext

        shared_secret = pow(c1, private_key, cls.P)

        # Multiplicative inverse modulo P
        inverse = pow(shared_secret, -1, cls.P)

        message_int = (c2 * inverse) % cls.P

        if message_int == 0:
            return b""

        length = (message_int.bit_length() + 7) // 8
        return message_int.to_bytes(length, byteorder="big")