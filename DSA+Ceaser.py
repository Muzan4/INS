from cryptography.hazmat.primitives.asymmetric import dsa
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature


# -------------------------------
# STEP 1: Caesar Cipher functions
# -------------------------------
def caesar_encrypt(plaintext: str, shift: int) -> str:
    result = []
    for char in plaintext:
        if char.isupper():
            result.append(chr((ord(char) - ord('A') + shift) % 26 + ord('A')))
        elif char.islower():
            result.append(chr((ord(char) - ord('a') + shift) % 26 + ord('a')))
        else:
            result.append(char)
    return "".join(result)


def caesar_decrypt(ciphertext: str, shift: int) -> str:
    return caesar_encrypt(ciphertext, -shift)

def generate_dsa_keys():
    private_key = dsa.generate_private_key(key_size=2048)
    public_key = private_key.public_key()
    return private_key, public_key


def sign_message(private_key, message: str) -> bytes:
    return private_key.sign(message.encode(), hashes.SHA256())


def verify_signature(public_key, message: str, signature: bytes) -> bool:
    try:
        public_key.verify(signature, message.encode(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False


if __name__ == "__main__":
    SHIFT = 5
    original_message = "MEET ME AT THE OLD BRIDGE AT MIDNIGHT"
    print(f"[Alice] Original message: {original_message}")

    alice_private_key, alice_public_key = generate_dsa_keys()

    encrypted_message = caesar_encrypt(original_message, SHIFT)
    print(f"[Alice] Caesar-encrypted: {encrypted_message}")

    signature = sign_message(alice_private_key, encrypted_message)
    print(f"[Alice] Signed. Signature length: {len(signature)} bytes")

    is_valid = verify_signature(alice_public_key, encrypted_message, signature)
    print(f"[Bob] Signature valid? {is_valid}")

    if is_valid:
        decrypted_message = caesar_decrypt(encrypted_message, SHIFT)
        print(f"[Bob] Decrypted message: {decrypted_message}")
    else:
        print("[Bob] Signature invalid! Discarding message.")

    