import sys
import streamlit as st
from cryptography.hazmat.primitives.asymmetric import dsa
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature

def rail_fence_encrypt(plaintext: str, rails: int) -> str:
    if rails <= 1 or not plaintext:
        return plaintext

    rail_chars = [[] for _ in range(rails)]
    rail_index = 0
    direction = 1

    for char in plaintext:
        rail_chars[rail_index].append(char)
        if rail_index == 0:
            direction = 1
        elif rail_index == rails - 1:
            direction = -1
        rail_index += direction

    return "".join("".join(rail) for rail in rail_chars)


def rail_fence_decrypt(ciphertext: str, rails: int) -> str:
    if rails <= 1 or not ciphertext:
        return ciphertext

    rail_pattern = []
    rail_index = 0
    direction = 1

    for _ in ciphertext:
        rail_pattern.append(rail_index)
        if rail_index == 0:
            direction = 1
        elif rail_index == rails - 1:
            direction = -1
        rail_index += direction

    rail_sizes = [0] * rails
    for rail in rail_pattern:
        rail_sizes[rail] += 1

    rail_chunks = []
    start = 0
    for size in rail_sizes:
        rail_chunks.append(list(ciphertext[start:start + size]))
        start += size

    plaintext = []
    rail_counters = [0] * rails
    for rail in rail_pattern:
        plaintext.append(rail_chunks[rail][rail_counters[rail]])
        rail_counters[rail] += 1

    return "".join(plaintext)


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


def run_terminal_demo():
    RAILS = 3
    original_message = "MEET ME AT THE OLD BRIDGE AT MIDNIGHT"
    print(f"[Alice] Original message: {original_message}")

    alice_private_key, alice_public_key = generate_dsa_keys()

    encrypted_message = rail_fence_encrypt(original_message, RAILS)
    print(f"[Alice] Rail Fence-encrypted: {encrypted_message}")

    signature = sign_message(alice_private_key, encrypted_message)
    print(f"[Alice] Signed. Signature length: {len(signature)} bytes")

    is_valid = verify_signature(alice_public_key, encrypted_message, signature)
    print(f"[Bob] Signature valid? {is_valid}")

    if is_valid:
        decrypted_message = rail_fence_decrypt(encrypted_message, RAILS)
        print(f"[Bob] Decrypted message: {decrypted_message}")
    else:
        print("[Bob] Signature invalid! Discarding message.")


def run_streamlit_ui():
    st.set_page_config(page_title="DSA + Rail Fence", page_icon="🔐", layout="centered")
    st.title("🔐 DSA + Rail Fence Cipher")
    st.caption("Encrypt a message using the Rail Fence method and sign it with DSA.")

    @st.cache_resource
    def get_keys():
        return generate_dsa_keys()

    private_key, public_key = get_keys()

    message = st.text_area(
        "Plaintext message",
        value="MEET ME AT THE OLD BRIDGE AT MIDNIGHT",
        height=150,
    )
    rails = st.slider("Rail count", min_value=2, max_value=12, value=3)

    if st.button("Encrypt & Sign", use_container_width=True):
        if not message.strip():
            st.warning("Please enter a message first.")
        else:
            encrypted_message = rail_fence_encrypt(message, rails)
            signature = sign_message(private_key, encrypted_message)

            st.session_state["ciphertext"] = encrypted_message
            st.session_state["signature"] = signature
            st.session_state["rails"] = rails

            st.success("Message encrypted and signed successfully.")
            st.subheader("Encrypted message")
            st.code(encrypted_message, language="text")
            st.subheader("DSA signature")
            st.code(signature.hex(), language="text")

    if "ciphertext" in st.session_state:
        st.divider()
        st.subheader("Verification and Decryption")
        verify_input = st.text_area(
            "Ciphertext to verify",
            value=st.session_state["ciphertext"],
            height=150,
        )

        if st.button("Verify & Decrypt", use_container_width=True):
            signature = st.session_state["signature"]
            if verify_signature(public_key, verify_input, signature):
                st.success("Signature is valid.")
                decrypted_message = rail_fence_decrypt(verify_input, st.session_state.get("rails", rails))
                st.subheader("Recovered plaintext")
                st.info(decrypted_message)
            else:
                st.error("Signature is invalid. The message was not trusted.")


if __name__ == "__main__":
    if "streamlit" in sys.modules:
        run_streamlit_ui()
    else:
        run_terminal_demo()

    