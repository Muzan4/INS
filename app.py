import streamlit as st
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import dsa
from cryptography.exceptions import InvalidSignature
import os

st.set_page_config(
    page_title="DH + AES Hybrid Encryption",
    page_icon="🔐",
    layout="centered"
)

st.title("🔐 Diffie-Hellman + AES")
st.subheader("Hybrid Encryption System")

st.write(
    "Secure message encryption using Diffie-Hellman key exchange "
    "and AES-256-GCM encryption."
)

# KEY GENERATION

@st.cache_resource
def generate_keys():

    parameters = dh.generate_parameters(
        generator=2,
        key_size=2048
    )

    sender_private_key = parameters.generate_private_key()
    sender_public_key = sender_private_key.public_key()

    receiver_private_key = parameters.generate_private_key()
    receiver_public_key = receiver_private_key.public_key()

    # Generate shared secrets
    sender_shared_secret = sender_private_key.exchange(
        receiver_public_key
    )

    receiver_shared_secret = receiver_private_key.exchange(
        sender_public_key
    )

    shared_secret_match = (
        sender_shared_secret == receiver_shared_secret
    )

    # Derive AES keys
    sender_aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"DH-AES-Hybrid"
    ).derive(sender_shared_secret)

    receiver_aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"DH-AES-Hybrid"
    ).derive(receiver_shared_secret)

    aes_key_match = (
        sender_aes_key == receiver_aes_key
    )

    return (
        sender_aes_key,
        receiver_aes_key,
        shared_secret_match,
        aes_key_match
    )


(
    sender_aes_key,
    receiver_aes_key,
    shared_secret_match,
    aes_key_match
) = generate_keys()


# KEY STATUS

st.markdown("### 🔑 Key Exchange Status")

col1, col2 = st.columns(2)

with col1:
    if shared_secret_match:
        st.success("✓ Shared Secret Matched")
    else:
        st.error("✗ Shared Secret Mismatch")

with col2:
    if aes_key_match:
        st.success("✓ AES Keys Matched")
    else:
        st.error("✗ AES Key Mismatch")


st.divider()

# MESSAGE INPUT

st.markdown("### ✉️ Enter Message")

message = st.text_area(
    "Message to encrypt",
    placeholder="Enter your secret message here...",
    height=120
)


# ENCRYPTION

if st.button("🔒 Encrypt Message", use_container_width=True):

    if message.strip() == "":
        st.warning("Please enter a message first.")

    else:
        
        message_bytes = message.encode()
        nonce = os.urandom(12)
        aes = AESGCM(sender_aes_key)

        ciphertext = aes.encrypt(
            nonce,
            message_bytes,
            None
        )

        st.session_state["ciphertext"] = ciphertext
        st.session_state["nonce"] = nonce

        st.success("✓ Message encrypted successfully!")

        st.markdown("### 🔐 Encrypted Ciphertext")

        st.code(
            ciphertext.hex(),
            language="text"
        )

        st.caption(
            "The ciphertext above is hexadecimal representation of the encrypted message."
        )

# DECRYPTION

if "ciphertext" in st.session_state:

    st.divider()

    st.markdown("### 🔓 Decryption")

    if st.button("🔓 Decrypt Message", use_container_width=True):

        ciphertext = st.session_state["ciphertext"]
        nonce = st.session_state["nonce"]

        aes_decrypt = AESGCM(receiver_aes_key)

        try:

            decrypted_message = aes_decrypt.decrypt(
                nonce,
                ciphertext,
                None
            )

            st.success("✓ Message decrypted successfully!")

            st.markdown("### 💬 Decrypted Message")

            st.info(
                decrypted_message.decode()
            )

        except Exception:
            st.error(
                "Decryption failed. The ciphertext may have been modified."
            )


# INFORMATION

st.divider()

with st.expander("ℹ️ How does this work?"):

    st.write("""
    **1. Diffie-Hellman Key Exchange**

    Sender and receiver generate private and public keys.
    Their private/public key combinations produce the same shared secret.

    **2. HKDF**

    The shared secret is passed through HKDF-SHA256 to derive a
    256-bit AES encryption key.

    **3. AES-256-GCM**

    The sender encrypts the message using AES-GCM and a random nonce.

    **4. Decryption**

    The receiver uses the same derived AES key and nonce to decrypt
    the ciphertext and recover the original message.
    """)


