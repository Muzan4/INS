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


# CAESAR + DSA SIGNATURE DEMO

st.divider()
st.title("Caesar Cipher + DSA Signature")
st.write(
    "Encrypt a message with a Caesar shift, sign the encrypted text with DSA, "
    "and verify the signature before decrypting it."
)


@st.cache_resource
def generate_dsa_keys():
    private_key = dsa.generate_private_key(key_size=2048)
    return private_key, private_key.public_key()


def caesar_encrypt(plaintext: str, shift: int) -> str:
    encrypted = []
    for char in plaintext:
        if char.isupper():
            encrypted.append(chr((ord(char) - ord("A") + shift) % 26 + ord("A")))
        elif char.islower():
            encrypted.append(chr((ord(char) - ord("a") + shift) % 26 + ord("a")))
        else:
            encrypted.append(char)
    return "".join(encrypted)


def caesar_decrypt(ciphertext: str, shift: int) -> str:
    return caesar_encrypt(ciphertext, -shift)


def sign_message(private_key, message: str) -> bytes:
    return private_key.sign(message.encode(), hashes.SHA256())


def verify_signature(public_key, message: str, signature: bytes) -> bool:
    try:
        public_key.verify(signature, message.encode(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False


dsa_private_key, dsa_public_key = generate_dsa_keys()
caesar_message = st.text_area(
    "Message for Caesar + DSA",
    placeholder="Enter a message to encrypt and sign...",
    height=120,
    key="caesar_message",
)
caesar_shift = st.number_input(
    "Caesar shift",
    min_value=-25,
    max_value=25,
    value=5,
    step=1,
    key="caesar_shift",
)

if st.button("Encrypt and sign", use_container_width=True, key="caesar_encrypt"):
    if not caesar_message.strip():
        st.warning("Please enter a message first.")
    else:
        caesar_ciphertext = caesar_encrypt(caesar_message, caesar_shift)
        caesar_signature = sign_message(dsa_private_key, caesar_ciphertext)
        st.session_state["caesar_ciphertext"] = caesar_ciphertext
        st.session_state["caesar_signature"] = caesar_signature
        st.session_state["caesar_shift_used"] = caesar_shift
        st.success("Message encrypted and signed successfully.")

if "caesar_ciphertext" in st.session_state:
    st.markdown("#### Encrypted message")
    st.code(st.session_state["caesar_ciphertext"], language="text")
    st.caption(
        f"DSA signature ({len(st.session_state['caesar_signature'])} bytes)"
    )
    st.code(st.session_state["caesar_signature"].hex(), language="text")

    tampered_ciphertext = st.text_area(
        "Ciphertext to verify",
        value=st.session_state["caesar_ciphertext"],
        height=100,
        key="caesar_verify_input",
    )

    if st.button(
        "Verify signature and decrypt",
        use_container_width=True,
        key="caesar_verify",
    ):
        signature_valid = verify_signature(
            dsa_public_key,
            tampered_ciphertext,
            st.session_state["caesar_signature"],
        )
        if signature_valid:
            decrypted_message = caesar_decrypt(
                tampered_ciphertext,
                st.session_state["caesar_shift_used"],
            )
            st.success("Signature valid. Message decrypted successfully.")
            st.info(decrypted_message)
        else:
            st.error("Signature invalid. The message was modified or is not authentic.")
