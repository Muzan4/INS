import streamlit as st
import base64
import json
import os

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ---------------------------------------------------------
# Configuration
# ---------------------------------------------------------

st.set_page_config(
    page_title="ECC + AES Encryption",
    page_icon="🔐",
    layout="wide"
)

st.title("🔐 ECC + AES Encryption")
st.caption("ECDH for key exchange • HKDF for key derivation • AES-256-GCM for encryption")


def generate_ecc_keypair():
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()
    return private_key, public_key


def serialize_private_key(private_key):
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode()


def serialize_public_key(public_key):
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def load_private_key(pem):
    return serialization.load_pem_private_key(
        pem.encode(),
        password=None
    )


def load_public_key(pem):
    return serialization.load_pem_public_key(
        pem.encode()
    )


def derive_aes_key(private_key, peer_public_key):
    shared_secret = private_key.exchange(
        ec.ECDH(),
        peer_public_key
    )

    aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"ECC-AES-Encryption"
    ).derive(shared_secret)

    return aes_key


def encrypt_message(message, aes_key):
    nonce = os.urandom(12)

    aes = AESGCM(aes_key)
    ciphertext = aes.encrypt(
        nonce,
        message.encode("utf-8"),
        None
    )

    return nonce, ciphertext


def decrypt_message(nonce, ciphertext, aes_key):
    aes = AESGCM(aes_key)

    plaintext = aes.decrypt(
        nonce,
        ciphertext,
        None
    )

    return plaintext.decode("utf-8")


def create_package(nonce, ciphertext):
    package = {
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode()
    }

    return json.dumps(package, indent=2)


def parse_package(package):
    data = json.loads(package)

    nonce = base64.b64decode(data["nonce"])
    ciphertext = base64.b64decode(data["ciphertext"])

    return nonce, ciphertext


if "alice_private" not in st.session_state:
    st.session_state.alice_private = None

if "alice_public" not in st.session_state:
    st.session_state.alice_public = None

if "bob_private" not in st.session_state:
    st.session_state.bob_private = None

if "bob_public" not in st.session_state:
    st.session_state.bob_public = None

if "encrypted_package" not in st.session_state:
    st.session_state.encrypted_package = ""

#Sidebar
with st.sidebar:
    st.header("⚙️ Settings")

    curve = st.selectbox(
        "ECC Curve",
        ["SECP256R1"]
    )

    st.info(
        "ECC is used for ECDH key agreement. "
        "AES-256-GCM encrypts and authenticates the actual message."
    )

    if st.button("🗑️ Reset Everything"):
        for key in list(st.session_state.keys()):
            del st.session_state[key]
        st.rerun()


#Key Generation
st.header("1️⃣ Generate ECC Key Pairs")

col1, col2 = st.columns(2)

with col1:
    st.subheader("Alice")

    if st.button("Generate Alice Keys", use_container_width=True):
        private_key, public_key = generate_ecc_keypair()

        st.session_state.alice_private = private_key
        st.session_state.alice_public = public_key

        st.success("Alice key pair generated.")

with col2:
    st.subheader("Bob")

    if st.button("Generate Bob Keys", use_container_width=True):
        private_key, public_key = generate_ecc_keypair()

        st.session_state.bob_private = private_key
        st.session_state.bob_public = public_key

        st.success("Bob key pair generated.")


#Display Publlic Keys
if (
    st.session_state.alice_public is not None
    and st.session_state.bob_public is not None
):
    st.header("2️⃣ ECC Public Keys")

    col1, col2 = st.columns(2)

    alice_public_pem = serialize_public_key(
        st.session_state.alice_public
    )

    bob_public_pem = serialize_public_key(
        st.session_state.bob_public
    )

    with col1:
        st.subheader("Alice Public Key")
        st.code(alice_public_pem, language="text")

    with col2:
        st.subheader("Bob Public Key")
        st.code(bob_public_pem, language="text")


#Shared Key
if (
    st.session_state.alice_private is not None
    and st.session_state.bob_private is not None
    and st.session_state.alice_public is not None
    and st.session_state.bob_public is not None
):
    st.header("3️⃣ ECDH Shared Secret")

    alice_aes_key = derive_aes_key(
        st.session_state.alice_private,
        st.session_state.bob_public
    )

    bob_aes_key = derive_aes_key(
        st.session_state.bob_private,
        st.session_state.alice_public
    )

    if alice_aes_key == bob_aes_key:
        st.success("✅ Alice and Bob derived the same AES-256 key.")
    else:
        st.error("❌ Shared keys do not match.")

    with st.expander("Show derived AES key"):
        st.code(
            base64.b64encode(alice_aes_key).decode(),
            language="text"
        )

    st.caption(
        "In a real application, do not display or log the derived AES key."
    )


#Encryption
st.header("4️⃣ Encrypt Message")

message = st.text_area(
    "Enter message",
    placeholder="Type your secret message here...",
    height=150
)

if st.button(
    "🔒 Encrypt",
    type="primary",
    use_container_width=True
):

    if st.session_state.alice_private is None:
        st.error("Generate Alice's key pair first.")
    elif st.session_state.bob_public is None:
        st.error("Generate Bob's key pair first.")
    elif not message:
        st.warning("Please enter a message.")
    else:
        try:
            aes_key = derive_aes_key(
                st.session_state.alice_private,
                st.session_state.bob_public
            )

            nonce, ciphertext = encrypt_message(
                message,
                aes_key
            )

            package = create_package(
                nonce,
                ciphertext
            )

            st.session_state.encrypted_package = package

            st.success("✅ Message encrypted successfully.")

        except Exception as e:
            st.error(f"Encryption failed: {e}")


if st.session_state.encrypted_package:
    st.subheader("Encrypted Package")

    st.code(
        st.session_state.encrypted_package,
        language="json"
    )

    st.download_button(
        "⬇️ Download Encrypted Package",
        data=st.session_state.encrypted_package,
        file_name="encrypted_message.json",
        mime="application/json",
        use_container_width=True
    )


#Decryption
st.header("5️⃣ Decrypt Message")

encrypted_input = st.text_area(
    "Paste encrypted package",
    value=st.session_state.encrypted_package,
    placeholder='{"nonce": "...", "ciphertext": "..."}',
    height=200
)

if st.button(
    "🔓 Decrypt",
    use_container_width=True
):

    if st.session_state.bob_private is None:
        st.error("Generate Bob's key pair first.")

    elif st.session_state.alice_public is None:
        st.error("Alice's public key is required.")

    elif not encrypted_input:
        st.warning("Please provide an encrypted package.")

    else:
        try:
            nonce, ciphertext = parse_package(
                encrypted_input
            )

            aes_key = derive_aes_key(
                st.session_state.bob_private,
                st.session_state.alice_public
            )

            plaintext = decrypt_message(
                nonce,
                ciphertext,
                aes_key
            )

            st.success("✅ Message decrypted successfully.")

            st.subheader("Decrypted Message")

            st.text_area(
                "Plaintext",
                value=plaintext,
                height=150
            )

        except Exception:
            st.error(
                "❌ Decryption failed. "
                "The ciphertext may be corrupted, the keys may not match, "
                "or the message may have been modified."
            )


# ---------------------------------------------------------
# How it works
# ---------------------------------------------------------

with st.expander("📚 How ECC + AES works"):

    st.markdown("""
### Encryption flow

```text
Alice Private Key
       +
Bob Public Key
       │
       ▼
     ECDH
       │
       ▼
 Shared Secret
       │
       ▼
      HKDF
       │
       ▼
 AES-256 Key
       │
       ▼
  AES-256-GCM
       │
       ▼
 Ciphertext + Nonce
""")
