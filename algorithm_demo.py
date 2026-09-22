import streamlit as st
from core.chacha20_engine import ChaCha20Engine
from core.elgamal_engine import ElGamalEngine

st.set_page_config(
    page_title="INS Cryptographic Demonstrator",
    page_icon="🔐",
    layout="wide"
)

# -------------------- STYLING --------------------

st.markdown("""
<style>

.main .block-container {
    max-width: 1100px !important;
    margin: auto !important;
    padding-top: 2rem !important;
}

.main-title {
    font-size: 30px;
    font-weight: 750;
    color: #f8fafc;
    margin-bottom: 4px;
}

.main-subtitle {
    font-size: 15px;
    color: #94a3b8;
    margin-bottom: 20px;
}

/* Algorithm selector */
.stTabs [data-baseweb="tab-list"] > div {
    width: 100% !important;
    display: flex !important;
}

.stTabs [data-baseweb="tab-list"] [role="tab"] {
    flex: 1 !important;
    justify-content: center !important;
    text-align: center !important;
    font-size: 20px !important;
    font-weight: 700 !important;
    padding: 18px 20px !important;
    min-height: 60px !important;
}

.stTabs [data-baseweb="tab-list"] [role="tab"][aria-selected="true"] {
    color: #ffffff !important;
}


/* Algorithm selector height */
[data-testid="stSegmentedControl"] button {
    min-height: 64px !important;
    font-size: 18px !important;
    font-weight: 700 !important;
}

h2 {
    font-size: 36px !important;
    font-weight: 750 !important;
    margin-top: 25px !important;
    margin-bottom: 8px !important;
}

.stMarkdown p {
    font-size: 16px;
}

label {
    font-size: 16px !important;
    font-weight: 600 !important;
}

.stButton > button {
    font-size: 15px !important;
    font-weight: 600 !important;
    min-height: 42px !important;
    border-radius: 8px !important;
}

h3 {
    font-size: 23px !important;
    font-weight: 700 !important;
}

</style>
""", unsafe_allow_html=True)


# -------------------- HEADER --------------------

st.markdown("""
<div class="main-title">🔐 INS Cryptographic Algorithm Demonstrator</div>
<div class="main-subtitle">
    Demonstration of ChaCha20-Poly1305 and ElGamal
</div>
""", unsafe_allow_html=True)

st.divider()
algorithm = st.segmented_control(
    label="",
    options=[
        "🔐  ChaCha20-Poly1305",
        "🔑  ElGamal"
    ],
    default="🔐  ChaCha20-Poly1305",
    width="stretch"
)

# ==================================================
# CHACHA20-POLY1305
# ==================================================

if algorithm == "🔐  ChaCha20-Poly1305":

    st.header("ChaCha20-Poly1305")
    st.write("Symmetric authenticated encryption")

    message = st.text_area(
        "Enter message",
        value="Hello, this is my INS project!",
        key="chacha_message"
    )

    # Buttons
    col1, col2, col3 = st.columns(3)

    with col1:
        generate_key = st.button(
            "🔑 Generate Key",
            key="generate_chacha_key",
            use_container_width=True
        )

    with col2:
        encrypt = st.button(
            "🔒 Encrypt",
            key="chacha_encrypt",
            use_container_width=True
        )

    with col3:
        decrypt = st.button(
            "🔓 Decrypt",
            key="chacha_decrypt",
            use_container_width=True
        )

    # Generate key
    if generate_key:
        st.session_state.chacha_key = ChaCha20Engine.generate_key()
        st.session_state.chacha_nonce = ChaCha20Engine.generate_nonce()
        st.success("256-bit key generated successfully.")

    if "chacha_key" in st.session_state:
        st.info("A 256-bit ChaCha20 key is ready.")

    # Encrypt
    if encrypt:
        if "chacha_key" not in st.session_state:
            st.error("Generate a key first.")
        else:
            ciphertext = ChaCha20Engine.encrypt(
                message.encode(),
                st.session_state.chacha_key,
                st.session_state.chacha_nonce
            )

            st.session_state.chacha_ciphertext = ciphertext
            st.success("Message encrypted successfully!")

    if "chacha_ciphertext" in st.session_state:
        st.subheader("Ciphertext")
        st.code(
            st.session_state.chacha_ciphertext.hex(),
            language="text"
        )

    # Decrypt
    if decrypt:
        if "chacha_ciphertext" not in st.session_state:
            st.error("Encrypt a message first.")
        else:
            decrypted = ChaCha20Engine.decrypt(
                st.session_state.chacha_ciphertext,
                st.session_state.chacha_key,
                st.session_state.chacha_nonce
            )

            st.subheader("Decrypted Message")
            st.success(decrypted.decode())


# ==================================================
# ELGAMAL
# ==================================================

if algorithm == "🔑  ElGamal":

    st.header("ElGamal")
    st.write("Asymmetric public-key encryption")

    message = st.text_area(
        "Enter message",
        value="Hello, this is my INS project!",
        key="elgamal_message"
    )

    # Buttons
    col1, col2, col3 = st.columns(3)

    with col1:
        generate_keys = st.button(
            "🔑 Generate Keys",
            key="elgamal_keys",
            use_container_width=True
        )

    with col2:
        encrypt = st.button(
            "🔒 Encrypt",
            key="elgamal_encrypt",
            use_container_width=True
        )

    with col3:
        decrypt = st.button(
            "🔓 Decrypt",
            key="elgamal_decrypt",
            use_container_width=True
        )

    # Generate keys
    if generate_keys:
        private_key, public_key = ElGamalEngine.generate_keys()

        st.session_state.elgamal_private = private_key
        st.session_state.elgamal_public = public_key

        st.success("ElGamal public/private key pair generated.")

    if "elgamal_public" in st.session_state:
        st.subheader("Public Key")
        st.code(
            str(st.session_state.elgamal_public),
            language="text"
        )

    # Encrypt
    if encrypt:
        if "elgamal_public" not in st.session_state:
            st.error("Generate keys first.")
        else:
            ciphertext = ElGamalEngine.encrypt(
                message.encode(),
                st.session_state.elgamal_public
            )

            st.session_state.elgamal_ciphertext = ciphertext
            st.success("Message encrypted successfully!")

    if "elgamal_ciphertext" in st.session_state:
        st.subheader("Ciphertext")

        c1, c2 = st.session_state.elgamal_ciphertext

        st.code(
            f"c1 = {c1}\n\nc2 = {c2}",
            language="text"
        )

    # Decrypt
    if decrypt:
        if "elgamal_ciphertext" not in st.session_state:
            st.error("Encrypt a message first.")
        else:
            decrypted = ElGamalEngine.decrypt(
                st.session_state.elgamal_ciphertext,
                st.session_state.elgamal_private
            )

            st.subheader("Decrypted Message")
            st.success(decrypted.decode())