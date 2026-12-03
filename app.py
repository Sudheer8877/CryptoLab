
import json
import base64
import secrets
import string
import streamlit as st

from modules.hashing import hash_text, hash_file

from modules.aes import (
    generate_key,
    encrypt_data,
    decrypt_data,
    encrypt_cbc,
    decrypt_cbc,
    encrypt_classic_mode,
    decrypt_classic_mode
)

from modules.rsa import (
    generate_rsa_keys,
    encrypt_rsa,
    decrypt_rsa
)

from modules.ecc import (
    generate_ecc_keys,
    encrypt_ecc,
    decrypt_ecc
)

from modules.cmac import (
    generate_cmac,
    verify_cmac
)

from modules.signatures import (
    SUPPORTED_SIGNATURE_ALGORITHMS,
    generate_signature_keys,
    sign_data,
    verify_signature
)


# ==================================================
# PAGE CONFIGURATION
# ==================================================

st.set_page_config(
    page_title="CryptoLab",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded"
)


# ==================================================
# CUSTOM STYLING
# ==================================================

st.markdown("""
<style>
    .stApp {
        background-color: #0B1020;
    }

    h1 {
        color: #A78BFA;
    }

    .subtitle {
        color: #94A3B8;
        font-size: 17px;
    }

    div[data-testid="stMetric"] {
        background-color: #151C30;
        border: 1px solid #303B55;
        padding: 18px;
        border-radius: 12px;
    }

    div[data-testid="stTabs"] button {
        color: #A78BFA;
    }
</style>
""", unsafe_allow_html=True)


# ==================================================
# HELPER: GENERATE CMAC KEY
# ==================================================

def create_cmac_key(key_size, key_format):

    raw_key = secrets.token_bytes(key_size // 8)

    if key_format == "Base64":
        return base64.b64encode(raw_key).decode("utf-8")

    elif key_format == "Hex":
        return raw_key.hex()

    elif key_format == "UTF-8":
        alphabet = string.ascii_letters + string.digits
        return "".join(
            secrets.choice(alphabet)
            for _ in range(key_size // 8)
        )


# ==================================================
# SIDEBAR NAVIGATION
# ==================================================

st.sidebar.title("🔐 CryptoLab")
st.sidebar.caption("Cryptography Toolkit")

page = st.sidebar.radio(
    "Navigation",
    [
        "Dashboard",
        "Hashing",
        "AES Encryption",
        "RSA",
        "ECC",
        "CMAC",
        "Digital Signatures"
    ]
)


# ==================================================
# DASHBOARD
# ==================================================

if page == "Dashboard":

    st.title("🔐 Welcome to CryptoLab")

    st.markdown(
        '<p class="subtitle">Your all-in-one cryptography workspace</p>',
        unsafe_allow_html=True
    )

    st.divider()

    col1, col2, col3 = st.columns(3)

    col1.metric("Modules", "6")
    col2.metric("Security Toolkit", "Active")
    col3.metric("Platform", "Python")

    st.subheader("Cryptographic Operations")

    col1, col2 = st.columns(2)

    with col1:
        st.info("🔑 **Hashing**\n\nGenerate SHA cryptographic digests.")
        st.info("🔒 **AES Encryption**\n\nEncrypt and decrypt messages.")
        st.info("🗝️ **RSA**\n\nPublic and private key cryptography.")

    with col2:
        st.info("📈 **ECC**\n\nElliptic curve key exchange and encryption.")
        st.info("🛡️ **CMAC**\n\nMessage authentication and verification.")
        st.info("✍️ **Digital Signatures**\n\nSign and verify messages using RSA-PSS, ECDSA and Ed25519.")

    st.divider()

    st.caption("CryptoLab | Educational Cryptography Toolkit")


# ==================================================
# HASHING MODULE
# ==================================================

elif page == "Hashing":

    st.title("🔐 Hash Generator")
    st.caption("Generate SHA cryptographic hashes from text or files.")

    st.divider()

    algorithm = st.selectbox(
        "Select Hashing Algorithm",
        ["SHA-256", "SHA-384", "SHA-512"]
    )

    input_type = st.radio(
        "Choose Input Type",
        ["Text Input", "File Upload"],
        horizontal=True
    )

    if input_type == "Text Input":

        text_input = st.text_area(
            "Enter Text",
            placeholder="Enter your message here...",
            height=150
        )

        if st.button("Generate Hash", type="primary"):

            if not text_input:
                st.warning("Please enter some text.")

            else:

                try:
                    result = hash_text(text_input, algorithm)

                    st.success("Hash generated successfully!")

                    st.subheader("Hash Output")
                    st.code(result)

                    st.caption(
                        f"Algorithm: {algorithm} | "
                        f"Digest length: {len(result) * 4} bits"
                    )

                    st.download_button(
                        "Download Hash",
                        data=result,
                        file_name="crypto_hash.txt",
                        mime="text/plain"
                    )

                except Exception as error:
                    st.error(f"Hashing failed: {error}")

    else:

        uploaded_file = st.file_uploader("Upload a file")

        if uploaded_file is not None:

            st.write("File:", uploaded_file.name)
            st.write("Size:", f"{uploaded_file.size:,} bytes")

            if st.button("Generate File Hash", type="primary"):

                try:
                    result = hash_file(uploaded_file, algorithm)

                    st.success("File hash generated!")

                    st.subheader("Hash Output")
                    st.code(result)

                    st.download_button(
                        "Download Hash",
                        data=result,
                        file_name="file_hash.txt",
                        mime="text/plain"
                    )

                except Exception as error:
                    st.error(f"File hashing failed: {error}")


# ==================================================
# AES ENCRYPTION MODULE
# ==================================================

elif page == "AES Encryption":

    st.title("🔐 AES Encryption & Decryption")
    st.caption("Advanced Encryption Standard | Six Operating Modes")

    st.divider()

    col1, col2 = st.columns(2)

    with col1:
        aes_mode = st.selectbox(
            "Select AES Mode",
            [
                "AES-GCM",
                "AES-CBC",
                "AES-ECB",
                "AES-CTR",
                "AES-CFB",
                "AES-OFB"
            ],
            key="aes_mode_selection"
        )

    with col2:
        key_format = st.selectbox(
            "Select Key Format",
            ["Base64", "Hex", "UTF-8"],
            key="aes_key_format"
        )

    key_size = st.selectbox(
        "AES Key Size",
        [128, 192, 256],
        index=2,
        format_func=lambda x: f"AES-{x}",
        key="aes_key_size"
    )

    data_format = st.selectbox(
        "Ciphertext & Parameters Format",
        ["Base64", "Hex"],
        key="aes_data_format"
    )

    if aes_mode == "AES-GCM":

        st.success(
            "GCM provides authenticated encryption. "
            "Recommended for new applications."
        )

    elif aes_mode == "AES-CBC":

        st.info(
            "CBC uses PKCS7 padding and HMAC-SHA256 authentication."
        )

    elif aes_mode == "AES-ECB":

        st.error(
            "ECB is for educational use only. "
            "It reveals patterns and does not authenticate ciphertext."
        )

    else:

        st.warning(
            f"{aes_mode} does not authenticate ciphertext. "
            "Use GCM for sensitive information."
        )

    st.divider()

    tab1, tab2 = st.tabs([
        "🔒 Encryption",
        "🔓 Decryption"
    ])

    with tab1:

        st.subheader("Encrypt Your Message")

        if st.button("Generate Secure Key", key="aes_generate_key"):

            st.session_state["aes_encrypt_key_input"] = generate_key(
                key_size,
                key_format
            )

            st.success("New AES key generated!")

        key = st.text_input(
            f"AES Secret Key ({key_format})",
            type="password",
            key="aes_encrypt_key_input"
        )

        plaintext = st.text_area(
            "Enter Plaintext",
            height=130,
            placeholder="Enter your secret message...",
            key="aes_plaintext_input"
        )

        if aes_mode in ["AES-GCM", "AES-CBC"]:

            aad = st.text_input(
                "Additional Authenticated Data (Optional)",
                key="encrypt_aad"
            )

        else:
            aad = ""

        if st.button("Encrypt Message", type="primary", key="aes_encrypt_button"):

            if not plaintext:
                st.warning("Please enter plaintext.")

            elif not key:
                st.warning("Please generate or enter an AES key.")

            else:

                try:

                    if aes_mode == "AES-GCM":

                        result = encrypt_data(
                            plaintext,
                            key,
                            aad,
                            key_format,
                            data_format=data_format
                        )

                    elif aes_mode == "AES-CBC":

                        result = encrypt_cbc(
                            plaintext,
                            key,
                            aad,
                            key_format,
                            data_format=data_format
                        )

                    else:

                        classic_mode = aes_mode.replace("AES-", "")

                        result = encrypt_classic_mode(
                            plaintext,
                            key,
                            classic_mode,
                            key_format,
                            data_format=data_format
                        )

                    st.success("Encryption successful!")

                    st.subheader("Encryption Output")

                    st.write(f"Ciphertext ({data_format})")
                    st.code(result["ciphertext"])

                    if aes_mode == "AES-GCM":

                        st.write(f"Nonce ({data_format})")
                        st.code(result["nonce"])

                    elif aes_mode == "AES-CBC":

                        st.write(f"Salt ({data_format})")
                        st.code(result["salt"])

                        st.write(f"Initialization Vector ({data_format})")
                        st.code(result["iv"])

                        st.write(f"HMAC-SHA256 Authentication Tag ({data_format})")
                        st.code(result["tag"])

                    elif aes_mode == "AES-ECB":

                        st.info("ECB does not use an IV or nonce.")

                    else:

                        st.write(f"Initialization Vector / Counter ({data_format})")
                        st.code(result["iv"])

                    if aes_mode in ["AES-GCM", "AES-CBC"]:

                        st.info(
                            "Keep your secret key safe. "
                            "It is not included in the JSON export."
                        )

                    else:

                        st.warning(
                            "This mode does not authenticate ciphertext."
                        )

                    export_data = {
                        "algorithm": aes_mode,
                        "key_format": key_format,
                        "data_format": data_format,
                        "aad": aad,
                        **result
                    }

                    json_output = json.dumps(
                        export_data,
                        indent=4
                    )

                    st.download_button(
                        "Download Encryption Parameters",
                        data=json_output,
                        file_name="cryptolab_encryption.json",
                        mime="application/json"
                    )

                except Exception as error:
                    st.error(f"Encryption failed: {error}")

    with tab2:

        st.subheader("Decrypt Your Message")

        uploaded_json = st.file_uploader(
            "Upload Encryption Parameters (JSON)",
            type=["json"],
            key="decrypt_json_upload"
        )

        imported_data = None
        json_invalid = False

        supported_algorithms = [
            "AES-GCM",
            "AES-CBC",
            "AES-ECB",
            "AES-CTR",
            "AES-CFB",
            "AES-OFB"
        ]

        if uploaded_json is not None:

            try:

                imported_data = json.loads(
                    uploaded_json.getvalue().decode("utf-8")
                )

                if not isinstance(imported_data, dict):
                    raise ValueError("Invalid JSON structure")

                active_mode = imported_data.get("algorithm")

                if active_mode not in supported_algorithms:
                    raise ValueError("Unsupported AES mode")

                active_format = imported_data.get("key_format")

                if active_format not in ["Base64", "Hex", "UTF-8"]:
                    raise ValueError("Unsupported key format")

                active_data_format = imported_data.get("data_format", "Base64")

                if active_data_format not in ["Base64", "Hex"]:
                    raise ValueError("Unsupported ciphertext format")

                if not isinstance(imported_data.get("aad", ""), str):
                    raise ValueError("Invalid AAD")

                required_fields = ["ciphertext"]

                if active_mode == "AES-GCM":
                    required_fields.append("nonce")

                elif active_mode == "AES-CBC":
                    required_fields.extend(["salt", "iv", "tag"])

                elif active_mode != "AES-ECB":
                    required_fields.append("iv")

                for field in required_fields:

                    value = imported_data.get(field)

                    if not isinstance(value, str) or not value:
                        raise ValueError(f"Missing or invalid field: {field}")

                if active_mode == "AES-ECB" and imported_data.get("iv") is not None:
                    raise ValueError("ECB must not contain an IV")

                st.success("Encryption file loaded successfully!")

                st.info(
                    f"Detected Mode: {active_mode} | "
                    f"Key Format: {active_format} | "
                    f"Ciphertext Format: {active_data_format}"
                )

            except Exception:

                st.error("Invalid encryption JSON file.")

                imported_data = None
                json_invalid = True

        if imported_data is not None:

            active_mode = imported_data["algorithm"]
            active_format = imported_data["key_format"]
            active_data_format = imported_data.get("data_format", "Base64")

            ciphertext = imported_data["ciphertext"]
            aad_value = imported_data.get("aad", "")

            nonce = imported_data.get("nonce")
            salt = imported_data.get("salt")
            iv = imported_data.get("iv")
            tag = imported_data.get("tag")

        elif not json_invalid:

            st.divider()
            st.write("Or enter encryption parameters manually.")

            active_mode = aes_mode
            active_format = key_format

            active_data_format = st.selectbox(
                "Ciphertext & Parameters Input Format",
                ["Base64", "Hex"],
                key="aes_manual_data_format"
            )

            ciphertext = st.text_area(
                f"Enter Ciphertext ({active_data_format})",
                height=100,
                key="manual_aes_ciphertext"
            )

            if active_mode in ["AES-GCM", "AES-CBC"]:

                aad_value = st.text_input(
                    "Additional Authenticated Data",
                    key="decrypt_aad"
                )

            else:
                aad_value = ""

            nonce = None
            salt = None
            iv = None
            tag = None

            if active_mode == "AES-GCM":

                nonce = st.text_input(
                    f"Enter Nonce ({active_data_format})",
                    key="manual_aes_nonce"
                )

            elif active_mode == "AES-CBC":

                salt = st.text_input(
                    f"Enter Salt ({active_data_format})",
                    key="manual_aes_salt"
                )

                iv = st.text_input(
                    f"Enter Initialization Vector ({active_data_format})",
                    key="manual_aes_iv"
                )

                tag = st.text_input(
                    f"Enter HMAC Authentication Tag ({active_data_format})",
                    key="manual_aes_tag"
                )

            elif active_mode != "AES-ECB":

                iv = st.text_input(
                    f"Enter IV / Counter ({active_data_format})",
                    key="manual_aes_classic_iv"
                )

        if imported_data is not None or not json_invalid:

            decrypt_key = st.text_input(
                f"AES Secret Key ({active_format})",
                type="password",
                key="smart_decrypt_key"
            )

            if st.button("Decrypt Message", type="primary", key="aes_decrypt_button"):

                if not decrypt_key or not ciphertext:

                    st.warning("Please provide the secret key and ciphertext.")

                else:

                    try:

                        if active_mode == "AES-GCM":

                            if not nonce:
                                raise ValueError("Nonce is required.")

                            plaintext = decrypt_data(
                                ciphertext,
                                nonce,
                                decrypt_key,
                                aad_value,
                                active_format,
                                data_format=active_data_format
                            )

                            st.success("GCM authentication successful!")

                        elif active_mode == "AES-CBC":

                            if not all([salt, iv, tag]):
                                raise ValueError("Salt, IV and tag are required.")

                            plaintext = decrypt_cbc(
                                ciphertext,
                                salt,
                                iv,
                                tag,
                                decrypt_key,
                                aad_value,
                                active_format,
                                data_format=active_data_format
                            )

                            st.success("CBC authentication successful!")

                        else:

                            classic_mode = active_mode.replace("AES-", "")

                            plaintext = decrypt_classic_mode(
                                ciphertext,
                                decrypt_key,
                                classic_mode,
                                iv,
                                active_format,
                                data_format=active_data_format
                            )

                            st.warning(
                                "Decryption completed without integrity verification."
                            )

                        st.subheader("Decrypted Plaintext")

                        st.text_area(
                            "Original Message",
                            value=plaintext,
                            height=150,
                            key="aes_decrypted_output"
                        )

                    except Exception:
                        st.error(
                            "Decryption failed. Check the key, ciphertext "
                            "and encryption parameters."
                        )


# ==================================================
# RSA MODULE
# ==================================================

elif page == "RSA":

    st.title("🔐 RSA Encryption")
    st.caption("Asymmetric encryption using RSA-OAEP with SHA-256")

    tab1, tab2, tab3 = st.tabs([
        "Key Generation",
        "Encryption",
        "Decryption"
    ])

    with tab1:

        st.subheader("Generate RSA Key Pair")

        rsa_key_size = st.selectbox(
            "RSA Key Size",
            [2048, 3072, 4096],
            index=0,
            key="rsa_key_size"
        )

        if st.button("Generate RSA Keys", key="generate_rsa"):

            with st.spinner("Generating RSA key pair..."):

                keys = generate_rsa_keys(rsa_key_size)

                st.session_state["rsa_public_key"] = keys["public_key"]
                st.session_state["rsa_private_key"] = keys["private_key"]

            st.success("RSA key pair generated successfully!")

        if "rsa_public_key" in st.session_state:

            st.subheader("Public Key")

            st.text_area(
                "RSA Public Key",
                value=st.session_state["rsa_public_key"],
                height=180,
                key="rsa_public_display"
            )

            st.download_button(
                "Download Public Key",
                data=st.session_state["rsa_public_key"],
                file_name="rsa_public_key.pem",
                mime="application/x-pem-file"
            )

            st.subheader("Private Key")

            st.text_area(
                "RSA Private Key",
                value=st.session_state["rsa_private_key"],
                height=220,
                key="rsa_private_display"
            )

            st.download_button(
                "Download Private Key",
                data=st.session_state["rsa_private_key"],
                file_name="rsa_private_key.pem",
                mime="application/x-pem-file"
            )

            st.warning("Keep your private key confidential.")

    with tab2:

        st.subheader("RSA Encryption")

        public_key_input = st.text_area(
            "Enter RSA Public Key",
            value=st.session_state.get("rsa_public_key", ""),
            height=180,
            key="rsa_encrypt_public"
        )

        plaintext = st.text_area(
            "Enter Plaintext",
            placeholder="Enter your message...",
            key="rsa_plaintext"
        )

        if st.button("Encrypt Message", key="rsa_encrypt_button"):

            if not public_key_input.strip():
                st.error("Please enter an RSA public key.")

            elif not plaintext:
                st.error("Please enter plaintext.")

            else:

                try:

                    ciphertext = encrypt_rsa(
                        plaintext,
                        public_key_input
                    )

                    st.session_state["rsa_ciphertext"] = ciphertext

                    st.success("Encryption successful!")

                except Exception as error:
                    st.error(f"Encryption failed: {error}")

        if "rsa_ciphertext" in st.session_state:

            st.text_area(
                "Encrypted Ciphertext (Base64)",
                value=st.session_state["rsa_ciphertext"],
                height=150,
                key="rsa_ciphertext_display"
            )

            st.download_button(
                "Download Ciphertext",
                data=st.session_state["rsa_ciphertext"],
                file_name="rsa_ciphertext.txt",
                mime="text/plain"
            )

    with tab3:

        st.subheader("RSA Decryption")

        private_key_input = st.text_area(
            "Enter RSA Private Key",
            value=st.session_state.get("rsa_private_key", ""),
            height=220,
            key="rsa_decrypt_private"
        )

        ciphertext_input = st.text_area(
            "Enter Base64 Ciphertext",
            placeholder="Paste encrypted ciphertext...",
            height=150,
            key="rsa_decrypt_ciphertext"
        )

        if st.button("Decrypt Message", key="rsa_decrypt_button"):

            if not private_key_input.strip():
                st.error("Please enter an RSA private key.")

            elif not ciphertext_input.strip():
                st.error("Please enter ciphertext.")

            else:

                try:

                    decrypted_text = decrypt_rsa(
                        ciphertext_input.strip(),
                        private_key_input
                    )

                    st.success("Decryption successful!")

                    st.text_area(
                        "Decrypted Plaintext",
                        value=decrypted_text,
                        height=150,
                        key="rsa_decrypted_result"
                    )

                except Exception:
                    st.error(
                        "Decryption failed. Check your private key "
                        "and ciphertext."
                    )


# ==================================================
# ECC MODULE
# ==================================================

elif page == "ECC":

    st.title("📈 Elliptic Curve Cryptography")
    st.caption("ECDH Key Exchange | HKDF | AES-256-GCM")

    st.info(
        "ECC uses elliptic curve Diffie-Hellman to establish a shared secret. "
        "HKDF derives an AES-256 key, which is used for authenticated encryption."
    )

    tab1, tab2, tab3 = st.tabs([
        "🔑 Key Generation",
        "🔒 Encryption",
        "🔓 Decryption"
    ])

    with tab1:

        st.subheader("Generate ECC Key Pair")

        curve_name = st.selectbox(
            "Select Elliptic Curve",
            ["P-256", "P-384", "P-521"],
            key="ecc_curve_selection"
        )

        if st.button("Generate ECC Keys", type="primary", key="ecc_generate_button"):

            try:

                keys = generate_ecc_keys(curve_name)

                st.session_state["ecc_public_key"] = keys["public_key"]
                st.session_state["ecc_private_key"] = keys["private_key"]
                st.session_state["ecc_curve"] = keys["curve"]

                st.success("ECC key pair generated successfully!")

            except Exception as error:
                st.error(f"Key generation failed: {error}")

        if "ecc_public_key" in st.session_state:

            st.subheader("ECC Public Key")

            st.text_area(
                "Public Key PEM",
                value=st.session_state["ecc_public_key"],
                height=180,
                key="ecc_public_display"
            )

            st.download_button(
                "Download Public Key",
                data=st.session_state["ecc_public_key"],
                file_name="ecc_public_key.pem",
                mime="application/x-pem-file"
            )

            st.subheader("ECC Private Key")

            st.text_area(
                "Private Key PEM",
                value=st.session_state["ecc_private_key"],
                height=220,
                key="ecc_private_display"
            )

            st.download_button(
                "Download Private Key",
                data=st.session_state["ecc_private_key"],
                file_name="ecc_private_key.pem",
                mime="application/x-pem-file"
            )

            st.warning(
                "Never share your ECC private key. "
                "The public key can be shared with senders."
            )

    with tab2:

        st.subheader("ECC Encryption")

        recipient_public_key = st.text_area(
            "Recipient's ECC Public Key",
            value=st.session_state.get("ecc_public_key", ""),
            height=180,
            key="ecc_encrypt_public"
        )

        ecc_plaintext = st.text_area(
            "Enter Plaintext",
            height=120,
            placeholder="Enter your secret message...",
            key="ecc_plaintext"
        )

        ecc_aad = st.text_input(
            "Additional Authenticated Data (Optional)",
            key="ecc_encrypt_aad"
        )

        if st.button("Encrypt with ECC", type="primary", key="ecc_encrypt_button"):

            if not recipient_public_key.strip():
                st.warning("Please provide the recipient's public key.")

            elif not ecc_plaintext:
                st.warning("Please enter plaintext.")

            else:

                try:

                    ecc_result = encrypt_ecc(
                        ecc_plaintext,
                        recipient_public_key,
                        ecc_aad
                    )

                    st.session_state["ecc_encryption_result"] = ecc_result

                    st.success("ECC encryption successful!")

                    st.subheader("Encryption Output")

                    st.write("Algorithm")
                    st.code(ecc_result["algorithm"])

                    st.write("Elliptic Curve")
                    st.code(ecc_result["curve"])

                    st.write("Ephemeral Public Key")
                    st.code(ecc_result["ephemeral_public_key"])

                    st.write("Salt")
                    st.code(ecc_result["salt"])

                    st.write("Nonce")
                    st.code(ecc_result["nonce"])

                    st.write("Ciphertext (Base64)")
                    st.code(ecc_result["ciphertext"])

                    export_data = {
                        **ecc_result,
                        "aad": ecc_aad
                    }

                    json_output = json.dumps(
                        export_data,
                        indent=4
                    )

                    st.download_button(
                        "Download ECC Encryption Parameters",
                        data=json_output,
                        file_name="cryptolab_ecc_encryption.json",
                        mime="application/json"
                    )

                    st.info(
                        "The JSON contains the ephemeral public key and "
                        "encryption parameters, but never the recipient's private key."
                    )

                except Exception as error:
                    st.error(f"ECC encryption failed: {error}")

    with tab3:

        st.subheader("ECC Decryption")

        uploaded_ecc_json = st.file_uploader(
            "Upload ECC Encryption JSON",
            type=["json"],
            key="ecc_json_upload"
        )

        ecc_imported_data = None
        ecc_json_invalid = False

        if uploaded_ecc_json is not None:

            try:

                ecc_imported_data = json.loads(
                    uploaded_ecc_json.getvalue().decode("utf-8")
                )

                if not isinstance(ecc_imported_data, dict):
                    raise ValueError("Invalid JSON structure.")

                if ecc_imported_data.get("algorithm") != "ECC-ECDH-AES-256-GCM":
                    raise ValueError("Unsupported ECC algorithm.")

                required_ecc_fields = [
                    "ephemeral_public_key",
                    "salt",
                    "nonce",
                    "ciphertext"
                ]

                for field in required_ecc_fields:

                    value = ecc_imported_data.get(field)

                    if not isinstance(value, str) or not value:
                        raise ValueError(f"Missing field: {field}")

                if not isinstance(ecc_imported_data.get("aad", ""), str):
                    raise ValueError("Invalid AAD.")

                st.success("ECC encryption JSON loaded successfully!")

                st.info(
                    f"Algorithm: {ecc_imported_data['algorithm']} | "
                    f"Curve: {ecc_imported_data.get('curve', 'Unknown')}"
                )

            except Exception:

                st.error("Invalid ECC encryption JSON file.")

                ecc_imported_data = None
                ecc_json_invalid = True

        if ecc_imported_data is not None:

            ecc_ciphertext = ecc_imported_data["ciphertext"]
            ephemeral_public = ecc_imported_data["ephemeral_public_key"]
            ecc_salt = ecc_imported_data["salt"]
            ecc_nonce = ecc_imported_data["nonce"]
            ecc_decrypt_aad = ecc_imported_data.get("aad", "")

        elif not ecc_json_invalid:

            st.divider()

            st.write("Or enter the encryption parameters manually.")

            ecc_ciphertext = st.text_area(
                "Ciphertext (Base64)",
                key="ecc_manual_ciphertext"
            )

            ephemeral_public = st.text_area(
                "Ephemeral Public Key",
                height=150,
                key="ecc_manual_ephemeral"
            )

            ecc_salt = st.text_input(
                "Salt (Base64)",
                key="ecc_manual_salt"
            )

            ecc_nonce = st.text_input(
                "Nonce (Base64)",
                key="ecc_manual_nonce"
            )

            ecc_decrypt_aad = st.text_input(
                "Additional Authenticated Data",
                key="ecc_manual_aad"
            )

        if ecc_imported_data is not None or not ecc_json_invalid:

            ecc_private_key = st.text_area(
                "Recipient's ECC Private Key",
                value=st.session_state.get("ecc_private_key", ""),
                height=200,
                key="ecc_decrypt_private"
            )

            if st.button(
                "Decrypt with ECC",
                type="primary",
                key="ecc_decrypt_button"
            ):

                if not ecc_private_key.strip():
                    st.warning("Please provide the recipient's private key.")

                elif not all([
                    ecc_ciphertext,
                    ephemeral_public,
                    ecc_salt,
                    ecc_nonce
                ]):
                    st.warning("Please provide all encryption parameters.")

                else:

                    try:

                        decrypted_message = decrypt_ecc(
                            ecc_ciphertext,
                            ephemeral_public,
                            ecc_salt,
                            ecc_nonce,
                            ecc_private_key,
                            ecc_decrypt_aad
                        )

                        st.success("ECC decryption and authentication successful!")

                        st.subheader("Decrypted Plaintext")

                        st.text_area(
                            "Original Message",
                            value=decrypted_message,
                            height=150,
                            key="ecc_decrypted_output"
                        )

                    except Exception:

                        st.error(
                            "ECC decryption failed. Check the private key, "
                            "ciphertext, ephemeral public key, salt, nonce and AAD."
                        )


# ==================================================
# CMAC MODULE
# ==================================================

elif page == "CMAC":

    st.title("🛡️ AES-CMAC Authentication")
    st.caption("Generate and verify message authentication codes.")

    st.divider()

    col1, col2 = st.columns(2)

    with col1:
        cmac_key_size = st.selectbox(
            "AES Key Size",
            [128, 192, 256],
            index=2,
            key="cmac_key_size"
        )

    with col2:
        cmac_key_format = st.selectbox(
            "Key Format",
            ["Base64", "Hex", "UTF-8"],
            key="cmac_key_format"
        )

    st.subheader("Secret Key")

    if st.button("Generate CMAC Key", type="primary", key="generate_cmac_key"):

        try:
            new_key = generate_key(
                cmac_key_size,
                cmac_key_format
            )

            st.session_state["cmac_secret_key"] = new_key
            st.session_state["cmac_key_input"] = new_key

            st.success("CMAC key generated successfully!")

        except Exception as error:
            st.error(f"Key generation failed: {error}")

    cmac_key = st.text_input(
        "CMAC Secret Key",
        type="password",
        key="cmac_key_input"
    )

    if cmac_key:
        st.caption("Secret key is available.")

    st.divider()

    tab1, tab2 = st.tabs([
        "Generate CMAC",
        "Verify CMAC"
    ])

    with tab1:

        st.subheader("Generate Authentication Tag")

        message = st.text_area(
            "Enter Message",
            key="cmac_message"
        )

        if st.button("Generate CMAC Tag", key="generate_cmac_tag"):

            if not cmac_key:
                st.warning("Generate or enter a secret key.")

            else:
                try:
                    tag = generate_cmac(
                        message,
                        cmac_key,
                        cmac_key_format
                    )

                    st.success("CMAC generated successfully!")

                    st.code(tag)

                    st.download_button(
                        "Download CMAC Tag",
                        data=tag,
                        file_name="cryptolab_cmac_tag.txt",
                        key="download_cmac_tag"
                    )

                except Exception as error:
                    st.error(f"CMAC generation failed: {error}")

    with tab2:

        st.subheader("Verify Authentication Tag")

        verify_message = st.text_area(
            "Enter Original Message",
            key="cmac_verify_message"
        )

        verify_tag = st.text_input(
            "Enter CMAC Tag (Base64)",
            key="cmac_verify_tag"
        )

        if st.button("Verify CMAC", key="verify_cmac"):

            if not cmac_key or not verify_tag:
                st.warning("Provide the secret key and authentication tag.")

            else:
                try:
                    result = verify_cmac(
                        verify_message,
                        cmac_key,
                        verify_tag,
                        cmac_key_format
                    )

                    if result:
                        st.success("Authentication successful! Message is authentic.")
                    else:
                        st.error("Authentication failed! Message or tag was modified.")

                except Exception as error:
                    st.error(f"Verification failed: {error}")


# ==================================================
# DIGITAL SIGNATURES MODULE
# ==================================================

elif page == "Digital Signatures":

    st.title("✍️ Digital Signatures")
    st.caption("Authenticity | Integrity | Non-repudiation")

    st.info(
        "Digital signatures are not encryption. They help verify the "
        "authenticity and integrity of data using public-key cryptography."
    )

    st.warning(
        "Private keys generated here are currently unencrypted PEM files. "
        "Keep them confidential and never upload them to public repositories."
    )

    st.divider()

    tab1, tab2, tab3 = st.tabs([
        "🔑 Key Generation",
        "✍️ Sign Data",
        "🛡️ Verify Signature"
    ])

    # ----------------------------------------------
    # KEY GENERATION
    # ----------------------------------------------

    with tab1:

        st.subheader("Generate Digital Signature Key Pair")

        signature_algorithm = st.selectbox(
            "Select Signature Algorithm",
            SUPPORTED_SIGNATURE_ALGORITHMS,
            key="signature_algorithm"
        )

        rsa_key_size = 2048
        curve_name = "P-256"

        if signature_algorithm == "RSA-PSS":

            rsa_key_size = st.selectbox(
                "RSA Key Size",
                [2048, 3072, 4096],
                key="signature_rsa_size"
            )

        elif signature_algorithm == "ECDSA":

            curve_name = st.selectbox(
                "Elliptic Curve",
                ["P-256", "P-384", "P-521"],
                key="signature_curve"
            )

        else:

            st.success(
                "Ed25519 uses a fixed key size and requires no additional settings."
            )

        if st.button(
            "Generate Signature Keys",
            type="primary",
            key="generate_signature_keys"
        ):

            try:

                with st.spinner("Generating signature keys..."):

                    keys = generate_signature_keys(
                        algorithm=signature_algorithm,
                        rsa_key_size=rsa_key_size,
                        curve_name=curve_name
                    )

                st.session_state["signature_private_key"] = keys["private_key"]
                st.session_state["signature_public_key"] = keys["public_key"]
                st.session_state["signature_generated_algorithm"] = keys["algorithm"]

                st.success("Signature key pair generated successfully!")

            except Exception as error:

                st.error(f"Key generation failed: {error}")

        if "signature_public_key" in st.session_state:

            st.divider()

            st.subheader("Public Key")

            st.code(
                st.session_state["signature_public_key"],
                language="text"
            )

            st.download_button(
                "Download Public Key",
                data=st.session_state["signature_public_key"],
                file_name="cryptolab_signature_public.pem",
                mime="application/x-pem-file",
                key="download_signature_public"
            )

            st.subheader("Private Key")

            st.text_area(
                "Private Key PEM",
                value=st.session_state["signature_private_key"],
                height=220,
                key="signature_private_display"
            )

            st.download_button(
                "Download Private Key",
                data=st.session_state["signature_private_key"],
                file_name="cryptolab_signature_private.pem",
                mime="application/x-pem-file",
                key="download_signature_private"
            )

            st.warning(
                f"Algorithm: {st.session_state['signature_generated_algorithm']}. "
                "Never share the private key."
            )

    # ----------------------------------------------
    # SIGN DATA
    # ----------------------------------------------

    with tab2:

        st.subheader("Create Digital Signature")

        if "signature_private_key" not in st.session_state:

            st.warning(
                "Generate a key pair first in the Key Generation tab."
            )

        else:

            signing_algorithm = st.session_state[
                "signature_generated_algorithm"
            ]

            st.caption(f"Signing algorithm: {signing_algorithm}")

            signature_format = st.selectbox(
                "Signature Output Format",
                ["Base64", "Hex"],
                key="signature_output_format"
            )

            signing_input_type = st.radio(
                "Choose Data Type",
                ["Text", "File"],
                horizontal=True,
                key="signing_input_type"
            )

            signing_data = None

            if signing_input_type == "Text":

                signing_text = st.text_area(
                    "Enter Message to Sign",
                    height=150,
                    placeholder="Enter your message...",
                    key="signature_sign_text"
                )

                if signing_text:
                    signing_data = signing_text.encode("utf-8")

            else:

                signing_file = st.file_uploader(
                    "Upload File to Sign",
                    key="signature_sign_file"
                )

                if signing_file is not None:

                    signing_data = signing_file.getvalue()

                    st.write("File:", signing_file.name)
                    st.write("Size:", f"{len(signing_data):,} bytes")

            if st.button(
                "Generate Digital Signature",
                type="primary",
                key="sign_data_button"
            ):

                if signing_data is None or len(signing_data) == 0:

                    st.warning("Please provide non-empty data to sign.")

                else:

                    try:

                        signature = sign_data(
                            signing_data,
                            st.session_state["signature_private_key"],
                            algorithm=signing_algorithm,
                            signature_format=signature_format
                        )

                        st.session_state["generated_signature"] = signature
                        st.session_state["generated_signature_format"] = signature_format

                        st.success("Digital signature generated successfully!")

                    except Exception as error:

                        st.error(f"Signing failed: {error}")

            if "generated_signature" in st.session_state:

                st.divider()

                st.subheader("Generated Signature")

                st.code(
                    st.session_state["generated_signature"],
                    language="text"
                )

                st.download_button(
                    "Download Digital Signature",
                    data=st.session_state["generated_signature"],
                    file_name="cryptolab_signature.sig",
                    mime="text/plain",
                    key="download_generated_signature"
                )

    # ----------------------------------------------
    # VERIFY SIGNATURE
    # ----------------------------------------------

    with tab3:

        st.subheader("Verify Digital Signature")

        verification_algorithm = st.selectbox(
            "Signature Algorithm",
            SUPPORTED_SIGNATURE_ALGORITHMS,
            key="verification_algorithm"
        )

        verification_format = st.selectbox(
            "Signature Format",
            ["Base64", "Hex"],
            key="verification_signature_format"
        )

        verification_input_type = st.radio(
            "Choose Data Type",
            ["Text", "File"],
            horizontal=True,
            key="verification_input_type"
        )

        verification_data = None

        if verification_input_type == "Text":

            verification_text = st.text_area(
                "Enter Original Message",
                height=130,
                key="verification_text"
            )

            if verification_text:
                verification_data = verification_text.encode("utf-8")

        else:

            verification_file = st.file_uploader(
                "Upload Original File",
                key="verification_file"
            )

            if verification_file is not None:

                verification_data = verification_file.getvalue()

                st.write("File:", verification_file.name)
                st.write("Size:", f"{len(verification_data):,} bytes")

        verification_signature = st.text_area(
            f"Enter Digital Signature ({verification_format})",
            height=120,
            key="verification_signature"
        )

        verification_public_key = st.text_area(
            "Enter Signer's Public Key (PEM)",
            value=st.session_state.get("signature_public_key", ""),
            height=200,
            key="verification_public_key"
        )

        if st.button(
            "Verify Digital Signature",
            type="primary",
            key="verify_signature_button"
        ):

            if verification_data is None or len(verification_data) == 0:

                st.warning("Please provide the original data.")

            elif not verification_signature.strip():

                st.warning("Please provide the digital signature.")

            elif not verification_public_key.strip():

                st.warning("Please provide the signer's public key.")

            else:

                try:

                    is_valid = verify_signature(
                        verification_data,
                        verification_signature.strip(),
                        verification_public_key,
                        algorithm=verification_algorithm,
                        signature_format=verification_format
                    )

                    if is_valid:

                        st.success(
                            "Signature VALID! The data matches the signature."
                        )

                    else:

                        st.error(
                            "Signature INVALID! The data may have been modified "
                            "or the signature does not match the public key."
                        )

                except Exception:

                    st.error(
                        "Verification failed. Check the algorithm, "
                        "signature format and public key."
                    )
