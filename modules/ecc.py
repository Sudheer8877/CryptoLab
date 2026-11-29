
import os
import base64

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ==================================================
# SUPPORTED ELLIPTIC CURVES
# ==================================================

SUPPORTED_CURVES = {
    "P-256": ec.SECP256R1,
    "P-384": ec.SECP384R1,
    "P-521": ec.SECP521R1
}


# ==================================================
# KEY GENERATION
# ==================================================

def generate_ecc_keys(curve_name="P-256"):

    if curve_name not in SUPPORTED_CURVES:
        raise ValueError("Unsupported elliptic curve.")

    curve = SUPPORTED_CURVES[curve_name]()

    private_key = ec.generate_private_key(curve)

    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode("utf-8")

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")

    return {
        "private_key": private_pem,
        "public_key": public_pem,
        "curve": curve_name
    }


# ==================================================
# LOAD ECC PUBLIC KEY
# ==================================================

def _load_public_key(public_key_pem):

    if not isinstance(public_key_pem, str):
        raise ValueError("Public key must be a string.")

    public_key = serialization.load_pem_public_key(
        public_key_pem.encode("utf-8")
    )

    if not isinstance(public_key, ec.EllipticCurvePublicKey):
        raise ValueError("Invalid ECC public key.")

    return public_key


# ==================================================
# LOAD ECC PRIVATE KEY
# ==================================================

def _load_private_key(private_key_pem):

    if not isinstance(private_key_pem, str):
        raise ValueError("Private key must be a string.")

    private_key = serialization.load_pem_private_key(
        private_key_pem.encode("utf-8"),
        password=None
    )

    if not isinstance(private_key, ec.EllipticCurvePrivateKey):
        raise ValueError("Invalid ECC private key.")

    return private_key


# ==================================================
# ECDH SHARED SECRET
# ==================================================

def _derive_shared_secret(private_key, public_key):

    if type(private_key.curve) is not type(public_key.curve):
        raise ValueError("ECC keys must use the same curve.")

    shared_secret = private_key.exchange(
        ec.ECDH(),
        public_key
    )

    return shared_secret


# ==================================================
# HKDF KEY DERIVATION
# ==================================================

def _derive_aes_key(shared_secret, salt):

    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"CryptoLab ECC ECDH AES-256-GCM v1"
    ).derive(shared_secret)

    return derived_key


# ==================================================
# ECC ENCRYPTION
# ==================================================

def encrypt_ecc(
    plaintext,
    recipient_public_key_pem,
    aad=""
):

    if not isinstance(plaintext, str):
        raise ValueError("Plaintext must be a string.")

    if not isinstance(aad, str):
        raise ValueError("AAD must be a string.")

    if not plaintext:
        raise ValueError("Plaintext cannot be empty.")

    # Load recipient public key
    recipient_public_key = _load_public_key(
        recipient_public_key_pem
    )

    # Generate temporary sender key pair
    ephemeral_private_key = ec.generate_private_key(
        recipient_public_key.curve
    )

    ephemeral_public_key = ephemeral_private_key.public_key()

    # Perform ECDH
    shared_secret = _derive_shared_secret(
        ephemeral_private_key,
        recipient_public_key
    )

    # Generate random salt
    salt = os.urandom(16)

    # Derive AES-256 key
    aes_key = _derive_aes_key(
        shared_secret,
        salt
    )

    # Generate 12-byte GCM nonce
    nonce = os.urandom(12)

    # AES-GCM encryption
    aesgcm = AESGCM(aes_key)

    ciphertext = aesgcm.encrypt(
        nonce,
        plaintext.encode("utf-8"),
        aad.encode("utf-8")
    )

    # Export ephemeral public key
    ephemeral_public_pem = ephemeral_public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")

    return {
        "algorithm": "ECC-ECDH-AES-256-GCM",
        "curve": recipient_public_key.curve.name,
        "ephemeral_public_key": ephemeral_public_pem,
        "salt": base64.b64encode(salt).decode("utf-8"),
        "nonce": base64.b64encode(nonce).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8")
    }


# ==================================================
# ECC DECRYPTION
# ==================================================

def decrypt_ecc(
    ciphertext_b64,
    ephemeral_public_key_pem,
    salt_b64,
    nonce_b64,
    recipient_private_key_pem,
    aad=""
):

    if not isinstance(aad, str):
        raise ValueError("AAD must be a string.")

    try:

        # Load recipient private key
        recipient_private_key = _load_private_key(
            recipient_private_key_pem
        )

        # Load sender's temporary public key
        ephemeral_public_key = _load_public_key(
            ephemeral_public_key_pem
        )

        # Decode parameters
        ciphertext = base64.b64decode(
            ciphertext_b64,
            validate=True
        )

        salt = base64.b64decode(
            salt_b64,
            validate=True
        )

        nonce = base64.b64decode(
            nonce_b64,
            validate=True
        )

        if len(salt) != 16:
            raise ValueError("Invalid salt length.")

        if len(nonce) != 12:
            raise ValueError("Invalid nonce length.")

        if len(ciphertext) < 16:
            raise ValueError("Invalid ciphertext length.")

        # Perform ECDH
        shared_secret = _derive_shared_secret(
            recipient_private_key,
            ephemeral_public_key
        )

        # Derive same AES key
        aes_key = _derive_aes_key(
            shared_secret,
            salt
        )

        # AES-GCM decryption
        aesgcm = AESGCM(aes_key)

        plaintext = aesgcm.decrypt(
            nonce,
            ciphertext,
            aad.encode("utf-8")
        )

        return plaintext.decode("utf-8")

    except Exception as error:

        raise ValueError(
            "ECC decryption failed. Check your keys, "
            "ciphertext, parameters and AAD."
        ) from error
