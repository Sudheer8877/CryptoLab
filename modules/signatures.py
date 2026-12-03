
import base64
import binascii

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (
    ec,
    ed25519,
    padding,
    rsa
)


# ==================================================
# SUPPORTED DIGITAL SIGNATURE ALGORITHMS
# ==================================================

SUPPORTED_SIGNATURE_ALGORITHMS = (
    "RSA-PSS",
    "ECDSA",
    "Ed25519"
)

SUPPORTED_RSA_KEY_SIZES = (2048, 3072, 4096)

SUPPORTED_ECC_CURVES = {
    "P-256": ec.SECP256R1,
    "P-384": ec.SECP384R1,
    "P-521": ec.SECP521R1
}

SUPPORTED_SIGNATURE_FORMATS = ("Base64", "Hex")


# ==================================================
# VALIDATION
# ==================================================

def _validate_algorithm(algorithm):

    if not isinstance(algorithm, str):
        raise ValueError("Invalid digital signature algorithm")

    algorithm = algorithm.strip()

    if algorithm not in SUPPORTED_SIGNATURE_ALGORITHMS:
        raise ValueError(
            "Choose RSA-PSS, ECDSA or Ed25519"
        )

    return algorithm


def _validate_signature_format(signature_format):

    if not isinstance(signature_format, str):
        raise ValueError("Invalid signature format")

    signature_format = signature_format.strip().upper()

    if signature_format not in ("BASE64", "HEX"):
        raise ValueError("Choose Base64 or Hex signature format")

    return signature_format


# ==================================================
# GENERATE DIGITAL SIGNATURE KEY PAIR
# ==================================================

def generate_signature_keys(
    algorithm="RSA-PSS",
    rsa_key_size=2048,
    curve_name="P-256"
):

    algorithm = _validate_algorithm(algorithm)

    if algorithm == "RSA-PSS":

        if rsa_key_size not in SUPPORTED_RSA_KEY_SIZES:
            raise ValueError(
                "RSA key size must be 2048, 3072 or 4096 bits"
            )

        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=rsa_key_size
        )

    elif algorithm == "ECDSA":

        if curve_name not in SUPPORTED_ECC_CURVES:
            raise ValueError(
                "Choose P-256, P-384 or P-521"
            )

        private_key = ec.generate_private_key(
            SUPPORTED_ECC_CURVES[curve_name]()
        )

    else:

        private_key = ed25519.Ed25519PrivateKey.generate()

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
        "algorithm": algorithm,
        "private_key": private_pem,
        "public_key": public_pem
    }


# ==================================================
# LOAD AND VALIDATE PRIVATE KEY
# ==================================================

def _load_private_key(private_key_pem, algorithm):

    if not isinstance(private_key_pem, str) or not private_key_pem.strip():
        raise ValueError("Please provide a private key")

    try:
        private_key = serialization.load_pem_private_key(
            private_key_pem.encode("utf-8"),
            password=None
        )

    except (ValueError, TypeError) as error:
        raise ValueError("Invalid private key PEM") from error

    if algorithm == "RSA-PSS":
        valid = isinstance(private_key, rsa.RSAPrivateKey)

    elif algorithm == "ECDSA":
        valid = isinstance(private_key, ec.EllipticCurvePrivateKey)

    else:
        valid = isinstance(private_key, ed25519.Ed25519PrivateKey)

    if not valid:
        raise ValueError(
            "Private key does not match the selected algorithm"
        )

    return private_key


# ==================================================
# LOAD AND VALIDATE PUBLIC KEY
# ==================================================

def _load_public_key(public_key_pem, algorithm):

    if not isinstance(public_key_pem, str) or not public_key_pem.strip():
        raise ValueError("Please provide a public key")

    try:
        public_key = serialization.load_pem_public_key(
            public_key_pem.encode("utf-8")
        )

    except (ValueError, TypeError) as error:
        raise ValueError("Invalid public key PEM") from error

    if algorithm == "RSA-PSS":
        valid = isinstance(public_key, rsa.RSAPublicKey)

    elif algorithm == "ECDSA":
        valid = isinstance(public_key, ec.EllipticCurvePublicKey)

    else:
        valid = isinstance(public_key, ed25519.Ed25519PublicKey)

    if not valid:
        raise ValueError(
            "Public key does not match the selected algorithm"
        )

    return public_key


# ==================================================
# SIGNATURE ENCODING
# ==================================================

def _encode_signature(signature, signature_format):

    signature_format = _validate_signature_format(signature_format)

    if signature_format == "BASE64":
        return base64.b64encode(signature).decode("utf-8")

    return signature.hex()


def _decode_signature(signature, signature_format):

    if not isinstance(signature, str) or not signature:
        raise ValueError("Please provide a digital signature")

    signature_format = _validate_signature_format(signature_format)

    try:

        if signature_format == "BASE64":
            return base64.b64decode(signature, validate=True)

        return bytes.fromhex(signature)

    except (binascii.Error, ValueError) as error:
        raise ValueError("Invalid signature encoding") from error


# ==================================================
# SIGN DATA
# ==================================================

def sign_data(
    data,
    private_key_pem,
    algorithm="RSA-PSS",
    signature_format="Base64"
):

    if not isinstance(data, bytes):
        raise TypeError("Data must be bytes")

    algorithm = _validate_algorithm(algorithm)

    private_key = _load_private_key(
        private_key_pem,
        algorithm
    )

    if algorithm == "RSA-PSS":

        signature = private_key.sign(
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

    elif algorithm == "ECDSA":

        signature = private_key.sign(
            data,
            ec.ECDSA(hashes.SHA256())
        )

    else:

        signature = private_key.sign(data)

    return _encode_signature(
        signature,
        signature_format
    )


# ==================================================
# VERIFY DIGITAL SIGNATURE
# ==================================================

def verify_signature(
    data,
    signature,
    public_key_pem,
    algorithm="RSA-PSS",
    signature_format="Base64"
):

    if not isinstance(data, bytes):
        raise TypeError("Data must be bytes")

    algorithm = _validate_algorithm(algorithm)

    public_key = _load_public_key(
        public_key_pem,
        algorithm
    )

    raw_signature = _decode_signature(
        signature,
        signature_format
    )

    try:

        if algorithm == "RSA-PSS":

            public_key.verify(
                raw_signature,
                data,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )

        elif algorithm == "ECDSA":

            public_key.verify(
                raw_signature,
                data,
                ec.ECDSA(hashes.SHA256())
            )

        else:

            public_key.verify(
                raw_signature,
                data
            )

        return True

    except InvalidSignature:
        return False
