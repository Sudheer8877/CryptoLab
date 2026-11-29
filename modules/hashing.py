
import hashlib

SUPPORTED_ALGORITHMS = {
    "SHA-256": "sha256",
    "SHA-384": "sha384",
    "SHA-512": "sha512"
}


def hash_text(text, algorithm):

    if algorithm not in SUPPORTED_ALGORITHMS:
        raise ValueError("Unsupported hashing algorithm")

    if not isinstance(text, str):
        raise TypeError("Input must be a string")

    digest = hashlib.new(
        SUPPORTED_ALGORITHMS[algorithm]
    )

    digest.update(text.encode("utf-8"))

    return digest.hexdigest()


def hash_file(file, algorithm):

    if algorithm not in SUPPORTED_ALGORITHMS:
        raise ValueError("Unsupported hashing algorithm")

    digest = hashlib.new(
        SUPPORTED_ALGORITHMS[algorithm]
    )

    file.seek(0)

    while True:
        chunk = file.read(1024 * 1024)

        if not chunk:
            break

        digest.update(chunk)

    file.seek(0)

    return digest.hexdigest()
