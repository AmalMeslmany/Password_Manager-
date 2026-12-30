"""Symmetric cryptography helpers for the password manager."""

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

KEY_LENGTH = 32
SALT_LENGTH = 16
NONCE_LENGTH = 12
TAG_LENGTH = 16
PBKDF2_ITERATIONS = 600000


class DecryptionError(ValueError):
    """Raised when encrypted data is invalid or cannot be authenticated."""


def generate_key(password, salt):
    if not isinstance(password, str):
        raise TypeError("password must be a string")
    if not isinstance(salt, bytes) or len(salt) < SALT_LENGTH:
        raise ValueError("salt must contain at least 16 bytes")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LENGTH,
        salt=salt,
        iterations=PBKDF2_ITERATIONS
    )
    return kdf.derive(password.encode())


def encrypt_data(key, plaintext):
    if not isinstance(key, bytes) or len(key) != KEY_LENGTH:
        raise ValueError("key must contain exactly 32 bytes")
    if not isinstance(plaintext, str):
        raise TypeError("plaintext must be a string")

    nonce = os.urandom(NONCE_LENGTH)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode(), None)
    return nonce + ciphertext


def decrypt_data(key, encrypted_data):
    if not isinstance(key, bytes) or len(key) != KEY_LENGTH:
        raise DecryptionError("encrypted data could not be decrypted")
    if (not isinstance(encrypted_data, bytes)
            or len(encrypted_data) < NONCE_LENGTH + TAG_LENGTH):
        raise DecryptionError("encrypted data is malformed")

    nonce = encrypted_data[:NONCE_LENGTH]
    ciphertext = encrypted_data[NONCE_LENGTH:]
    aesgcm = AESGCM(key)

    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        return plaintext.decode("utf-8")
    except (InvalidTag, UnicodeDecodeError):
        raise DecryptionError("encrypted data could not be authenticated") from None
