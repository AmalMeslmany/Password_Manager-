import os
import sqlite3
from cryptography.exceptions import InvalidKey, InvalidTag, UnsupportedAlgorithm

from symmetric import DecryptionError, generate_key, encrypt_data, decrypt_data
from asymmetric import (
    generate_rsa_keys,
    wrap_key,
    unwrap_key,
    serialize_rsa_keys,
    deserialize_rsa_keys
)

from database import get_vault_settings, get_vault_keys


def register(master_password, database_path="passwords.db"):
    if get_vault_settings(database_path) is not None:
        return False

    salt = os.urandom(16)
    master_key = generate_key(master_password, salt)

    verifier = encrypt_data(master_key, "VAULT_VERIFIED")

    private_key, public_key = generate_rsa_keys()
    aes_key = os.urandom(32)

    wrapped_aes_key = wrap_key(public_key, aes_key)

    encrypted_private, public_pem = serialize_rsa_keys(
        private_key, public_key, master_key
    )

    connection = sqlite3.connect(database_path)
    try:
        with connection:
            connection.execute(
                """
                INSERT INTO vault_settings (id, salt, verifier)
                VALUES (1, ?, ?)
                """,
                (salt, verifier)
            )

            connection.execute(
                """
                INSERT INTO vault_keys
                (id, encrypted_private, public_key, wrapped_aes_key)
                VALUES (1, ?, ?, ?)
                """,
                (encrypted_private, public_pem, wrapped_aes_key)
            )
    finally:
        connection.close()

    return True


def login(master_password, database_path="passwords.db"):
    settings = get_vault_settings(database_path)
    keys = get_vault_keys(database_path)

    if settings is None or keys is None:
        return None

    try:
        salt, verifier = settings
        encrypted_private, public_pem, wrapped_aes_key = keys
        master_key = generate_key(master_password, salt)

        result = decrypt_data(master_key, verifier)

        if result != "VAULT_VERIFIED":
            return None

        private_key, public_key = deserialize_rsa_keys(
            encrypted_private, public_pem, master_key
        )

        aes_key = unwrap_key(private_key, wrapped_aes_key)
        if len(aes_key) != 32:
            return None

        return aes_key

    except (
        DecryptionError,
        InvalidKey,
        InvalidTag,
        ValueError,
        TypeError,
        UnsupportedAlgorithm,
    ):
        return None
