"""Backward-compatible imports for the split cryptography modules."""

from symmetric import decrypt_data, encrypt_data, generate_key
from asymmetric import (
    deserialize_rsa_keys,
    generate_rsa_keys,
    serialize_rsa_keys,
    unwrap_key,
    wrap_key,
)

__all__ = [
    "generate_key", "encrypt_data", "decrypt_data", "generate_rsa_keys",
    "wrap_key", "unwrap_key", "serialize_rsa_keys", "deserialize_rsa_keys",
]
