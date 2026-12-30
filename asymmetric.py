"""Asymmetric cryptography helpers for the password manager."""

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from symmetric import decrypt_data, encrypt_data


def generate_rsa_keys():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    return private_key, private_key.public_key()


def wrap_key(public_key, aes_key):
    return public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )


def unwrap_key(private_key, wrapped_key):
    return private_key.decrypt(
        wrapped_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )


def serialize_rsa_keys(private_key, public_key, master_key):
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    encrypted_private = encrypt_data(master_key, private_pem.decode())
    return encrypted_private, public_pem


def deserialize_rsa_keys(encrypted_private, public_pem, master_key):
    private_pem = decrypt_data(master_key, encrypted_private).encode()
    private_key = serialization.load_pem_private_key(
        private_pem, password=None
    )
    public_key = serialization.load_pem_public_key(public_pem)
    return private_key, public_key
