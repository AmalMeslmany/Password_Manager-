import os
import tempfile
import unittest

from asymmetric import (
    deserialize_rsa_keys,
    generate_rsa_keys,
    serialize_rsa_keys,
    unwrap_key,
    wrap_key,
)
from auth import login, register
from database import (
    add_credential,
    create_tables,
    delete_credential,
    get_credential_by_id,
    get_credentials,
    search_credentials,
    update_credential,
)
from symmetric import decrypt_data, encrypt_data, generate_key


class PasswordManagerTests(unittest.TestCase):
    def setUp(self):
        handle, self.database_path = tempfile.mkstemp(suffix=".db")
        os.close(handle)
        create_tables(self.database_path)

    def tearDown(self):
        os.unlink(self.database_path)

    def test_aes_encryption_decryption(self):
        key = generate_key("master password", b"s" * 16)
        encrypted = encrypt_data(key, "secret")
        self.assertEqual(decrypt_data(key, encrypted), "secret")

    def test_rsa_wrap_unwrap_and_serialization(self):
        master_key = generate_key("master password", b"s" * 16)
        private_key, public_key = generate_rsa_keys()
        aes_key = os.urandom(32)
        self.assertEqual(unwrap_key(private_key, wrap_key(public_key, aes_key)), aes_key)
        encrypted_private, public_pem = serialize_rsa_keys(
            private_key, public_key, master_key
        )
        loaded_private, loaded_public = deserialize_rsa_keys(
            encrypted_private, public_pem, master_key
        )
        self.assertEqual(unwrap_key(loaded_private, wrap_key(loaded_public, aes_key)), aes_key)

    def test_registration_login_and_crud(self):
        self.assertTrue(register("master password", self.database_path))
        key = login("master password", self.database_path)
        self.assertIsNotNone(key)
        self.assertIsNone(login("wrong password", self.database_path))

        encrypted = encrypt_data(key, "site password")
        add_credential("Example", "student", encrypted, self.database_path)
        row = get_credentials(self.database_path)[0]
        self.assertEqual(decrypt_data(key, row[3]), "site password")
        self.assertEqual(search_credentials("Exam", self.database_path)[0][0], row[0])

        update_credential(row[0], "Updated", "student2", encrypted, self.database_path)
        updated = get_credential_by_id(row[0], self.database_path)
        self.assertEqual((updated[1], updated[2]), ("Updated", "student2"))
        delete_credential(row[0], self.database_path)
        self.assertEqual(get_credentials(self.database_path), [])


if __name__ == "__main__":
    unittest.main()
