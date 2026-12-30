import sqlite3


def create_tables(database_path="passwords.db"):
    connection = sqlite3.connect(database_path)
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS credentials (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            service TEXT NOT NULL,
            username TEXT NOT NULL,
            password BLOB NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS vault_settings (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            salt BLOB NOT NULL,
            verifier BLOB NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS vault_keys (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            encrypted_private BLOB NOT NULL,
            public_key BLOB NOT NULL,
            wrapped_aes_key BLOB NOT NULL
        )
    """)

    connection.commit()
    connection.close()


def add_credential(service, username, password, database_path="passwords.db"):
    connection = sqlite3.connect(database_path)
    cursor = connection.cursor()

    cursor.execute(
        "INSERT INTO credentials (service, username, password) VALUES (?, ?, ?)",
        (service, username, password)
    )

    connection.commit()
    connection.close()


def get_credentials(database_path="passwords.db"):
    connection = sqlite3.connect(database_path)
    cursor = connection.cursor()

    cursor.execute("SELECT * FROM credentials")
    credentials = cursor.fetchall()

    connection.close()
    return credentials


def update_credential(credential_id, service, username, password, database_path="passwords.db"):
    connection = sqlite3.connect(database_path)
    cursor = connection.cursor()

    cursor.execute(
        "UPDATE credentials SET service = ?, username = ?, password = ? WHERE id = ?",
        (service, username, password, credential_id)
    )

    connection.commit()
    connection.close()


def delete_credential(credential_id, database_path="passwords.db"):
    connection = sqlite3.connect(database_path)
    cursor = connection.cursor()

    cursor.execute(
        "DELETE FROM credentials WHERE id = ?",
        (credential_id,)
    )

    connection.commit()
    connection.close()


def search_credentials(keyword, database_path="passwords.db"):
    connection = sqlite3.connect(database_path)
    cursor = connection.cursor()

    cursor.execute(
        "SELECT * FROM credentials WHERE service LIKE ?",
        ("%" + keyword + "%",)
    )

    results = cursor.fetchall()
    connection.close()
    return results


def save_vault_settings(salt, verifier, database_path="passwords.db"):
    connection = sqlite3.connect(database_path)
    cursor = connection.cursor()

    cursor.execute(
        "INSERT INTO vault_settings (id, salt, verifier) VALUES (1, ?, ?)",
        (salt, verifier)
    )

    connection.commit()
    connection.close()


def get_vault_settings(database_path="passwords.db"):
    connection = sqlite3.connect(database_path)
    cursor = connection.cursor()

    cursor.execute(
        "SELECT salt, verifier FROM vault_settings WHERE id = 1"
    )

    settings = cursor.fetchone()
    connection.close()
    return settings


def save_vault_keys(encrypted_private, public_key, wrapped_aes_key, database_path="passwords.db"):
    connection = sqlite3.connect(database_path)
    cursor = connection.cursor()

    cursor.execute(
        """
        INSERT INTO vault_keys
        (id, encrypted_private, public_key, wrapped_aes_key)
        VALUES (1, ?, ?, ?)
        """,
        (encrypted_private, public_key, wrapped_aes_key)
    )

    connection.commit()
    connection.close()


def get_vault_keys(database_path="passwords.db"):
    connection = sqlite3.connect(database_path)
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT encrypted_private, public_key, wrapped_aes_key
        FROM vault_keys WHERE id = 1
        """
    )

    keys = cursor.fetchone()
    connection.close()
    return keys

def get_credential_by_id(credential_id, database_path="passwords.db"):
    connection = sqlite3.connect(database_path)
    cursor = connection.cursor()

    cursor.execute(
        "SELECT * FROM credentials WHERE id = ?",
        (credential_id,)
    )

    credential = cursor.fetchone()
    connection.close()

    return credential
