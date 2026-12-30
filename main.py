from getpass import getpass

from database import (
    create_tables,
    add_credential,
    get_credentials,
    get_credential_by_id,
    search_credentials,
    update_credential,
    delete_credential,
    get_vault_settings
)
from auth import register, login
from symmetric import encrypt_data, decrypt_data

def display_credentials(credentials, key):
    if not credentials:
        print("No credentials found!")
        return

    for credential in credentials:
        credential_id, service, username, encrypted_password = credential

        decrypted_password = decrypt_data(key, encrypted_password)

        print("----------------------------")
        print("ID:", credential_id)
        print("Service:", service)
        print("Username:", username)
        print("Password:", decrypted_password)

def main():
    create_tables()

    if get_vault_settings() is None:
        master_password = getpass("Create master password: ")
        confirm = getpass("Confirm master password: ")

        if not master_password or master_password != confirm:
            print("Invalid or mismatched passwords!")
            return

        if not register(master_password):
            print("Registration failed!")
            return

        print("Registration successful!")

    master_password = getpass("Enter master password: ")
    key = login(master_password)

    if key is None:
        print("Login failed!")
        return

    print("Login successful!")

    while True:
        print("\n===== PASSWORD MANAGER =====")
        print("1. Add Credential")
        print("2. View Credentials")
        print("3. Search Credentials")
        print("4. Update Credential")
        print("5. Delete Credential")
        print("6. Exit")
        print("============================")

        choice = input("Choose an option: ").strip()

        if choice == "1":
            service = input("Service: ").strip()
            username = input("Username: ").strip()
            password = getpass("Password: ")

            encrypted_password = encrypt_data(key, password)
            add_credential(service, username, encrypted_password)

            print("Credential saved successfully!")

        elif choice == "2":
            credentials = get_credentials()
            display_credentials(credentials, key)

        elif choice == "3":
            keyword = input("Search service: ").strip()
            results = search_credentials(keyword)

            display_credentials(results, key)

        elif choice == "4":
            credential_id = input("Enter credential ID: ").strip()

            if not credential_id.isdigit() or not credential_id.isascii():
                print("Invalid ID!")
                continue

            credential_id = int(credential_id)

            if get_credential_by_id(credential_id) is None:
                print("Credential not found!")
                continue

            service = input("New service: ").strip()
            username = input("New username: ").strip()
            password = getpass("New password: ")

            encrypted_password = encrypt_data(key, password)

            update_credential(
                credential_id,
                service,
                username,
                encrypted_password
            )

            print("Credential updated successfully!")

        elif choice == "5":
            credential_id = input("Enter credential ID: ").strip()

            if not credential_id.isdigit() or not credential_id.isascii():
                print("Invalid ID!")
                continue

            credential_id = int(credential_id)

            if get_credential_by_id(credential_id) is None:
                print("Credential not found!")
                continue

            confirm = input("Are you sure? (y/n): ").strip().lower()

            if confirm == "y":
                delete_credential(credential_id)
                print("Credential deleted successfully!")
            else:
                print("Deletion cancelled!")

        elif choice == "6":
            print("Goodbye!")
            break

        else:
            print("Invalid option! Try again.")

if __name__ == "__main__":
    main()
