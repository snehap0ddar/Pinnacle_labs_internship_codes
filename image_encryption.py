
import os
import sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HEADER_SIZE = 54

KEY_FILE = "image_key.bin"
ENCRYPTED_FILE = "encrypted_image.bmp"
DECRYPTED_FILE = "decrypted_image.bmp"


def open_image(filename):
    """Open the image using the computer's default image viewer."""
    try:
        if sys.platform == "win32":
            os.startfile(os.path.abspath(filename))
        elif sys.platform == "darwin":
            os.system(f'open "{os.path.abspath(filename)}"')
        else:
            os.system(f'xdg-open "{os.path.abspath(filename)}"')
    except Exception:
        print("Open the file manually:", filename)


def encrypt_image():
    filename = input("Enter the BMP image filename: ").strip()

    try:
        with open(filename, "rb") as file:
            image_data = file.read()

        if not image_data.startswith(b"BM"):
            print("Error: Please select a BMP image.")
            return

        if len(image_data) <= HEADER_SIZE:
            print("Error: Invalid BMP image.")
            return

        # Separate the BMP header and image data
        header = image_data[:HEADER_SIZE]
        body = image_data[HEADER_SIZE:]

        # Generate AES-256 key and 12-byte nonce
        key = AESGCM.generate_key(bit_length=256)
        nonce = os.urandom(12)

        # Encrypt image data and authenticate the header
        aes = AESGCM(key)
        encrypted_body = aes.encrypt(nonce, body, header)

        # Save key and nonce together
        with open(KEY_FILE, "wb") as file:
            file.write(key + nonce)

        # Keep the original BMP header unchanged
        with open(ENCRYPTED_FILE, "wb") as file:
            file.write(header + encrypted_body)

        print("\n========== ENCRYPTION ==========")
        print("Original image:", filename)
        print("Generated AES Key:", key.hex())
        print("Encrypted image:", ENCRYPTED_FILE)

        print("\nOpening encrypted image...")
        open_image(ENCRYPTED_FILE)

    except FileNotFoundError:
        print("Error: Image file not found.")

    except Exception as e:
        print("Encryption error:", e)


def decrypt_image():
    try:
        # Load the saved key and nonce
        with open(KEY_FILE, "rb") as file:
            saved_data = file.read()

        if len(saved_data) != 44:
            print("Error: Invalid key file.")
            return

        key = saved_data[:32]
        nonce = saved_data[32:]

        # Read encrypted BMP
        with open(ENCRYPTED_FILE, "rb") as file:
            encrypted_data = file.read()

        header = encrypted_data[:HEADER_SIZE]
        encrypted_body = encrypted_data[HEADER_SIZE:]

        # Decrypt and verify authenticity
        aes = AESGCM(key)
        decrypted_body = aes.decrypt(nonce, encrypted_body, header)

        # Reconstruct the original BMP
        with open(DECRYPTED_FILE, "wb") as file:
            file.write(header + decrypted_body)

        print("\n========== DECRYPTION ==========")
        print("Encrypted image:", ENCRYPTED_FILE)
        print("Decrypted image:", DECRYPTED_FILE)

        print("\nOpening decrypted image...")
        open_image(DECRYPTED_FILE)

    except FileNotFoundError:
        print("Error: Required image or key file not found.")

    except Exception:
        print("Decryption failed: Incorrect key or corrupted encrypted image.")


def main():
    while True:
        print("\n========== IMAGE ENCRYPTION SYSTEM ==========")
        print("1. Encrypt Image")
        print("2. Decrypt Image")
        print("3. Exit")

        choice = input("\nEnter your choice: ")

        if choice == "1":
            encrypt_image()

        elif choice == "2":
            decrypt_image()

        elif choice == "3":
            print("Exiting program...")
            break

        else:
            print("Invalid choice. Try again.")


if __name__ == "__main__":
    main()


#image_path
#C:\Users\sneha\OneDrive\Desktop\secret.bmp
