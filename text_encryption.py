
import os
import base64

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad


# =====================================
# AES ENCRYPTION
# =====================================

def aes_encrypt():
    message = input("\nEnter text to encrypt: ")

    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)

    aes = AESGCM(key)
    encrypted = aes.encrypt(nonce, message.encode(), None)

    with open("aes_key.bin", "wb") as f:
        f.write(key)

    with open("aes_encrypted.bin", "wb") as f:
        f.write(nonce + encrypted)

    print("\n========== AES ENCRYPTION ==========")
    print("Original Text:", message)
    print("Generated Key:", key.hex())
    print("Encrypted Text:", base64.b64encode(encrypted).decode())
    print("====================================")


def aes_decrypt():
    try:
        with open("aes_key.bin", "rb") as f:
            key = f.read()

        with open("aes_encrypted.bin", "rb") as f:
            data = f.read()

        nonce = data[:12]
        encrypted = data[12:]

        aes = AESGCM(key)
        decrypted = aes.decrypt(nonce, encrypted, None)

        print("\n========== AES DECRYPTION ==========")
        print("Encrypted Text:", base64.b64encode(encrypted).decode())
        print("Decrypted Text:", decrypted.decode())
        print("====================================")

    except FileNotFoundError:
        print("Please encrypt a message first.")
    except Exception:
        print("Decryption failed!")


# =====================================
# RSA KEY GENERATION
# =====================================

def rsa_generate_keys():

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    with open("private_key.pem", "wb") as f:
        f.write(private_pem)

    with open("public_key.pem", "wb") as f:
        f.write(public_pem)

    print("\n========== RSA KEY GENERATION ==========")
    print("Generated Public Key:\n", public_pem.decode())
    print("========================================")


# =====================================
# RSA ENCRYPTION
# =====================================

def rsa_encrypt():

    try:
        with open("public_key.pem", "rb") as f:
            public_key = serialization.load_pem_public_key(f.read())

        message = input("\nEnter a short message to encrypt: ")

        encrypted = public_key.encrypt(
            message.encode(),
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        with open("rsa_encrypted.bin", "wb") as f:
            f.write(encrypted)

        print("\n========== RSA ENCRYPTION ==========")
        print("Original Text:", message)
        print("Encrypted Text:", base64.b64encode(encrypted).decode())
        print("====================================")

    except FileNotFoundError:
        print("Generate RSA keys first.")
    except Exception as e:
        print("Encryption error:", e)


# =====================================
# RSA DECRYPTION
# =====================================

def rsa_decrypt():

    try:
        with open("private_key.pem", "rb") as f:
            private_key = serialization.load_pem_private_key(
                f.read(), password=None
            )

        with open("rsa_encrypted.bin", "rb") as f:
            encrypted = f.read()

        decrypted = private_key.decrypt(
            encrypted,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        print("\n========== RSA DECRYPTION ==========")
        print("Encrypted Text:", base64.b64encode(encrypted).decode())
        print("Decrypted Text:", decrypted.decode())
        print("====================================")

    except FileNotFoundError:
        print("Generate keys and encrypt a message first.")
    except Exception:
        print("Decryption failed!")


# =====================================
# DES ENCRYPTION
# =====================================

def des_encrypt():

    message = input("\nEnter text to encrypt: ")

    key = os.urandom(8)
    iv = os.urandom(8)

    cipher = DES.new(key, DES.MODE_CBC, iv)
    encrypted = cipher.encrypt(pad(message.encode(), 8))

    with open("des_key.bin", "wb") as f:
        f.write(key)

    with open("des_encrypted.bin", "wb") as f:
        f.write(iv + encrypted)

    print("\n========== DES ENCRYPTION ==========")
    print("Original Text:", message)
    print("Generated Key:", key.hex())
    print("Encrypted Text:", base64.b64encode(encrypted).decode())
    print("====================================")


# =====================================
# DES DECRYPTION
# =====================================

def des_decrypt():

    try:
        with open("des_key.bin", "rb") as f:
            key = f.read()

        with open("des_encrypted.bin", "rb") as f:
            data = f.read()

        iv = data[:8]
        encrypted = data[8:]

        cipher = DES.new(key, DES.MODE_CBC, iv)
        decrypted = unpad(cipher.decrypt(encrypted), 8)

        print("\n========== DES DECRYPTION ==========")
        print("Encrypted Text:", base64.b64encode(encrypted).decode())
        print("Decrypted Text:", decrypted.decode())
        print("====================================")

    except FileNotFoundError:
        print("Encrypt a message first.")
    except Exception:
        print("Decryption failed!")


# =====================================
# MAIN MENU
# =====================================

while True:

    print("\n===================================")
    print("       TEXT ENCRYPTION TOOL")
    print("===================================")
    print("1. AES Encryption")
    print("2. AES Decryption")
    print("3. RSA Key Generation")
    print("4. RSA Encryption")
    print("5. RSA Decryption")
    print("6. DES Encryption")
    print("7. DES Decryption")
    print("8. Exit")

    choice = input("\nEnter your choice: ")

    if choice == "1":
        aes_encrypt()

    elif choice == "2":
        aes_decrypt()

    elif choice == "3":
        rsa_generate_keys()

    elif choice == "4":
        rsa_encrypt()

    elif choice == "5":
        rsa_decrypt()

    elif choice == "6":
        des_encrypt()

    elif choice == "7":
        des_decrypt()

    elif choice == "8":
        print("\nThank you for using Text Encryption Tool!")
        break

    else:
        print("Invalid choice! Please try again.")
