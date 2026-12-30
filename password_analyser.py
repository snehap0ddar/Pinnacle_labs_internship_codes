
import os
import re
import math
import getpass

from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


HASH_FILE = "password_hash.bin"

COMMON_PASSWORDS = [
    "password",
    "password123",
    "123456",
    "123456789",
    "qwerty",
    "admin",
    "welcome",
    "letmein",
    "iloveyou"
]


def analyse_password(password):

    print("\n========== PASSWORD ANALYSIS ==========")

    length = len(password)

    uppercase = bool(re.search(r"[A-Z]", password))
    lowercase = bool(re.search(r"[a-z]", password))
    digits = bool(re.search(r"[0-9]", password))
    special = bool(re.search(r"[^A-Za-z0-9]", password))

    print("\nPassword Length:", length)
    print("Uppercase Letters:", uppercase)
    print("Lowercase Letters:", lowercase)
    print("Numbers:", digits)
    print("Special Characters:", special)

    # Check common passwords
    common = password.lower() in COMMON_PASSWORDS

    # Check repeated characters
    repeated = bool(re.search(r"(.)\1{2,}", password))

    # Check simple sequences
    sequences = [
        "1234", "2345", "3456",
        "abcd", "bcde", "cdef",
        "qwerty"
    ]

    sequential = any(
        sequence in password.lower()
        for sequence in sequences
    )

    print("\n========== WEAKNESS CHECK ==========")

    print("Common Password:", common)
    print("Repeated Characters:", repeated)
    print("Sequential Pattern:", sequential)

    # Estimate possible character combinations
    character_set = 0

    if lowercase:
        character_set += 26

    if uppercase:
        character_set += 26

    if digits:
        character_set += 10

    if special:
        character_set += 33

    if character_set > 0:
        possible_combinations = character_set ** length
        entropy = length * math.log2(character_set)
    else:
        possible_combinations = 0
        entropy = 0

    print("\n========== BRUTE FORCE ESTIMATE ==========")

    print("Possible Character Set Size:", character_set)
    print("Estimated Search Space:", possible_combinations)
    print("Estimated Entropy:", round(entropy, 2), "bits")

    # Simple educational strength classification
    score = 0

    if length >= 8:
        score += 1

    if length >= 12:
        score += 1

    if length >= 16:
        score += 1

    if uppercase and lowercase:
        score += 1

    if digits:
        score += 1

    if special:
        score += 1

    if common or repeated or sequential:
        score = min(score, 1)

    if score <= 1:
        strength = "Very Weak"
    elif score <= 2:
        strength = "Weak"
    elif score <= 3:
        strength = "Moderate"
    elif score <= 4:
        strength = "Strong"
    else:
        strength = "Very Strong"

    print("\n========== FINAL RESULT ==========")
    print("Password Strength:", strength)

    print("\nSuggestions:")

    if length < 12:
        print("- Use at least 12 characters.")

    if not uppercase:
        print("- Include uppercase letters.")

    if not lowercase:
        print("- Include lowercase letters.")

    if not digits:
        print("- Include numbers.")

    if not special:
        print("- Include special characters.")

    if common:
        print("- Avoid commonly used passwords.")

    if repeated:
        print("- Avoid repeating characters.")

    if sequential:
        print("- Avoid predictable sequences.")

    if not any([
        length < 12,
        not uppercase,
        not lowercase,
        not digits,
        not special,
        common,
        repeated,
        sequential
    ]):
        print("- No basic weaknesses detected.")

    print("========================================")


def generate_password_hash():

    print("\n========== PASSWORD HASHING ==========")

    password = getpass.getpass("Enter password to hash: ")

    if not password:
        print("Password cannot be empty.")
        return

    # Generate a unique 16-byte salt
    salt = os.urandom(16)

    # Scrypt parameters from the book
    kdf = Scrypt(
        salt=salt,
        length=32,
        n=2**14,
        r=8,
        p=1
    )

    # Derive password hash
    key = kdf.derive(password.encode())

    # Save salt and derived hash
    with open(HASH_FILE, "wb") as file:
        file.write(salt + key)

    print("\nPassword hash generated successfully.")
    print("Generated Salt:", salt.hex())
    print("Derived Password Hash:", key.hex())
    print("Hashing Algorithm: Scrypt")

    print("======================================")


def verify_password():

    print("\n========== PASSWORD VERIFICATION ==========")

    if not os.path.exists(HASH_FILE):
        print("No password hash found. Generate one first.")
        return

    password = getpass.getpass("Enter password to verify: ")

    if not password:
        print("Password cannot be empty.")
        return

    with open(HASH_FILE, "rb") as file:
        saved_data = file.read()

    if len(saved_data) != 48:
        print("Invalid password hash file.")
        return

    salt = saved_data[:16]
    saved_key = saved_data[16:]

    kdf = Scrypt(
        salt=salt,
        length=32,
        n=2**14,
        r=8,
        p=1
    )

    try:
        kdf.verify(password.encode(), saved_key)
        print("\nResult: Password Verified Successfully!")
        print("The entered password matches the stored hash.")

    except Exception:
        print("\nResult: Password Verification Failed!")
        print("The entered password does not match.")

    print("===========================================")


def main():

    while True:

        print("\n========== PASSWORD ANALYSER ==========")
        print("1. Analyse Password")
        print("2. Generate Password Hash")
        print("3. Verify Password")
        print("4. Exit")

        choice = input("\nEnter your choice: ")

        if choice == "1":

            password = getpass.getpass("Enter password: ")

            if password:
                analyse_password(password)
            else:
                print("Password cannot be empty.")

        elif choice == "2":
            generate_password_hash()

        elif choice == "3":
            verify_password()

        elif choice == "4":
            print("Exiting Password Analyser...")
            break

        else:
            print("Invalid choice. Try again.")


if __name__ == "__main__":
    main()
