"""
AES (Advanced Encryption Standard) Encryption/Decryption Module
Uses AES-256-CBC mode with PKCS7 padding.
"""

import os
import base64
import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding


def derive_key(password: str) -> bytes:
    """Derive a 256-bit key from a password using SHA-256."""
    return hashlib.sha256(password.encode()).digest()


def aes_encrypt(plaintext: str, password: str) -> str:
    """
    Encrypt plaintext using AES-256-CBC.

    Args:
        plaintext: The message to encrypt.
        password: Password used to derive the AES key.

    Returns:
        Base64-encoded string of IV + ciphertext.
    """
    key = derive_key(password)
    iv = os.urandom(16)  # 128-bit random IV

    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(plaintext.encode()) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()

    # Prepend IV to ciphertext and encode as base64
    encrypted = base64.b64encode(iv + ciphertext).decode()
    return encrypted


def aes_decrypt(encrypted_text: str, password: str) -> str:
    """
    Decrypt AES-256-CBC encrypted text.

    Args:
        encrypted_text: Base64-encoded IV + ciphertext.
        password: Password used during encryption.

    Returns:
        Decrypted plaintext string.

    Raises:
        ValueError: If decryption fails (wrong password or corrupted data).
    """
    key = derive_key(password)

    try:
        raw = base64.b64decode(encrypted_text)
        iv = raw[:16]
        ciphertext = raw[16:]

        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

        unpadder = padding.PKCS7(128).unpadder()
        plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()
        return plaintext.decode()
    except Exception as e:
        raise ValueError(f"AES decryption failed: {e}. Check your password.")


def aes_encrypt_file(input_path: str, output_path: str, password: str) -> None:
    """Encrypt a file using AES-256-CBC."""
    with open(input_path, "rb") as f:
        data = f.read()

    key = derive_key(password)
    iv = os.urandom(16)

    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(data) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()

    with open(output_path, "wb") as f:
        f.write(iv + ciphertext)

    print(f"[AES] File encrypted → {output_path}")


def aes_decrypt_file(input_path: str, output_path: str, password: str) -> None:
    """Decrypt an AES-256-CBC encrypted file."""
    with open(input_path, "rb") as f:
        raw = f.read()

    key = derive_key(password)
    iv = raw[:16]
    ciphertext = raw[16:]

    try:
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

        unpadder = padding.PKCS7(128).unpadder()
        plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()

        with open(output_path, "wb") as f:
            f.write(plaintext)

        print(f"[AES] File decrypted → {output_path}")
    except Exception as e:
        raise ValueError(f"AES file decryption failed: {e}")
