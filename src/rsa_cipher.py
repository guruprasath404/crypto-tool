"""
RSA Encryption/Decryption Module
Uses RSA-2048 with OAEP padding (SHA-256).
"""

import os
import base64
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend


def generate_rsa_keypair(key_size: int = 2048):
    """
    Generate an RSA key pair.

    Args:
        key_size: Key size in bits (default 2048, recommended minimum).

    Returns:
        Tuple of (private_key, public_key) objects.
    """
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )
    public_key = private_key.public_key()
    return private_key, public_key


def save_private_key(private_key, filepath: str, password: str = None) -> None:
    """Save private key to PEM file (optionally password-protected)."""
    encryption = (
        serialization.BestAvailableEncryption(password.encode())
        if password
        else serialization.NoEncryption()
    )
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=encryption
    )
    with open(filepath, "wb") as f:
        f.write(pem)
    print(f"[RSA] Private key saved → {filepath}")


def save_public_key(public_key, filepath: str) -> None:
    """Save public key to PEM file."""
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    with open(filepath, "wb") as f:
        f.write(pem)
    print(f"[RSA] Public key saved → {filepath}")


def load_private_key(filepath: str, password: str = None):
    """Load private key from PEM file."""
    with open(filepath, "rb") as f:
        pem_data = f.read()
    pw = password.encode() if password else None
    return serialization.load_pem_private_key(pem_data, password=pw, backend=default_backend())


def load_public_key(filepath: str):
    """Load public key from PEM file."""
    with open(filepath, "rb") as f:
        pem_data = f.read()
    return serialization.load_pem_public_key(pem_data, backend=default_backend())


def rsa_encrypt(plaintext: str, public_key) -> str:
    """
    Encrypt plaintext using RSA-OAEP (SHA-256).

    Args:
        plaintext: Message to encrypt (max ~214 bytes for RSA-2048).
        public_key: RSA public key object.

    Returns:
        Base64-encoded ciphertext string.
    """
    ciphertext = public_key.encrypt(
        plaintext.encode(),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return base64.b64encode(ciphertext).decode()


def rsa_decrypt(encrypted_text: str, private_key) -> str:
    """
    Decrypt RSA-OAEP encrypted text.

    Args:
        encrypted_text: Base64-encoded ciphertext.
        private_key: RSA private key object.

    Returns:
        Decrypted plaintext string.
    """
    try:
        ciphertext = base64.b64decode(encrypted_text)
        plaintext = private_key.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return plaintext.decode()
    except Exception as e:
        raise ValueError(f"RSA decryption failed: {e}. Ensure you're using the correct private key.")


def rsa_encrypt_file(input_path: str, output_path: str, public_key) -> None:
    """
    Encrypt a file using RSA + AES hybrid encryption.
    (RSA encrypts a random AES key; AES encrypts the actual file data.)
    """
    from src.aes_cipher import derive_key, aes_encrypt
    import os

    # Generate a random session key
    session_key = base64.b64encode(os.urandom(32)).decode()

    # Encrypt the session key with RSA
    encrypted_session_key = rsa_encrypt(session_key, public_key)

    # Encrypt file content with AES using the session key
    with open(input_path, "rb") as f:
        data = f.read()

    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import padding as sym_padding

    key = base64.b64decode(session_key)
    iv = os.urandom(16)
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    # Save: [4 bytes: len of encrypted_session_key][encrypted_session_key][iv][ciphertext]
    enc_key_bytes = encrypted_session_key.encode()
    with open(output_path, "wb") as f:
        f.write(len(enc_key_bytes).to_bytes(4, "big"))
        f.write(enc_key_bytes)
        f.write(iv)
        f.write(ciphertext)

    print(f"[RSA+AES Hybrid] File encrypted → {output_path}")


def rsa_decrypt_file(input_path: str, output_path: str, private_key) -> None:
    """Decrypt a hybrid RSA+AES encrypted file."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import padding as sym_padding

    with open(input_path, "rb") as f:
        key_len = int.from_bytes(f.read(4), "big")
        enc_key_bytes = f.read(key_len)
        iv = f.read(16)
        ciphertext = f.read()

    # Decrypt session key with RSA
    session_key = rsa_decrypt(enc_key_bytes.decode(), private_key)
    key = base64.b64decode(session_key)

    # Decrypt file with AES
    try:
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()
        unpadder = sym_padding.PKCS7(128).unpadder()
        plaintext = unpadder.update(padded) + unpadder.finalize()

        with open(output_path, "wb") as f:
            f.write(plaintext)

        print(f"[RSA+AES Hybrid] File decrypted → {output_path}")
    except Exception as e:
        raise ValueError(f"RSA file decryption failed: {e}")
