"""Tests for RSA encryption/decryption module."""

import pytest
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.rsa_cipher import (
    generate_rsa_keypair, save_private_key, save_public_key,
    load_private_key, load_public_key,
    rsa_encrypt, rsa_decrypt,
    rsa_encrypt_file, rsa_decrypt_file
)


@pytest.fixture(scope="module")
def rsa_keys():
    """Generate a reusable RSA key pair for tests."""
    return generate_rsa_keypair(2048)


class TestRSAKeypairGeneration:
    def test_generate_returns_keypair(self, rsa_keys):
        private_key, public_key = rsa_keys
        assert private_key is not None
        assert public_key is not None

    def test_save_and_load_keys(self, rsa_keys, tmp_path):
        private_key, public_key = rsa_keys
        priv_path = str(tmp_path / "private.pem")
        pub_path = str(tmp_path / "public.pem")

        save_private_key(private_key, priv_path)
        save_public_key(public_key, pub_path)

        loaded_priv = load_private_key(priv_path)
        loaded_pub = load_public_key(pub_path)

        assert loaded_priv is not None
        assert loaded_pub is not None

    def test_save_and_load_password_protected_key(self, rsa_keys, tmp_path):
        private_key, _ = rsa_keys
        priv_path = str(tmp_path / "private_protected.pem")

        save_private_key(private_key, priv_path, password="keypassword")
        loaded = load_private_key(priv_path, password="keypassword")
        assert loaded is not None


class TestRSATextEncryption:
    def test_encrypt_decrypt_roundtrip(self, rsa_keys):
        private_key, public_key = rsa_keys
        plaintext = "Hello RSA World!"
        encrypted = rsa_encrypt(plaintext, public_key)
        decrypted = rsa_decrypt(encrypted, private_key)
        assert decrypted == plaintext

    def test_encrypt_returns_string(self, rsa_keys):
        _, public_key = rsa_keys
        result = rsa_encrypt("Hello", public_key)
        assert isinstance(result, str)

    def test_different_encryptions_for_same_input(self, rsa_keys):
        """RSA-OAEP uses random padding → different ciphertexts each time."""
        _, public_key = rsa_keys
        enc1 = rsa_encrypt("Hello", public_key)
        enc2 = rsa_encrypt("Hello", public_key)
        assert enc1 != enc2

    def test_wrong_key_raises_error(self, tmp_path):
        priv1, pub1 = generate_rsa_keypair(2048)
        priv2, pub2 = generate_rsa_keypair(2048)

        encrypted = rsa_encrypt("Secret", pub1)
        with pytest.raises(ValueError):
            rsa_decrypt(encrypted, priv2)

    def test_unicode_message(self, rsa_keys):
        private_key, public_key = rsa_keys
        plaintext = "Secure: 密码 🔑"
        encrypted = rsa_encrypt(plaintext, public_key)
        decrypted = rsa_decrypt(encrypted, private_key)
        assert decrypted == plaintext


class TestRSAFileEncryption:
    def test_file_roundtrip(self, rsa_keys, tmp_path):
        private_key, public_key = rsa_keys
        input_file = tmp_path / "test.txt"
        enc_file = tmp_path / "test.rsa.enc"
        dec_file = tmp_path / "test_dec.txt"

        original = "Top secret document content!\nLine 2."
        input_file.write_text(original)

        rsa_encrypt_file(str(input_file), str(enc_file), public_key)
        rsa_decrypt_file(str(enc_file), str(dec_file), private_key)

        assert dec_file.read_text() == original

    def test_large_file_roundtrip(self, rsa_keys, tmp_path):
        """RSA+AES hybrid should handle large files (unlike plain RSA)."""
        private_key, public_key = rsa_keys
        input_file = tmp_path / "large.bin"
        enc_file = tmp_path / "large.enc"
        dec_file = tmp_path / "large_dec.bin"

        original = os.urandom(1024 * 100)  # 100KB
        input_file.write_bytes(original)

        rsa_encrypt_file(str(input_file), str(enc_file), public_key)
        rsa_decrypt_file(str(enc_file), str(dec_file), private_key)

        assert dec_file.read_bytes() == original
