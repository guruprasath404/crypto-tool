"""Tests for AES encryption/decryption module."""

import pytest
import os
import tempfile
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.aes_cipher import aes_encrypt, aes_decrypt, aes_encrypt_file, aes_decrypt_file


class TestAESTextEncryption:
    def test_encrypt_returns_string(self):
        result = aes_encrypt("Hello", "password")
        assert isinstance(result, str)

    def test_encrypt_decrypt_roundtrip(self):
        plaintext = "Secret message 123!"
        password = "mypassword"
        encrypted = aes_encrypt(plaintext, password)
        decrypted = aes_decrypt(encrypted, password)
        assert decrypted == plaintext

    def test_different_encryptions_for_same_input(self):
        """AES-CBC with random IV should produce different ciphertexts."""
        enc1 = aes_encrypt("Hello", "password")
        enc2 = aes_encrypt("Hello", "password")
        assert enc1 != enc2  # Different IVs → different outputs

    def test_wrong_password_raises_error(self):
        encrypted = aes_encrypt("Secret", "correctpassword")
        with pytest.raises(ValueError):
            aes_decrypt(encrypted, "wrongpassword")

    def test_empty_string(self):
        encrypted = aes_encrypt("", "password")
        decrypted = aes_decrypt(encrypted, "password")
        assert decrypted == ""

    def test_unicode_plaintext(self):
        plaintext = "Hello 世界 🔒 Привет"
        encrypted = aes_encrypt(plaintext, "unicodepass")
        decrypted = aes_decrypt(encrypted, "unicodepass")
        assert decrypted == plaintext

    def test_long_message(self):
        plaintext = "A" * 10000
        encrypted = aes_encrypt(plaintext, "longmsgpass")
        decrypted = aes_decrypt(encrypted, "longmsgpass")
        assert decrypted == plaintext


class TestAESFileEncryption:
    def test_file_encrypt_decrypt_roundtrip(self, tmp_path):
        input_file = tmp_path / "test.txt"
        enc_file = tmp_path / "test.enc"
        dec_file = tmp_path / "test_decrypted.txt"

        original = "This is a test file content.\nLine 2."
        input_file.write_text(original)

        aes_encrypt_file(str(input_file), str(enc_file), "filepassword")
        aes_decrypt_file(str(enc_file), str(dec_file), "filepassword")

        assert dec_file.read_text() == original

    def test_binary_file_roundtrip(self, tmp_path):
        input_file = tmp_path / "binary.bin"
        enc_file = tmp_path / "binary.enc"
        dec_file = tmp_path / "binary_dec.bin"

        original = bytes(range(256)) * 100
        input_file.write_bytes(original)

        aes_encrypt_file(str(input_file), str(enc_file), "binpass")
        aes_decrypt_file(str(enc_file), str(dec_file), "binpass")

        assert dec_file.read_bytes() == original

    def test_wrong_password_file_raises_error(self, tmp_path):
        input_file = tmp_path / "test.txt"
        enc_file = tmp_path / "test.enc"
        dec_file = tmp_path / "test_dec.txt"

        input_file.write_text("Secret content")
        aes_encrypt_file(str(input_file), str(enc_file), "correctpass")

        with pytest.raises(ValueError):
            aes_decrypt_file(str(enc_file), str(dec_file), "wrongpass")
