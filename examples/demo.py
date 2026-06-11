#!/usr/bin/env python3
"""
Quick demo: shows AES + RSA encrypt/decrypt + benchmark in one run.
Run: python examples/demo.py
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.aes_cipher import aes_encrypt, aes_decrypt
from src.rsa_cipher import generate_rsa_keypair, rsa_encrypt, rsa_decrypt, save_private_key, save_public_key
from src.benchmark import run_full_benchmark


def separator(title):
    print(f"\n{'='*55}")
    print(f"  {title}")
    print('='*55)


def demo_aes():
    separator("AES-256-CBC DEMO")
    password = "demo_password_2024"
    message = "This is a secret message encrypted with AES-256!"
    print(f"  Original  : {message}")

    encrypted = aes_encrypt(message, password)
    print(f"  Encrypted : {encrypted[:60]}...")

    decrypted = aes_decrypt(encrypted, password)
    print(f"  Decrypted : {decrypted}")
    print(f"  Match     : {'✓ YES' if decrypted == message else '✗ NO'}")


def demo_rsa():
    separator("RSA-2048-OAEP DEMO")
    print("  Generating 2048-bit RSA key pair...")
    private_key, public_key = generate_rsa_keypair(2048)

    message = "Hello RSA! Short messages only."
    print(f"  Original  : {message}")

    encrypted = rsa_encrypt(message, public_key)
    print(f"  Encrypted : {encrypted[:60]}...")

    decrypted = rsa_decrypt(encrypted, private_key)
    print(f"  Decrypted : {decrypted}")
    print(f"  Match     : {'✓ YES' if decrypted == message else '✗ NO'}")

    # Save keys to /tmp for demo
    os.makedirs("/tmp/crypto_demo_keys", exist_ok=True)
    save_private_key(private_key, "/tmp/crypto_demo_keys/private.pem")
    save_public_key(public_key, "/tmp/crypto_demo_keys/public.pem")
    print("  Keys saved to /tmp/crypto_demo_keys/")


def demo_benchmark():
    separator("BENCHMARK: AES vs RSA")
    run_full_benchmark(
        plaintext="Benchmarking AES vs RSA performance!",
        password="benchpass"
    )


if __name__ == "__main__":
    demo_aes()
    demo_rsa()
    demo_benchmark()
