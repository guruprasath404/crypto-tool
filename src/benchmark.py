"""
Benchmark Module: Compare AES vs RSA performance and security characteristics.
"""

import time
import os
import statistics
from src.aes_cipher import aes_encrypt, aes_decrypt
from src.rsa_cipher import generate_rsa_keypair, rsa_encrypt, rsa_decrypt


def benchmark_aes(plaintext: str, password: str, iterations: int = 100) -> dict:
    """Benchmark AES encryption/decryption speed."""
    encrypt_times = []
    decrypt_times = []

    # Pre-encrypt once for decrypt benchmarking
    encrypted = aes_encrypt(plaintext, password)

    for _ in range(iterations):
        # Encrypt
        start = time.perf_counter()
        enc = aes_encrypt(plaintext, password)
        encrypt_times.append(time.perf_counter() - start)

        # Decrypt
        start = time.perf_counter()
        aes_decrypt(enc, password)
        decrypt_times.append(time.perf_counter() - start)

    return {
        "algorithm": "AES-256-CBC",
        "iterations": iterations,
        "plaintext_length": len(plaintext),
        "ciphertext_length": len(encrypted),
        "encrypt_avg_ms": round(statistics.mean(encrypt_times) * 1000, 4),
        "encrypt_min_ms": round(min(encrypt_times) * 1000, 4),
        "encrypt_max_ms": round(max(encrypt_times) * 1000, 4),
        "decrypt_avg_ms": round(statistics.mean(decrypt_times) * 1000, 4),
        "decrypt_min_ms": round(min(decrypt_times) * 1000, 4),
        "decrypt_max_ms": round(max(decrypt_times) * 1000, 4),
    }


def benchmark_rsa(plaintext: str, key_size: int = 2048, iterations: int = 20) -> dict:
    """Benchmark RSA encryption/decryption speed."""
    print(f"  Generating RSA-{key_size} key pair for benchmark...")
    private_key, public_key = generate_rsa_keypair(key_size)

    encrypt_times = []
    decrypt_times = []
    encrypted = rsa_encrypt(plaintext, public_key)

    for _ in range(iterations):
        start = time.perf_counter()
        enc = rsa_encrypt(plaintext, public_key)
        encrypt_times.append(time.perf_counter() - start)

        start = time.perf_counter()
        rsa_decrypt(enc, private_key)
        decrypt_times.append(time.perf_counter() - start)

    return {
        "algorithm": f"RSA-{key_size}-OAEP",
        "iterations": iterations,
        "plaintext_length": len(plaintext),
        "ciphertext_length": len(encrypted),
        "encrypt_avg_ms": round(statistics.mean(encrypt_times) * 1000, 4),
        "encrypt_min_ms": round(min(encrypt_times) * 1000, 4),
        "encrypt_max_ms": round(max(encrypt_times) * 1000, 4),
        "decrypt_avg_ms": round(statistics.mean(decrypt_times) * 1000, 4),
        "decrypt_min_ms": round(min(decrypt_times) * 1000, 4),
        "decrypt_max_ms": round(max(decrypt_times) * 1000, 4),
    }


def print_benchmark_report(aes_result: dict, rsa_result: dict) -> None:
    """Print a formatted comparison report."""
    print("\n" + "=" * 65)
    print("       ENCRYPTION ALGORITHM BENCHMARK REPORT")
    print("=" * 65)

    def print_row(label, aes_val, rsa_val):
        print(f"  {label:<30} {str(aes_val):<15} {str(rsa_val):<15}")

    print(f"\n  {'Metric':<30} {'AES-256-CBC':<15} {rsa_result['algorithm']:<15}")
    print("  " + "-" * 60)
    print_row("Iterations", aes_result["iterations"], rsa_result["iterations"])
    print_row("Plaintext length (chars)", aes_result["plaintext_length"], rsa_result["plaintext_length"])
    print_row("Ciphertext length (chars)", aes_result["ciphertext_length"], rsa_result["ciphertext_length"])
    print_row("Encrypt avg (ms)", aes_result["encrypt_avg_ms"], rsa_result["encrypt_avg_ms"])
    print_row("Decrypt avg (ms)", aes_result["decrypt_avg_ms"], rsa_result["decrypt_avg_ms"])
    print_row("Encrypt min (ms)", aes_result["encrypt_min_ms"], rsa_result["encrypt_min_ms"])
    print_row("Encrypt max (ms)", aes_result["encrypt_max_ms"], rsa_result["encrypt_max_ms"])

    print("\n" + "=" * 65)
    print("  SECURITY vs PERFORMANCE TRADE-OFF SUMMARY")
    print("=" * 65)
    print("""
  AES-256-CBC:
    ✔ Very fast (symmetric key, hardware-accelerated on modern CPUs)
    ✔ Scales to large files with constant speed
    ✔ 256-bit key — quantum-resistant (Grover's: ~128-bit effective)
    ✗ Key must be shared securely between parties
    ✗ Key management is the main challenge

  RSA-2048-OAEP:
    ✔ Asymmetric — public key can be shared openly
    ✔ Perfect for key exchange and digital signatures
    ✗ ~100–1000x slower than AES
    ✗ Limited plaintext size (~214 bytes for RSA-2048)
    ✗ Vulnerable to quantum computers (Shor's algorithm)

  BEST PRACTICE (Hybrid Encryption):
    → Use RSA to encrypt an AES session key.
    → Use AES to encrypt the actual data.
    → This is how TLS/HTTPS works in practice.
""")


def run_full_benchmark(plaintext: str = "Hello, this is a secret benchmark message!", password: str = "benchmarkpassword123") -> None:
    """Run the full AES vs RSA benchmark."""
    print(f"\n  Benchmarking with plaintext: '{plaintext}'")
    print("  Running AES benchmark (100 iterations)...")
    aes_result = benchmark_aes(plaintext, password, iterations=100)

    print("  Running RSA benchmark (20 iterations)...")
    rsa_result = benchmark_rsa(plaintext, key_size=2048, iterations=20)

    print_benchmark_report(aes_result, rsa_result)
