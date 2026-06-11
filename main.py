#!/usr/bin/env python3
"""
CryptoTool - Data Encryption and Decryption Tool
CLI entry point.

Usage:
    python main.py aes encrypt --text "Hello World" --password mypass
    python main.py aes decrypt --text <encrypted> --password mypass
    python main.py rsa generate --output keys/
    python main.py rsa encrypt --text "Hello" --pubkey keys/public.pem
    python main.py rsa decrypt --text <encrypted> --privkey keys/private.pem
    python main.py aes encrypt-file --input file.txt --output file.enc --password mypass
    python main.py rsa encrypt-file --input file.txt --output file.enc --pubkey keys/public.pem
    python main.py benchmark
"""

import argparse
import sys
import os


def cmd_aes_encrypt(args):
    from src.aes_cipher import aes_encrypt
    result = aes_encrypt(args.text, args.password)
    print(f"\n[AES Encrypted]\n{result}\n")


def cmd_aes_decrypt(args):
    from src.aes_cipher import aes_decrypt
    try:
        result = aes_decrypt(args.text, args.password)
        print(f"\n[AES Decrypted]\n{result}\n")
    except ValueError as e:
        print(f"\nError: {e}\n", file=sys.stderr)
        sys.exit(1)


def cmd_aes_encrypt_file(args):
    from src.aes_cipher import aes_encrypt_file
    aes_encrypt_file(args.input, args.output, args.password)


def cmd_aes_decrypt_file(args):
    from src.aes_cipher import aes_decrypt_file
    try:
        aes_decrypt_file(args.input, args.output, args.password)
    except ValueError as e:
        print(f"\nError: {e}\n", file=sys.stderr)
        sys.exit(1)


def cmd_rsa_generate(args):
    from src.rsa_cipher import generate_rsa_keypair, save_private_key, save_public_key
    os.makedirs(args.output, exist_ok=True)
    private_key, public_key = generate_rsa_keypair(args.keysize)
    priv_path = os.path.join(args.output, "private.pem")
    pub_path = os.path.join(args.output, "public.pem")
    pw = args.password if args.password else None
    save_private_key(private_key, priv_path, pw)
    save_public_key(public_key, pub_path)
    print(f"\n[RSA-{args.keysize}] Key pair generated in: {args.output}/\n")


def cmd_rsa_encrypt(args):
    from src.rsa_cipher import load_public_key, rsa_encrypt
    public_key = load_public_key(args.pubkey)
    result = rsa_encrypt(args.text, public_key)
    print(f"\n[RSA Encrypted]\n{result}\n")


def cmd_rsa_decrypt(args):
    from src.rsa_cipher import load_private_key, rsa_decrypt
    private_key = load_private_key(args.privkey, args.password)
    try:
        result = rsa_decrypt(args.text, private_key)
        print(f"\n[RSA Decrypted]\n{result}\n")
    except ValueError as e:
        print(f"\nError: {e}\n", file=sys.stderr)
        sys.exit(1)


def cmd_rsa_encrypt_file(args):
    from src.rsa_cipher import load_public_key, rsa_encrypt_file
    public_key = load_public_key(args.pubkey)
    rsa_encrypt_file(args.input, args.output, public_key)


def cmd_rsa_decrypt_file(args):
    from src.rsa_cipher import load_private_key, rsa_decrypt_file
    private_key = load_private_key(args.privkey, args.password)
    try:
        rsa_decrypt_file(args.input, args.output, private_key)
    except ValueError as e:
        print(f"\nError: {e}\n", file=sys.stderr)
        sys.exit(1)


def cmd_benchmark(args):
    from src.benchmark import run_full_benchmark
    text = args.text if hasattr(args, "text") and args.text else "Benchmark test message for encryption comparison!"
    run_full_benchmark(plaintext=text)


def main():
    parser = argparse.ArgumentParser(
        prog="cryptotool",
        description="CryptoTool: AES & RSA Encryption/Decryption Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    subparsers = parser.add_subparsers(dest="algo", required=True)

    # ── AES subcommands ──────────────────────────────────────────────────
    aes_parser = subparsers.add_parser("aes", help="AES-256-CBC operations")
    aes_sub = aes_parser.add_subparsers(dest="action", required=True)

    # aes encrypt
    p = aes_sub.add_parser("encrypt", help="Encrypt a text message")
    p.add_argument("--text", required=True, help="Plaintext to encrypt")
    p.add_argument("--password", required=True, help="Encryption password")
    p.set_defaults(func=cmd_aes_encrypt)

    # aes decrypt
    p = aes_sub.add_parser("decrypt", help="Decrypt a text message")
    p.add_argument("--text", required=True, help="Encrypted text (base64)")
    p.add_argument("--password", required=True, help="Decryption password")
    p.set_defaults(func=cmd_aes_decrypt)

    # aes encrypt-file
    p = aes_sub.add_parser("encrypt-file", help="Encrypt a file")
    p.add_argument("--input", required=True, help="Input file path")
    p.add_argument("--output", required=True, help="Output file path")
    p.add_argument("--password", required=True, help="Encryption password")
    p.set_defaults(func=cmd_aes_encrypt_file)

    # aes decrypt-file
    p = aes_sub.add_parser("decrypt-file", help="Decrypt a file")
    p.add_argument("--input", required=True, help="Input encrypted file path")
    p.add_argument("--output", required=True, help="Output file path")
    p.add_argument("--password", required=True, help="Decryption password")
    p.set_defaults(func=cmd_aes_decrypt_file)

    # ── RSA subcommands ──────────────────────────────────────────────────
    rsa_parser = subparsers.add_parser("rsa", help="RSA-2048-OAEP operations")
    rsa_sub = rsa_parser.add_subparsers(dest="action", required=True)

    # rsa generate
    p = rsa_sub.add_parser("generate", help="Generate RSA key pair")
    p.add_argument("--output", default="keys", help="Output directory (default: keys/)")
    p.add_argument("--keysize", type=int, default=2048, choices=[2048, 4096], help="Key size in bits")
    p.add_argument("--password", default=None, help="Optional password for private key")
    p.set_defaults(func=cmd_rsa_generate)

    # rsa encrypt
    p = rsa_sub.add_parser("encrypt", help="Encrypt a text message")
    p.add_argument("--text", required=True, help="Plaintext to encrypt")
    p.add_argument("--pubkey", required=True, help="Path to public key PEM file")
    p.set_defaults(func=cmd_rsa_encrypt)

    # rsa decrypt
    p = rsa_sub.add_parser("decrypt", help="Decrypt a text message")
    p.add_argument("--text", required=True, help="Encrypted text (base64)")
    p.add_argument("--privkey", required=True, help="Path to private key PEM file")
    p.add_argument("--password", default=None, help="Private key password if set")
    p.set_defaults(func=cmd_rsa_decrypt)

    # rsa encrypt-file
    p = rsa_sub.add_parser("encrypt-file", help="Encrypt a file (hybrid RSA+AES)")
    p.add_argument("--input", required=True, help="Input file path")
    p.add_argument("--output", required=True, help="Output file path")
    p.add_argument("--pubkey", required=True, help="Path to public key PEM file")
    p.set_defaults(func=cmd_rsa_encrypt_file)

    # rsa decrypt-file
    p = rsa_sub.add_parser("decrypt-file", help="Decrypt a file (hybrid RSA+AES)")
    p.add_argument("--input", required=True, help="Input encrypted file path")
    p.add_argument("--output", required=True, help="Output file path")
    p.add_argument("--privkey", required=True, help="Path to private key PEM file")
    p.add_argument("--password", default=None, help="Private key password if set")
    p.set_defaults(func=cmd_rsa_decrypt_file)

    # ── Benchmark subcommand ─────────────────────────────────────────────
    bench_parser = subparsers.add_parser("benchmark", help="Compare AES vs RSA performance")
    bench_parser.add_argument("--text", default=None, help="Custom plaintext for benchmark")
    bench_parser.set_defaults(func=cmd_benchmark)

    # Parse and dispatch
    args = parser.parse_args()
    if hasattr(args, "func"):
        args.func(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
