# 🔐 CryptoTool – Data Encryption and Decryption Tool

A Python-based encryption/decryption tool implementing **AES-256-CBC** and **RSA-2048-OAEP** algorithms. Supports text messages and files, with a built-in benchmark to compare algorithm efficiency and security trade-offs.

---

## 📌 Project Overview

| Item | Details |
|------|---------|
| **Objective** | Encrypt and decrypt messages/files using industry-standard cryptographic algorithms |
| **Algorithms** | AES-256-CBC (symmetric), RSA-2048-OAEP (asymmetric) |
| **Skills** | Cryptography, encryption algorithms, security vs performance analysis |
| **Language** | Python 3.8+ |

---

## 🚀 Features

- ✅ **AES-256-CBC** — Fast symmetric encryption for text and files
- ✅ **RSA-2048-OAEP** — Asymmetric encryption with key pair generation
- ✅ **Hybrid Encryption** — RSA + AES combined for large file encryption (like TLS)
- ✅ **CLI Interface** — Full command-line tool for all operations
- ✅ **File Encryption** — Encrypt/decrypt any file type
- ✅ **Benchmark Module** — Compare AES vs RSA speed and analyze trade-offs
- ✅ **Unit Tests** — Comprehensive pytest test suite

---

## 📁 Project Structure

```
crypto_tool/
├── main.py                  # CLI entry point
├── requirements.txt
├── src/
│   ├── __init__.py
│   ├── aes_cipher.py        # AES-256-CBC encrypt/decrypt
│   ├── rsa_cipher.py        # RSA-2048-OAEP encrypt/decrypt
│   └── benchmark.py         # AES vs RSA performance comparison
├── tests/
│   ├── test_aes.py
│   └── test_rsa.py
├── examples/
│   └── demo.py              # Quick demo script
└── docs/
    └── ALGORITHMS.md        # Algorithm deep-dive
```

---

## ⚙️ Installation

```bash
# 1. Clone the repository
git clone https://github.com/YOUR_USERNAME/crypto-tool.git
cd crypto-tool

# 2. Create a virtual environment (recommended)
python -m venv venv
source venv/bin/activate        # Linux/macOS
venv\Scripts\activate           # Windows

# 3. Install dependencies
pip install -r requirements.txt
```

---

## 💻 Usage

### AES Encryption (Text)

```bash
# Encrypt
python main.py aes encrypt --text "Hello World" --password mypassword

# Decrypt
python main.py aes decrypt --text "<base64_ciphertext>" --password mypassword
```

### AES Encryption (File)

```bash
# Encrypt a file
python main.py aes encrypt-file --input secret.txt --output secret.enc --password mypassword

# Decrypt a file
python main.py aes decrypt-file --input secret.enc --output secret_decrypted.txt --password mypassword
```

### RSA Key Generation

```bash
# Generate a 2048-bit RSA key pair (saved to keys/ directory)
python main.py rsa generate --output keys/ --keysize 2048

# With password-protected private key
python main.py rsa generate --output keys/ --password mykeypassword
```

### RSA Encryption (Text)

```bash
# Encrypt (use public key)
python main.py rsa encrypt --text "Hello RSA" --pubkey keys/public.pem

# Decrypt (use private key)
python main.py rsa decrypt --text "<base64_ciphertext>" --privkey keys/private.pem
```

### RSA File Encryption (Hybrid RSA+AES)

```bash
# Encrypt (no file size limit — uses hybrid encryption)
python main.py rsa encrypt-file --input document.pdf --output document.enc --pubkey keys/public.pem

# Decrypt
python main.py rsa decrypt-file --input document.enc --output document_decrypted.pdf --privkey keys/private.pem
```

### Benchmark

```bash
# Compare AES vs RSA performance
python main.py benchmark

# With custom plaintext
python main.py benchmark --text "My custom benchmark message"
```

### Quick Demo

```bash
python examples/demo.py
```

---

## 🧪 Running Tests

```bash
# Run all tests
pytest tests/ -v

# Run only AES tests
pytest tests/test_aes.py -v

# Run only RSA tests
pytest tests/test_rsa.py -v
```

---

## 📊 Algorithm Comparison

| Feature | AES-256-CBC | RSA-2048-OAEP |
|---------|------------|----------------|
| Type | Symmetric | Asymmetric |
| Key | 256-bit password-derived | 2048-bit public/private pair |
| Speed | ⚡ Very fast (~0.1ms) | 🐢 Slow (~5–50ms) |
| Max plaintext | Unlimited | ~214 bytes |
| Key distribution | Shared secret needed | Public key openly sharable |
| Quantum resistance | ✅ (128-bit effective) | ❌ (Shor's algorithm) |
| Use case | Large data, files | Key exchange, short messages |

### Hybrid Encryption (Best of Both)

This tool implements **hybrid encryption** for file operations:
1. Generate a random AES session key
2. Encrypt the session key with RSA (small payload — RSA is fine)
3. Encrypt the actual data with AES (fast, no size limit)

This is exactly how **HTTPS/TLS** works.

---

## 🔒 Security Notes

- AES keys are derived using SHA-256 — use strong passwords
- Private keys can optionally be password-protected
- Random IVs are used for each AES encryption (no IV reuse)
- RSA uses OAEP padding with SHA-256 (more secure than PKCS1v15)
- **Never commit private keys to version control** — add `keys/` to `.gitignore`

---

## 📚 Learning Outcomes

1. **Hands-on experience** with AES and RSA cryptographic algorithms
2. **Understanding data confidentiality** — symmetric vs asymmetric encryption
3. **Security vs performance trade-offs** — benchmarked and analyzed
4. **Hybrid encryption** — how real-world protocols (TLS) combine both

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.
