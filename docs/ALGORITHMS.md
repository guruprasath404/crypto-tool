# Algorithm Deep-Dive

## AES-256-CBC

**AES (Advanced Encryption Standard)** is a symmetric block cipher standardized by NIST in 2001.

### How it works:
1. The 256-bit key is derived from your password using SHA-256
2. A random 16-byte IV (Initialization Vector) is generated per encryption
3. Plaintext is padded to a multiple of 16 bytes (PKCS7)
4. Each 16-byte block is XORed with the previous ciphertext block (CBC mode), then encrypted
5. Output: IV prepended to ciphertext, base64-encoded

### Why CBC + random IV?
- Same plaintext encrypted twice produces different ciphertext (IV randomness)
- Prevents pattern analysis attacks

---

## RSA-2048-OAEP

**RSA (Rivest–Shamir–Adleman)** is an asymmetric algorithm based on the difficulty of factoring large integers.

### How it works:
1. Generate two large primes p and q; compute n = p*q (modulus)
2. Public key = (n, e=65537); Private key = (n, d) where e*d ≡ 1 mod φ(n)
3. Encrypt: C = M^e mod n
4. Decrypt: M = C^d mod n
5. OAEP padding adds randomness and prevents chosen-ciphertext attacks

### Key size:
- 2048-bit: Current minimum recommendation (2^2048 ≈ 10^617 possible factors)
- 4096-bit: Higher security, ~4x slower

---

## Hybrid Encryption (RSA + AES)

Used in file encryption and real-world protocols (TLS/HTTPS):

```
Sender:
  1. Generate random 256-bit AES session key
  2. Encrypt session key with recipient's RSA public key  → small payload
  3. Encrypt actual data with AES session key             → fast, unlimited size
  4. Send: [RSA-encrypted key] + [AES-encrypted data]

Receiver:
  1. Decrypt session key using RSA private key
  2. Decrypt data using recovered AES session key
```

This combines the best of both: **RSA's key distribution** + **AES's speed**.
