# Cryptographic File Integrity & Hashing CLI

[![CI](https://github.com/Olasunkanmi975/crypto-integrity-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/Olasunkanmi975/crypto-integrity-cli/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Cipher](https://img.shields.io/badge/Encryption-AES--256--CBC%20%2B%20HMAC--SHA256-10B981?style=flat-square)](https://cryptography.io/)
[![KDF](https://img.shields.io/badge/KDF-PBKDF2--HMAC--SHA256-0EA5E9?style=flat-square)](https://datatracker.ietf.org/doc/html/rfc2898)

A production-oriented command-line cryptographic utility implementing **authenticated AES-256-CBC file encryption** (Encrypt-then-MAC) and **chunked SHA-256 / SHA-512 / SHA3-256 integrity verification** designed to protect sensitive files, detect silent tampering, and integrate into automated CI/CD security pipelines.

![Crypto Integrity CLI Demo](docs/demo.svg)

---

## Security Architecture

- **PBKDF2-HMAC-SHA256 Key Derivation**: Uses `600,000` iterations and a unique 16-byte cryptographically secure random salt (`os.urandom`) per file to defend against rainbow-table and dictionary attacks.
- **Encrypt-then-MAC Authenticated Container (`AOK1`)**: Derives two independent 256-bit keys (encryption key + HMAC key). Before decryption, verifies the `HMAC-SHA256` tag in constant time (`hmac.compare_digest`) to eliminate padding-oracle vulnerabilities and reject any tampered ciphertext.
- **Constant-Memory Chunked Streaming**: Streams both hashing and AES encryption in `64 KiB` blocks so multi-gigabyte archives are processed with negligible RAM overhead.
- **Directory Baseline Manifest & Tamper Auditing**: Snapshots entire directories into a JSON cryptographic manifest and flags modified, missing, or unexpectedly added files.
- **Pipeline-Ready Exit Codes**:
  - `0` — Integrity verified / operation succeeded
  - `1` — Tampering detected / hash mismatch / authentication failure
  - `2` — Usage or filesystem error

### Binary Container Format

```text
+------------+--------------+-----------+---------+-----------------+-----------------+
| MAGIC (4B) | ITERS (4B)   | SALT (16B)| IV (16B)| CIPHERTEXT (NB) | HMAC-SHA256(32B)|
|   "AOK1"   | uint32 (BE)  | random    | random  | AES-256-CBC     | over hdr + ct   |
+------------+--------------+-----------+---------+-----------------+-----------------+
```

---

## Quick Start

```bash
git clone https://github.com/Olasunkanmi975/crypto-integrity-cli.git
cd crypto-integrity-cli
pip install -r requirements.txt

# 1. Compute chunked SHA-256 hash
python crypto_cli.py hash document.pdf

# 2. Verify file against expected digest (returns exit code 0 or 1)
python crypto_cli.py verify document.pdf <expected_sha256_hex>

# 3. Baseline and audit an entire directory
python crypto_cli.py manifest ./configs -o baseline.json
python crypto_cli.py audit ./configs baseline.json

# 4. Authenticated AES-256-CBC encryption & decryption
python crypto_cli.py encrypt sensitive.pdf sensitive.aok
python crypto_cli.py decrypt sensitive.aok restored.pdf

# 5. Generate a cryptographically secure random passphrase or key
python crypto_cli.py keygen --bytes 32 --format urlsafe
```

Add `--json` before any subcommand for structured JSON output in CI/CD pipelines.

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

---

## Author

**Abubakar Olasunkanmi Kamarudeen** — Final-Year B.Sc. Cybersecurity Student, AI Engineer & IT Support Specialist  
[Portfolio](https://cybersec-portfolio-olive.vercel.app) · [LinkedIn](https://www.linkedin.com/in/abubakar-kamarudeen-91b06038a/) · [TryHackMe](https://tryhackme.com/p/kamzentertainer)
