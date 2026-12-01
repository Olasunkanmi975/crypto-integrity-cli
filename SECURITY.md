# Security Policy

## Cryptographic Design Notes
- Key derivation uses `PBKDF2-HMAC-SHA256` with `600,000` default iterations and 128-bit `os.urandom` salts.
- File encryption follows **Encrypt-then-MAC** (`AES-256-CBC` + `HMAC-SHA256`) with constant-time tag verification (`hmac.compare_digest`) prior to decryption.

## Reporting Vulnerabilities
If you discover any cryptographic weakness or implementation bug, please contact `kamarudeenabubakar87@gmail.com` responsibly.
