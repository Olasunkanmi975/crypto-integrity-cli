"""
Command-line interface for Cryptographic File Integrity & Hashing CLI.
Exit codes:
  0 -> Operation succeeded / integrity verified
  1 -> Integrity mismatch / tampering or authentication failure
  2 -> Usage or filesystem error
"""

from __future__ import annotations

import argparse
import getpass
import json
import secrets
import sys
from typing import List

from .cipher import DEFAULT_ITERATIONS, IntegrityError, decrypt_file, encrypt_file
from .hasher import SUPPORTED_ALGORITHMS, audit_directory, compute_file_hash, create_manifest, verify_file_hash


def _resolve_password(cli_password: str | None) -> str:
    if cli_password:
        return cli_password
    return getpass.getpass("Passphrase: ")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="crypto_cli",
        description="AES-256-CBC authenticated file encryption & chunked SHA-256 integrity verifier.",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    sub = parser.add_subparsers(dest="command", required=True)

    p_hash = sub.add_parser("hash", help="Compute chunked cryptographic digest of a file")
    p_hash.add_argument("file", help="Target file path")
    p_hash.add_argument("-a", "--algo", default="sha256", choices=SUPPORTED_ALGORITHMS)

    p_verify = sub.add_parser("verify", help="Verify a file against an expected cryptographic digest")
    p_verify.add_argument("file", help="Target file path")
    p_verify.add_argument("expected", help="Expected hexadecimal digest")
    p_verify.add_argument("-a", "--algo", default="sha256", choices=SUPPORTED_ALGORITHMS)

    p_manifest = sub.add_parser("manifest", help="Generate a baseline integrity manifest for a directory")
    p_manifest.add_argument("directory", help="Directory to hash")
    p_manifest.add_argument("-o", "--output", default="integrity_manifest.json", help="Output manifest JSON path")
    p_manifest.add_argument("-a", "--algo", default="sha256", choices=SUPPORTED_ALGORITHMS)

    p_audit = sub.add_parser("audit", help="Audit a directory against a baseline integrity manifest")
    p_audit.add_argument("directory", help="Directory to verify")
    p_audit.add_argument("manifest", help="Path to saved manifest JSON")

    p_enc = sub.add_parser("encrypt", help="Encrypt a file with AES-256-CBC + PBKDF2 + HMAC-SHA256")
    p_enc.add_argument("input", help="Source plaintext file")
    p_enc.add_argument("output", help="Destination encrypted file (.aok)")
    p_enc.add_argument("-p", "--password", help="Passphrase (prompts interactively if omitted)")
    p_enc.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS, help="PBKDF2 iterations")

    p_dec = sub.add_parser("decrypt", help="Authenticate and decrypt an AES-256-CBC (.aok) file")
    p_dec.add_argument("input", help="Encrypted .aok file")
    p_dec.add_argument("output", help="Destination decrypted plaintext file")
    p_dec.add_argument("-p", "--password", help="Passphrase (prompts interactively if omitted)")

    p_key = sub.add_parser("keygen", help="Generate a cryptographically secure random key or passphrase")
    p_key.add_argument("-b", "--bytes", dest="num_bytes", type=int, default=32, help="Entropy in bytes (default: 32)")
    p_key.add_argument("--format", choices=["urlsafe", "hex"], default="urlsafe", help="Output encoding format")

    return parser


def main(argv: List[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        if args.command == "hash":
            res = compute_file_hash(args.file, algorithm=args.algo)
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(f"[{res['algorithm'].upper()}] {res['digest']}  ({res['size_bytes']} bytes)  {res['file']}")
            return 0

        if args.command == "verify":
            res = verify_file_hash(args.file, args.expected, algorithm=args.algo)
            if args.json:
                print(json.dumps(res, indent=2))
            elif res["verified"]:
                print(f"[+] VERIFIED ({res['algorithm'].upper()}): No tampering detected for {res['file']}")
            else:
                print(f"[!] TAMPER ALERT: Hash mismatch for {res['file']}")
                print(f"    Expected : {res['expected']}")
                print(f"    Computed : {res['digest']}")
            return 0 if res["verified"] else 1

        if args.command == "manifest":
            manifest = create_manifest(args.directory, args.output, algorithm=args.algo)
            if args.json:
                print(json.dumps(manifest, indent=2))
            else:
                print(f"[+] Manifest written to {args.output} ({manifest['file_count']} files, {manifest['algorithm'].upper()})")
            return 0

        if args.command == "audit":
            res = audit_directory(args.directory, args.manifest)
            if args.json:
                print(json.dumps(res.to_dict(), indent=2))
            else:
                print(f"[*] Verified: {len(res.verified)} | Modified: {len(res.modified)} | Missing: {len(res.missing)} | Unexpected: {len(res.unexpected)}")
                for item in res.modified:
                    print(f"    [!] MODIFIED   : {item}")
                for item in res.missing:
                    print(f"    [!] MISSING    : {item}")
                for item in res.unexpected:
                    print(f"    [!] UNEXPECTED : {item}")
                if res.is_clean:
                    print("[+] DIRECTORY INTEGRITY CLEAN")
            return 0 if res.is_clean else 1

        if args.command == "encrypt":
            pw = _resolve_password(args.password)
            res = encrypt_file(args.input, args.output, pw, iterations=args.iterations)
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(f"[+] Encrypted {res['bytes_encrypted']} bytes -> {res['output']}")
                print(f"    Cipher : {res['cipher']}")
                print(f"    KDF    : {res['kdf']}")
            return 0

        if args.command == "decrypt":
            pw = _resolve_password(args.password)
            res = decrypt_file(args.input, args.output, pw)
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(f"[+] HMAC Verified & Decrypted {res['bytes_decrypted']} bytes -> {res['output']}")
            return 0

        if args.command == "keygen":
            if args.num_bytes < 16 or args.num_bytes > 128:
                raise ValueError("Key entropy must be between 16 and 128 bytes.")
            token = secrets.token_hex(args.num_bytes) if args.format == "hex" else secrets.token_urlsafe(args.num_bytes)
            if args.json:
                print(json.dumps({"bytes": args.num_bytes, "format": args.format, "key": token}, indent=2))
            else:
                print(token)
            return 0

    except IntegrityError as exc:
        if args.json:
            print(json.dumps({"verified": False, "error": str(exc)}, indent=2))
        else:
            print(f"[!] INTEGRITY ERROR: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        if args.json:
            print(json.dumps({"error": str(exc)}, indent=2))
        else:
            print(f"[-] ERROR: {exc}", file=sys.stderr)
        return 2

    return 2


if __name__ == "__main__":
    sys.exit(main())
