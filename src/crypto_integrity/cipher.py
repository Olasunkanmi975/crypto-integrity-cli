"""
Authenticated AES-256-CBC file encryption/decryption using PBKDF2-HMAC-SHA256
key derivation with cryptographically secure random salting and Encrypt-then-MAC (HMAC-SHA256).

Binary container layout:
  [4B MAGIC 'AOK1'][4B ITERATIONS][16B SALT][16B IV][CIPHERTEXT...][32B HMAC-SHA256]
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
from pathlib import Path
from typing import Tuple

from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


MAGIC = b"AOK1"
DEFAULT_ITERATIONS = 600_000
SALT_LEN = 16
IV_LEN = 16
TAG_LEN = 32
CHUNK_SIZE = 65_536


class IntegrityError(Exception):
    """Raised when ciphertext authentication or decryption fails."""


def derive_keys(password: str, salt: bytes, iterations: int = DEFAULT_ITERATIONS) -> Tuple[bytes, bytes]:
    """Derive independent 256-bit encryption and HMAC keys via PBKDF2-HMAC-SHA256."""
    material = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations,
        dklen=64,
    )
    return material[:32], material[32:]


def encrypt_file(
    input_path: str | Path,
    output_path: str | Path,
    password: str,
    iterations: int = DEFAULT_ITERATIONS,
) -> dict:
    """Encrypt a file using streaming AES-256-CBC + PKCS7 + HMAC-SHA256 (Encrypt-then-MAC)."""
    src = Path(input_path)
    dst = Path(output_path)
    if not src.is_file():
        raise FileNotFoundError(f"Input file not found: {src}")

    salt = os.urandom(SALT_LEN)
    iv = os.urandom(IV_LEN)
    enc_key, mac_key = derive_keys(password, salt, iterations)

    header = MAGIC + struct.pack(">I", iterations) + salt + iv
    mac = hmac.new(mac_key, header, hashlib.sha256)

    cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    padder = sym_padding.PKCS7(128).padder()

    dst.parent.mkdir(parents=True, exist_ok=True)
    bytes_in = 0

    with src.open("rb") as fin, dst.open("wb") as fout:
        fout.write(header)
        while True:
            chunk = fin.read(CHUNK_SIZE)
            if not chunk:
                break
            bytes_in += len(chunk)
            padded = padder.update(chunk)
            if padded:
                ct = encryptor.update(padded)
                mac.update(ct)
                fout.write(ct)

        final_padded = padder.finalize()
        final_ct = encryptor.update(final_padded) + encryptor.finalize()
        if final_ct:
            mac.update(final_ct)
            fout.write(final_ct)

        tag = mac.digest()
        fout.write(tag)

    return {
        "input": str(src),
        "output": str(dst),
        "bytes_encrypted": bytes_in,
        "cipher": "AES-256-CBC + HMAC-SHA256",
        "kdf": f"PBKDF2-HMAC-SHA256 ({iterations:,} iterations)",
        "salt_hex": salt.hex(),
    }


def decrypt_file(
    input_path: str | Path,
    output_path: str | Path,
    password: str,
) -> dict:
    """Verify HMAC-SHA256 tag in constant time, then decrypt an AOK1 AES-256-CBC file."""
    src = Path(input_path)
    dst = Path(output_path)
    if not src.is_file():
        raise FileNotFoundError(f"Encrypted file not found: {src}")

    file_size = src.stat().st_size
    header_len = len(MAGIC) + 4 + SALT_LEN + IV_LEN
    if file_size < header_len + TAG_LEN + 16:
        raise IntegrityError("Encrypted container is truncated or corrupted.")

    ciphertext_len = file_size - header_len - TAG_LEN

    with src.open("rb") as fin:
        header = fin.read(header_len)
        magic = header[:4]
        if magic != MAGIC:
            raise IntegrityError("Invalid file format: unrecognized container header.")

        iterations = struct.unpack(">I", header[4:8])[0]
        salt = header[8 : 8 + SALT_LEN]
        iv = header[8 + SALT_LEN : header_len]

        enc_key, mac_key = derive_keys(password, salt, iterations)

        # Pass 1: Constant-time HMAC verification BEFORE any decryption (prevents padding oracles)
        mac = hmac.new(mac_key, header, hashlib.sha256)
        remaining = ciphertext_len
        while remaining > 0:
            chunk = fin.read(min(CHUNK_SIZE, remaining))
            if not chunk:
                raise IntegrityError("Unexpected EOF while authenticating ciphertext.")
            mac.update(chunk)
            remaining -= len(chunk)

        stored_tag = fin.read(TAG_LEN)
        if not hmac.compare_digest(mac.digest(), stored_tag):
            raise IntegrityError(
                "Authentication failed: wrong password or ciphertext has been tampered with."
            )

        # Pass 2: Authenticated streaming decryption
        fin.seek(header_len)
        cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
        decryptor = cipher.decryptor()
        unpadder = sym_padding.PKCS7(128).unpadder()

        dst.parent.mkdir(parents=True, exist_ok=True)
        bytes_out = 0
        remaining = ciphertext_len

        with dst.open("wb") as fout:
            while remaining > 0:
                chunk = fin.read(min(CHUNK_SIZE, remaining))
                remaining -= len(chunk)
                pt_padded = decryptor.update(chunk)
                if pt_padded:
                    pt = unpadder.update(pt_padded)
                    if pt:
                        fout.write(pt)
                        bytes_out += len(pt)

            final_padded = decryptor.finalize()
            final_pt = unpadder.update(final_padded) + unpadder.finalize()
            if final_pt:
                fout.write(final_pt)
                bytes_out += len(final_pt)

    return {
        "input": str(src),
        "output": str(dst),
        "bytes_decrypted": bytes_out,
        "verified": True,
    }
