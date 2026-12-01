import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from crypto_integrity.cipher import IntegrityError, decrypt_file, encrypt_file
from crypto_integrity.cli import main as cli_main
from crypto_integrity.hasher import audit_directory, compute_file_hash, create_manifest, verify_file_hash


class TestCryptoIntegrity(unittest.TestCase):
    def test_encrypt_decrypt_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "secret.txt"
            enc = Path(tmp) / "secret.aok"
            dec = Path(tmp) / "restored.txt"
            payload = b"Confidential security audit payload\n" * 2000
            src.write_bytes(payload)

            encrypt_file(src, enc, "StrongPassphrase!2026", iterations=50_000)
            self.assertNotEqual(enc.read_bytes(), payload)

            decrypt_file(enc, dec, "StrongPassphrase!2026")
            self.assertEqual(dec.read_bytes(), payload)

    def test_wrong_password_rejected_before_decryption(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "doc.bin"
            enc = Path(tmp) / "doc.aok"
            dec = Path(tmp) / "out.bin"
            src.write_bytes(b"Sensitive data")
            encrypt_file(src, enc, "CorrectPass", iterations=20_000)

            with self.assertRaises(IntegrityError):
                decrypt_file(enc, dec, "WrongPass")
            self.assertFalse(dec.exists())

    def test_ciphertext_bitflip_detected_by_hmac(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "doc.bin"
            enc = Path(tmp) / "doc.aok"
            dec = Path(tmp) / "out.bin"
            src.write_bytes(b"Zero-tamper guarantee")
            encrypt_file(src, enc, "Pass123!", iterations=20_000)

            raw = bytearray(enc.read_bytes())
            raw[45] ^= 0x01  # Flip a single ciphertext bit
            enc.write_bytes(bytes(raw))

            with self.assertRaises(IntegrityError):
                decrypt_file(enc, dec, "Pass123!")

    def test_chunked_hash_and_directory_manifest_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "workspace"
            root.mkdir()
            f1 = root / "config.yaml"
            f2 = root / "policy.txt"
            f1.write_text("mode: strict\n", encoding="utf-8")
            f2.write_text("allow: none\n", encoding="utf-8")

            digest = compute_file_hash(f1)["digest"]
            self.assertTrue(verify_file_hash(f1, digest)["verified"])
            self.assertFalse(verify_file_hash(f1, "0" * 64)["verified"])

            manifest_file = Path(tmp) / "manifest.json"
            create_manifest(root, manifest_file)
            clean_res = audit_directory(root, manifest_file)
            self.assertTrue(clean_res.is_clean)

            # Simulate unauthorized modification + unexpected dropped file
            f2.write_text("allow: all\n", encoding="utf-8")
            (root / "backdoor.sh").write_text("echo tampered\n", encoding="utf-8")
            dirty_res = audit_directory(root, manifest_file)
            self.assertFalse(dirty_res.is_clean)
            self.assertIn("policy.txt", dirty_res.modified)
            self.assertIn("backdoor.sh", dirty_res.unexpected)

    def test_cli_exit_codes_for_ci_pipelines(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "artifact.bin"
            sample.write_bytes(b"release-binary-v1")
            digest = compute_file_hash(sample)["digest"]

            self.assertEqual(cli_main(["verify", str(sample), digest]), 0)
            self.assertEqual(cli_main(["verify", str(sample), "f" * 64]), 1)
            self.assertEqual(cli_main(["hash", str(Path(tmp) / "nonexistent.bin")]), 2)

    def test_keygen_subcommand(self):
        self.assertEqual(cli_main(["keygen", "--bytes", "32", "--format", "hex"]), 0)
        self.assertEqual(cli_main(["keygen", "--bytes", "8"]), 2)


if __name__ == "__main__":
    unittest.main()
