"""
Chunked cryptographic hashing and directory integrity manifest auditing.
Streams files in 64 KiB blocks to ensure constant memory usage regardless of file size.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List


SUPPORTED_ALGORITHMS = ("sha256", "sha512", "sha3_256")
CHUNK_SIZE = 65_536


@dataclass
class AuditResult:
    verified: List[str]
    modified: List[str]
    missing: List[str]
    unexpected: List[str]

    @property
    def is_clean(self) -> bool:
        return not (self.modified or self.missing or self.unexpected)

    def to_dict(self) -> dict:
        return {
            "clean": self.is_clean,
            "verified_count": len(self.verified),
            "modified": self.modified,
            "missing": self.missing,
            "unexpected": self.unexpected,
        }


def compute_file_hash(file_path: str | Path, algorithm: str = "sha256") -> dict:
    """Stream a file in 64 KiB chunks and compute its cryptographic digest."""
    algo = algorithm.lower()
    if algo not in SUPPORTED_ALGORITHMS:
        raise ValueError(f"Unsupported algorithm '{algorithm}'. Choose from {SUPPORTED_ALGORITHMS}.")

    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")

    hasher = hashlib.new(algo)
    total_bytes = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
            total_bytes += len(chunk)

    return {
        "file": str(path),
        "algorithm": algo,
        "size_bytes": total_bytes,
        "digest": hasher.hexdigest(),
    }


def verify_file_hash(file_path: str | Path, expected_digest: str, algorithm: str = "sha256") -> dict:
    """Verify a file's cryptographic digest using constant-time comparison."""
    computed = compute_file_hash(file_path, algorithm=algorithm)
    expected_clean = expected_digest.strip().lower()
    matched = hmac.compare_digest(computed["digest"].lower(), expected_clean)
    return {
        **computed,
        "expected": expected_clean,
        "verified": matched,
    }


def create_manifest(root_dir: str | Path, manifest_path: str | Path, algorithm: str = "sha256") -> dict:
    """Generate a JSON cryptographic integrity manifest for all files in a directory."""
    root = Path(root_dir).resolve()
    out = Path(manifest_path).resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"Not a directory: {root}")

    entries: Dict[str, dict] = {}
    for file_path in sorted(root.rglob("*")):
        if file_path.is_file() and file_path.resolve() != out:
            rel = file_path.relative_to(root).as_posix()
            info = compute_file_hash(file_path, algorithm=algorithm)
            entries[rel] = {
                "size_bytes": info["size_bytes"],
                "digest": info["digest"],
            }

    manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "algorithm": algorithm.lower(),
        "file_count": len(entries),
        "files": entries,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def audit_directory(root_dir: str | Path, manifest_path: str | Path) -> AuditResult:
    """Compare a directory's current state against a saved cryptographic manifest."""
    root = Path(root_dir).resolve()
    manifest_file = Path(manifest_path).resolve()
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    algorithm = manifest.get("algorithm", "sha256")
    expected_files: Dict[str, dict] = manifest.get("files", {})

    verified: List[str] = []
    modified: List[str] = []
    missing: List[str] = []
    unexpected: List[str] = []

    current_rel_paths = set()
    for file_path in sorted(root.rglob("*")):
        if file_path.is_file() and file_path.resolve() != manifest_file:
            rel = file_path.relative_to(root).as_posix()
            current_rel_paths.add(rel)
            if rel not in expected_files:
                unexpected.append(rel)

    for rel, meta in expected_files.items():
        target = root / rel
        if not target.is_file():
            missing.append(rel)
            continue
        actual = compute_file_hash(target, algorithm=algorithm)["digest"]
        if hmac.compare_digest(actual.lower(), meta["digest"].lower()):
            verified.append(rel)
        else:
            modified.append(rel)

    return AuditResult(
        verified=verified,
        modified=modified,
        missing=missing,
        unexpected=unexpected,
    )
