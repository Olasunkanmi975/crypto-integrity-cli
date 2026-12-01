#!/usr/bin/env python3
"""CLI entrypoint for Cryptographic File Integrity & Hashing CLI."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from crypto_integrity.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
