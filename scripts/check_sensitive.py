#!/usr/bin/env python3
"""Pre-commit hygiene check: forbidden paths, secrets and known PHI values in git content.

Usage:
    backend/.venv/bin/python scripts/check_sensitive.py [--mode staged|tracked|history] [--values-from labels.json]

`history` scans every blob reachable from any ref plus every commit message.
Prints file paths and finding types only, never matched values. Exit code 1 on any finding.
If --values-from is omitted and ./labels.json exists locally, it is used automatically.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "backend"))

from miniforge.hygiene import KnownValues, scan_repository  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--mode", choices=["staged", "tracked", "history"], default="staged")
    parser.add_argument("--values-from", type=Path, default=None)
    args = parser.parse_args()

    values_path = args.values_from or (REPO / "labels.json")
    known = KnownValues.from_labels(values_path) if values_path.is_file() else None
    if known is None:
        print("note: no known-value file found; PHI value scan skipped (secrets/paths still checked)")

    scanned, findings = scan_repository(REPO, args.mode, known)
    for f in findings:
        print(f"FINDING {f.path}: {f.kind}" + (f" (x{f.count})" if f.count > 1 else ""))
    print(f"mode={args.mode} files_scanned={scanned} findings={len(findings)} "
          f"known_values={'yes' if known else 'no'}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
