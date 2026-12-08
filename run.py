#!/usr/bin/env python3
"""Mini-Forge batch runner.

    backend/.venv/bin/python run.py --input documents/

Processes every letter in the input directory unattended. See `--help` and README.
"""

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO / "backend"))

from miniforge.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main(env_file=REPO / ".env"))
