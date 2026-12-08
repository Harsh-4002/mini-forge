#!/usr/bin/env python3
"""Mini-Forge evaluation: accuracy against labels.json, policy denials, cost, and the PHI leak scan.

    backend/.venv/bin/python evaluate.py [--batch latest|<batch_id>] [--json PATH]
"""

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO / "backend"))

from miniforge.eval.evaluate import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main(env_file=REPO / ".env"))
