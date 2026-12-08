#!/usr/bin/env python3
"""Start the Mini-Forge API for the local dashboard (loopback only).

    backend/.venv/bin/python serve_api.py [--port 8000]

Binds to 127.0.0.1 only: the API serves operational data for a single local operator and has no user
authentication beyond the optional MINIFORGE_API_TOKEN bearer token.
"""

import argparse
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO / "backend"))

import uvicorn  # noqa: E402

from miniforge.api.app import create_app  # noqa: E402

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    uvicorn.run(create_app(), host="127.0.0.1", port=args.port, log_level="warning", access_log=False)
