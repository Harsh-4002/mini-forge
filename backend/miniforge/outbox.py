"""JSON outbox: one file per executed action, handed to downstream work queues.

The outbox is the only place where released (de-tokenized) values are written, and only the fields
the policy allowed for that tool. Files are written atomically (temp file + rename), owner-only
(0600, directory 0700) and are git-ignored. Filenames contain only the correlation ID, a sequence
number and the tool name — never document names or values.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .correlation import is_valid_id

SCHEMA = "miniforge.outbox.v1"
_TOOL = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


class Outbox:
    def __init__(self, directory: Path):
        self.directory = directory
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.directory, 0o700)

    def write(self, *, correlation_id: str, seq: int, tool: str, record: dict[str, Any]) -> Path:
        if not is_valid_id(correlation_id) or not _TOOL.match(tool) or not (0 < seq < 100):
            raise ValueError("invalid outbox record identity")
        path = self.directory / f"{correlation_id}_{seq:02d}_{tool}.json"
        if path.exists():
            raise FileExistsError("outbox record already exists")  # never overwrite an action
        body = {"schema": SCHEMA, "correlation_id": correlation_id, "seq": seq, "tool": tool,
                "created_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), **record}
        fd, tmp = tempfile.mkstemp(dir=self.directory, prefix=".tmp-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(body, fh, indent=2, ensure_ascii=False, sort_keys=True)
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise
        return path
