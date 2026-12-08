"""Approved input roots. Letters may only be read from explicitly allowlisted directories.

Root *names* come from settings (`MINIFORGE_API_ALLOWED_ROOTS`, default `documents,uploads`) and map to
fixed locations: `documents` -> <data_dir>/documents, `uploads` -> <runtime_dir>/uploads. A requested
path is resolved (following symlinks) and must lie inside one of those roots; traversal (`..`),
absolute paths elsewhere and symlinks that point outside are rejected. Errors carry fixed reason codes
only (a path can itself contain PHI).
"""

from __future__ import annotations

from pathlib import Path

from .errors import InputNotAllowedError
from .settings import Settings


def approved_roots(settings: Settings) -> dict[str, Path]:
    locations = {"documents": settings.documents_dir, "uploads": settings.uploads_dir}
    return {name: locations[name].resolve() for name in settings.allowed_root_names if name in locations}


def resolve_input_dir(requested: str | Path, settings: Settings) -> Path:
    path = Path(requested).expanduser()
    try:
        resolved = path.resolve(strict=True)
    except (FileNotFoundError, RuntimeError, OSError):
        raise InputNotAllowedError("not_found") from None
    if not resolved.is_dir():
        raise InputNotAllowedError("not_a_directory")
    for root in approved_roots(settings).values():
        if resolved == root or resolved.is_relative_to(root):
            return resolved
    raise InputNotAllowedError("outside_approved_roots")
