"""Exception hierarchy.

Messages must never contain PHI or raw file content: they name the file, field or
finding *type* only.
"""


class MiniForgeError(Exception):
    """Base class for all Mini-Forge errors."""


class ConfigError(MiniForgeError):
    """A configuration file is missing, malformed or contains unknown fields."""


class AgentNotApprovedError(MiniForgeError):
    """The requested agent is not in the approved catalogue."""


class AuditPHIViolation(MiniForgeError):
    """An audit event was rejected because it appeared to contain sensitive data."""

    def __init__(self, finding_types: list[str]):
        self.finding_types = sorted(set(finding_types))
        super().__init__(
            "audit event rejected: possible sensitive data detected "
            f"(types: {', '.join(self.finding_types)})"
        )


class AuditIntegrityError(MiniForgeError):
    """The existing audit log failed hash-chain verification."""


class IngestError(MiniForgeError):
    """A document could not be safely read. `reason` is a fixed code, never content."""

    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(f"document rejected at ingest: {reason}")


class NerUnavailableError(MiniForgeError):
    """The local NER engine could not be initialised. PHI protection fails closed."""


class NerRuntimeError(MiniForgeError):
    """The local NER engine raised during analysis. PHI protection fails closed."""


class VaultError(MiniForgeError):
    """Base class for token vault errors. Messages never contain token values."""


class VaultKeyError(VaultError):
    """The vault key is missing or malformed. No fallback key is ever generated."""


class VaultDecryptionError(VaultError):
    """A vault entry could not be decrypted or failed its integrity binding."""


class TokenNotFoundError(VaultError):
    """The token does not exist for this correlation ID (or was revoked)."""


class TokenCollisionError(VaultError):
    """A token was re-used for a different value within one correlation ID."""


class SOPLibraryError(MiniForgeError):
    """The SOP library cannot be built safely (missing dir, duplicate IDs, nothing approved)."""


class DetokenizationError(MiniForgeError):
    """A release was refused (denied decision, ambiguous field, forbidden field). Never carries values."""
