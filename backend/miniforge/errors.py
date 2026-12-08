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
