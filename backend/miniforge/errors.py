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


class SecurityControlUnavailable(MiniForgeError):
    """A security control (local NER, an audit write guard, the vault) cannot run. Processing must stop
    for the remaining documents: a control is never bypassed to finish a batch."""


class AuditGuardUnavailable(AuditPHIViolation, SecurityControlUnavailable):
    """An audit write was refused because a guard could not run (not because PHI was found)."""


class BatchLockedError(MiniForgeError):
    """Another batch holds the results lock (one batch at a time per runtime directory)."""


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
    """A release was refused (denied decision, ambiguous field, forbidden field). Never carries values.

    ``code`` is a fixed reason code and ``fields`` names the field(s) concerned, so the refusal can be
    audited without parsing the message.
    """

    def __init__(self, message: str, *, code: str = "release_refused", fields: tuple[str, ...] = ()):
        self.code = code
        self.fields = tuple(fields)
        super().__init__(message)


class GatewayError(MiniForgeError):
    """Base class for model gateway failures. Messages never contain prompt content."""


class BudgetExceededError(GatewayError):
    """A model call would exceed (or has exceeded) the agent's per-run limits."""

    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(f"budget exceeded: {reason}")


class OutboundBlockedError(GatewayError):
    """The outbound request guard found possible PHI; the request was not sent."""

    def __init__(self, finding_types: list[str]):
        self.finding_types = sorted(set(finding_types))
        super().__init__(f"outbound request blocked (types: {', '.join(self.finding_types)})")


class ProviderError(GatewayError):
    """The model provider failed. `kind` is a fixed code; no response bodies are kept."""

    def __init__(self, kind: str, retryable: bool, status_code: int | None = None, request_id: str | None = None):
        self.kind = kind
        self.retryable = retryable
        self.status_code = status_code
        self.request_id = request_id
        super().__init__(f"provider error: {kind}" + (f" (status {status_code})" if status_code else ""))


class UnknownModelPricingError(GatewayError):
    """No verified pricing for the configured model: cost cannot be enforced, so calls are refused."""


class RuntimeConfigError(MiniForgeError):
    """The runtime cannot be assembled safely (missing vault key, missing work queue, ...)."""


class InputNotAllowedError(MiniForgeError):
    """An input path is outside the approved roots (or not a usable directory). `reason` is a fixed code."""

    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(f"input not allowed: {reason}")
