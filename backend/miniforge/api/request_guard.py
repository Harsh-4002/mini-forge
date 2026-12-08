"""Cross-site request protection for the local API (CSRF, DNS rebinding).

Binding to 127.0.0.1 does not stop a web page in the operator's browser from sending requests to
the API: a cross-site HTML form can POST ``multipart/form-data`` without any CORS preflight, so CORS
alone protects nothing that changes state. Three independent checks:

1. **Host allowlist** (every request): only loopback host names are served. A rebound DNS name
   pointing at 127.0.0.1 carries its own Host header and is refused.
2. **Origin check** (state-changing methods): an ``Origin`` header, if present, must be a dashboard
   origin; ``Origin: null`` and foreign origins are refused. ``Sec-Fetch-Site: cross-site`` is refused.
3. **Request token** (state-changing methods): a random per-process token must be sent in the
   ``X-MiniForge-CSRF`` header. The dashboard reads it from ``GET /api/session``, whose response a
   foreign origin cannot read (CORS), and a form cannot set custom headers.

Refusals are 403/400 with a fixed code and an audited security signal; nothing else runs.
"""

from __future__ import annotations

import hmac
import secrets

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from ..audit import AuditEventType, AuditLogger

CSRF_HEADER = "x-miniforge-csrf"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def _host_name(host_header: str) -> str:
    host = host_header.strip().lower()
    if host.startswith("["):  # [::1]:8000
        return host[1:host.find("]")] if "]" in host else host
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


class RequestGuard(BaseHTTPMiddleware):
    def __init__(self, app, *, csrf_token: str, allowed_origins: list[str], audit: AuditLogger,
                 correlation_id: str):
        super().__init__(app)
        self._token = csrf_token.encode()
        self._origins = frozenset(allowed_origins)
        self._audit = audit
        self._corr = correlation_id

    def _refuse(self, request: Request, status: int, code: str) -> Response:
        try:
            self._audit.log(AuditEventType.SECURITY_SIGNAL, correlation_id=self._corr,
                            data={"signal": "api_request_refused", "reason": code, "method": request.method})
        except Exception:  # noqa: BLE001 - refusing does not depend on the audit write
            pass
        return JSONResponse({"error": "request_refused", "detail": code}, status_code=status)

    async def dispatch(self, request: Request, call_next) -> Response:
        if _host_name(request.headers.get("host", "")) not in LOOPBACK_HOSTS:
            return self._refuse(request, 400, "host_not_allowed")
        if request.method not in SAFE_METHODS:
            origin = request.headers.get("origin")
            if origin is not None and origin not in self._origins:
                return self._refuse(request, 403, "origin_not_allowed")
            if request.headers.get("sec-fetch-site", "").lower() == "cross-site":
                return self._refuse(request, 403, "cross_site_request")
            supplied = request.headers.get(CSRF_HEADER, "").encode()
            if not supplied or not hmac.compare_digest(supplied, self._token):
                return self._refuse(request, 403, "csrf_token_invalid")
        return await call_next(request)
