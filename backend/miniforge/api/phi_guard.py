"""PHI response guard: the API's last line of defence.

Every JSON response body is checked against every distinctive value in the token vault (exact and
case/separator-normalised; system tokens never match; see `phi.known_values`) before it leaves the process. A hit replaces the response with a 500 and an
audited security signal; the original body is never sent. Timestamps that the system itself generates
are ignored for the check so that a date-of-service equal to "today" cannot block every response.
"""

from __future__ import annotations

import re

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from ..audit import AuditEventType, AuditLogger, KnownValueGuard
from ..phi.known_values import distinctive, public_vocabulary
from ..phi.vault import TokenVault

_SYSTEM_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?")
BLOCKED = {"error": "response_blocked", "detail": "The response was withheld by the PHI response guard."}


class PHIResponseGuard(BaseHTTPMiddleware):
    def __init__(self, app, vault: TokenVault, audit: AuditLogger, batch_id_for_audit: str,
                 vocabulary: frozenset[str] | None = None):
        super().__init__(app)
        self._vault = vault
        self._vocabulary = vocabulary if vocabulary is not None else public_vocabulary()
        self._audit = audit
        self._corr = batch_id_for_audit

    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)
        if "application/json" not in response.headers.get("content-type", ""):
            return response
        body = b"".join([chunk async for chunk in response.body_iterator])
        text = _SYSTEM_TIMESTAMP.sub(" ", body.decode("utf-8", errors="replace"))
        try:
            values = distinctive(self._vault.iter_all_values(), self._vocabulary)
            leaked = bool(KnownValueGuard(lambda: values).findings(text))
        except Exception:  # noqa: BLE001 - if the check cannot run, do not send the body
            leaked = True
        if leaked:
            route = request.scope.get("route")
            self._audit.log(AuditEventType.SECURITY_SIGNAL, correlation_id=self._corr,
                            data={"signal": "api_response_blocked",
                                  "route": getattr(route, "name", "unknown") or "unknown"})
            return JSONResponse(BLOCKED, status_code=500)
        headers = {k: v for k, v in response.headers.items() if k.lower() != "content-length"}
        return Response(content=body, status_code=response.status_code, headers=headers,
                        media_type=response.media_type)
