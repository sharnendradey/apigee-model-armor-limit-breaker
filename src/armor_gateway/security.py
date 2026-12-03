"""Security middleware: authentication, rate limiting, filename sanitization, and HTTP headers."""

from __future__ import annotations

import hmac
import os
import re
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request
from starlette.middleware.base import BaseHTTPMiddleware

SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def sanitize_filename(name: str | None) -> str:
    """Strip directory traversal and unsafe characters from untrusted filenames."""
    if not name:
        return "uploaded_payload"
    base = os.path.basename(name.replace("\\", "/"))
    cleaned = SAFE_FILENAME_RE.sub("_", base).strip("._")
    return (cleaned[:120] if cleaned else "uploaded_payload")


class TokenBucketRateLimiter:
    """Per-client sliding-window rate limiter (mandatory-secure-web-skills)."""

    def __init__(self, max_per_minute: int = 180) -> None:
        self.max_per_minute = max(10, max_per_minute)
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str) -> None:
        now = time.monotonic()
        window_start = now - 60.0
        dq = self._hits[key]
        while dq and dq[0] < window_start:
            dq.popleft()
        if len(dq) >= self.max_per_minute:
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded for sanitization gateway.",
            )
        dq.append(now)


def verify_gateway_auth(request: Request, expected_api_key: str | None, env: str) -> None:
    """Verify caller credentials.

    In Cloud Run production (--no-allow-unauthenticated), Google Cloud IAM validates
    the OIDC GoogleIDToken at the perimeter before traffic reaches this container.
    When GATEWAY_API_KEY is configured, we additionally enforce a constant-time
    header check (`X-Gateway-Api-Key`).
    """
    if expected_api_key:
        presented = request.headers.get("X-Gateway-Api-Key", "")
        if not presented or not hmac.compare_digest(presented.encode("utf-8"), expected_api_key.encode("utf-8")):
            raise HTTPException(status_code=401, detail="Unauthorized caller.")
        return

    # On Cloud Run behind IAM (--no-allow-unauthenticated), requests include Authorization
    # or originate from Cloud Run's verified Google Frontend. In non-test production without
    # Cloud Run's K_SERVICE env var, fail closed unless GATEWAY_API_KEY is set.
    if env == "production" and not os.getenv("K_SERVICE"):
        # Allow explicit local dev/test mode via GATEWAY_ENV=local
        raise HTTPException(
            status_code=401,
            detail="GATEWAY_API_KEY must be configured outside Cloud Run IAM perimeter.",
        )


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Apply strict security headers to every HTTP response."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response
