"""Typed exceptions for the BlockVectra Python SDK."""

from __future__ import annotations

import re
import urllib.parse
from typing import Any

_HTTPS_URL_RE = re.compile(r"https://[^\s\"'<>)\]]+")
_UNSAFE_URL_CHARS_RE = re.compile(r"[\\\s\x00-\x1f\x7f]")
_TRUSTED_TOPUP_SUFFIX = "blockvectra.com"


def _is_trusted_topup_url(candidate: str) -> bool:
    if _UNSAFE_URL_CHARS_RE.search(candidate):
        return False
    try:
        parsed = urllib.parse.urlsplit(candidate)
        host = (parsed.hostname or "").lower()
    except ValueError:
        return False
    if parsed.scheme != "https" or not host or "@" in parsed.netloc:
        return False
    return host == _TRUSTED_TOPUP_SUFFIX or host.endswith(f".{_TRUSTED_TOPUP_SUFFIX}")


def _extract_topup_from_obj(data: Any) -> str | None:
    if isinstance(data, list):
        for item in data:
            found = _extract_topup_from_obj(item)
            if found:
                return found
        return None
    if isinstance(data, dict):
        for key in ("topup_url", "upgrade_url", "billing_url"):
            val = data.get(key)
            if isinstance(val, str) and _is_trusted_topup_url(val):
                return val
        nested = data.get("error")
        if isinstance(nested, dict):
            nested_data = nested.get("data")
            found = _extract_topup_from_obj(nested_data)
            if found:
                return found
    return None


def extract_topup_url(
    *,
    headers: dict[str, str] | None = None,
    data: Any = None,
    message: str | None = None,
) -> str | None:
    """Extract a trusted BlockVectra self-serve top-up URL from response metadata."""
    found = _extract_topup_from_obj(data)
    if found:
        return found
    if headers:
        for header_name in ("x-bv-upgrade-url", "x-bv-topup-url"):
            val = headers.get(header_name)
            if val and _is_trusted_topup_url(val):
                return val
    if message:
        for match in _HTTPS_URL_RE.finditer(message):
            candidate = match.group(0).rstrip(".,;:")
            if _is_trusted_topup_url(candidate):
                return candidate
    return None


class BlockVectraError(Exception):
    """Base error raised by all BlockVectra SDK operations."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        request_id: str | None = None,
        code: str | int | None = None,
        data: Any = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.request_id = request_id
        self.code = code
        self.data = data

    def __str__(self) -> str:
        parts = [self.message]
        if self.status_code is not None:
            parts.append(f"status={self.status_code}")
        if self.code is not None:
            parts.append(f"code={self.code}")
        if self.request_id:
            parts.append(f"request_id={self.request_id}")
        return " | ".join(parts)


class AuthenticationError(BlockVectraError):
    """Raised when an API key or session token is missing, invalid, or revoked."""


class PaymentRequiredError(BlockVectraError):
    """Raised on HTTP 402 or JSON-RPC -32020 when balance is exhausted."""

    def __init__(
        self,
        message: str,
        *,
        topup_url: str | None = None,
        status_code: int | None = 402,
        request_id: str | None = None,
        code: str | int | None = None,
        data: Any = None,
    ) -> None:
        super().__init__(
            message,
            status_code=status_code,
            request_id=request_id,
            code=code,
            data=data,
        )
        self.topup_url = topup_url

    def __str__(self) -> str:
        base = super().__str__()
        if self.topup_url and self.topup_url not in base:
            return f"{base} | topup_url={self.topup_url}"
        return base


class RateLimitError(BlockVectraError):
    """Raised on HTTP 429 when request throughput exceeds current limits."""

    def __init__(
        self,
        message: str,
        *,
        retry_after: float | None = None,
        topup_url: str | None = None,
        status_code: int | None = 429,
        request_id: str | None = None,
        code: str | int | None = None,
        data: Any = None,
    ) -> None:
        super().__init__(
            message,
            status_code=status_code,
            request_id=request_id,
            code=code,
            data=data,
        )
        self.retry_after = retry_after
        self.topup_url = topup_url

    def __str__(self) -> str:
        parts = [super().__str__()]
        if self.retry_after is not None:
            parts.append(f"retry_after={self.retry_after}s")
        if self.topup_url and self.topup_url not in parts[0]:
            parts.append(f"topup_url={self.topup_url}")
        return " | ".join(parts)


class RpcError(BlockVectraError):
    """Raised when a JSON-RPC endpoint returns a JSON-RPC error object."""

    def __init__(
        self,
        rpc_code: int,
        rpc_message: str,
        *,
        rpc_data: Any = None,
        status_code: int | None = 200,
        request_id: str | None = None,
    ) -> None:
        super().__init__(
            rpc_message,
            status_code=status_code,
            request_id=request_id,
            code=rpc_code,
            data=rpc_data,
        )
        self.rpc_code = rpc_code
        self.rpc_message = rpc_message
        self.rpc_data = rpc_data
