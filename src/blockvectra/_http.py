"""Minimal stdlib HTTP transport with strict scheme validation and no redirects."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Protocol

from .errors import (
    AuthenticationError,
    BlockVectraError,
    PaymentRequiredError,
    RateLimitError,
    extract_topup_url,
)

DEFAULT_TIMEOUT = 30.0
DEFAULT_USER_AGENT = "blockvectra-python/0.1.1"


@dataclass(frozen=True)
class HttpResponse:
    """Normalized HTTP response returned by a transport implementation."""

    status_code: int
    headers: dict[str, str]
    body: bytes


class HttpTransport(Protocol):
    """Protocol for pluggable HTTP transports (stdlib default or test doubles)."""

    def send(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
    ) -> HttpResponse: ...


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block automatic HTTP redirects so credentials are never forwarded cross-origin."""

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def sanitize_url(url: str) -> str:
    """Strip any embedded userinfo from a URL before logging or repr."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.username is None and parsed.password is None:
        return url
    host = parsed.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    netloc = f"{host}:{parsed.port}" if parsed.port is not None else host
    return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, ""))


def validate_http_url(url: str) -> str:
    """Ensure only http/https URLs with a host are ever requested."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Unsupported URL scheme or missing host: {sanitize_url(url)!r}")
    return url


class UrllibTransport:
    """Zero-dependency HTTP transport backed by Python's urllib.request (redirects disabled)."""

    def send(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
    ) -> HttpResponse:
        validate_http_url(url)
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with _NO_REDIRECT_OPENER.open(req, timeout=timeout) as resp:
                raw_headers = {k.lower(): v for k, v in resp.headers.items()}
                return HttpResponse(
                    status_code=resp.status,
                    headers=raw_headers,
                    body=resp.read(),
                )
        except urllib.error.HTTPError as exc:
            raw_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            payload = exc.read() if exc.fp is not None else b""
            return HttpResponse(status_code=exc.code, headers=raw_headers, body=payload)
        except urllib.error.URLError as exc:
            raise BlockVectraError(f"Network error: {exc.reason}") from exc
        except TimeoutError as exc:
            raise BlockVectraError("Request timed out") from exc


def _parse_json_safe(body: bytes) -> Any:
    if not body:
        return None
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


def _extract_error_fields(payload: Any, fallback_text: str) -> tuple[str, str | int | None, Any]:
    if isinstance(payload, list):
        for item in payload:
            msg, code, data = _extract_error_fields(item, "")
            if msg:
                return msg, code, data
        return fallback_text, None, payload
    if isinstance(payload, dict):
        err = payload.get("error")
        if isinstance(err, dict):
            msg = str(err.get("message") or fallback_text)
            return msg, err.get("code"), err.get("data", payload)
        if isinstance(err, str):
            return err, payload.get("code"), payload
        if isinstance(payload.get("message"), str):
            return payload["message"], payload.get("code"), payload
    return fallback_text, None, payload


def _parse_retry_after(raw: str | None) -> float | None:
    if not raw:
        return None
    try:
        value = float(raw)
        return value if value >= 0 else None
    except ValueError:
        return None


def build_url(base_url: str, path: str, params: dict[str, Any] | None = None) -> str:
    """Join base_url, path, and optional query params (omitting None values)."""
    root = base_url.rstrip("/")
    suffix = path if path.startswith("/") else f"/{path}"
    url = f"{root}{suffix}" if path else root
    if params:
        filtered: list[tuple[str, str]] = []
        for key, value in params.items():
            if value is None:
                continue
            if isinstance(value, bool):
                filtered.append((key, "true" if value else "false"))
            elif isinstance(value, (list, tuple)):
                for item in value:
                    if item is not None:
                        filtered.append((key, str(item)))
            else:
                filtered.append((key, str(value)))
        if filtered:
            url = f"{url}?{urllib.parse.urlencode(filtered)}"
    return validate_http_url(url)


def request_json(
    transport: HttpTransport,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    body: Any = None,
    timeout: float = DEFAULT_TIMEOUT,
    user_agent: str = DEFAULT_USER_AGENT,
) -> tuple[Any, dict[str, str]]:
    """Send an HTTP request and return parsed JSON along with lowercased headers."""
    full_url = build_url(url, "", params=params)
    req_headers: dict[str, str] = {
        "Accept": "application/json",
        "User-Agent": user_agent,
    }
    if headers:
        req_headers.update(headers)

    encoded_body: bytes | None = None
    if body is not None:
        encoded_body = json.dumps(body, separators=(",", ":")).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")

    resp = transport.send(
        method,
        full_url,
        headers=req_headers,
        body=encoded_body,
        timeout=timeout,
    )
    payload = _parse_json_safe(resp.body)
    request_id = resp.headers.get("x-bv-request-id")

    if 200 <= resp.status_code < 300:
        if payload is None and resp.body:
            raise BlockVectraError(
                "Invalid JSON response from server",
                status_code=resp.status_code,
                request_id=request_id,
            )
        return payload, resp.headers

    if 300 <= resp.status_code < 400:
        raise BlockVectraError(
            "Unexpected HTTP redirect (automatic redirects are disabled for credential safety)",
            status_code=resp.status_code,
            request_id=request_id,
        )

    fallback = f"HTTP {resp.status_code}"
    message, code, data = _extract_error_fields(payload, fallback)
    topup_url = extract_topup_url(headers=resp.headers, data=payload, message=message)

    if resp.status_code == 402:
        raise PaymentRequiredError(
            message,
            topup_url=topup_url,
            status_code=402,
            request_id=request_id,
            code=code,
            data=data,
        )
    if resp.status_code == 429:
        raise RateLimitError(
            message,
            retry_after=_parse_retry_after(resp.headers.get("retry-after")),
            topup_url=topup_url,
            status_code=429,
            request_id=request_id,
            code=code,
            data=data,
        )
    if resp.status_code in (401, 403):
        raise AuthenticationError(
            message,
            status_code=resp.status_code,
            request_id=request_id,
            code=code,
            data=data,
        )
    raise BlockVectraError(
        message,
        status_code=resp.status_code,
        request_id=request_id,
        code=code,
        data=data,
    )
