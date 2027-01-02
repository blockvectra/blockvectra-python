"""Minimal stdlib HTTP transport with strict scheme validation and no redirects."""

from __future__ import annotations

import json
import math
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from http.client import HTTPException
from typing import Any, BinaryIO, Protocol

from .errors import (
    AuthenticationError,
    BlockVectraError,
    PaymentRequiredError,
    RateLimitError,
    extract_topup_url,
)

DEFAULT_TIMEOUT = 30.0
DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024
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


_TLS_CONTEXT = ssl.create_default_context()
_TLS_CONTEXT.minimum_version = ssl.TLSVersion.TLSv1_2
_NO_REDIRECT_OPENER = urllib.request.build_opener(
    _NoRedirectHandler(), urllib.request.HTTPSHandler(context=_TLS_CONTEXT)
)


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
    # urlsplit can silently strip controls, so check the original input first.
    if re.search(r"[\s\x00-\x1f\x7f]", url):
        raise ValueError("URL must not contain control characters or whitespace")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Unsupported URL scheme or missing host: {sanitize_url(url)!r}")
    return url


def _content_length(headers: Mapping[str, str]) -> int | None:
    """Return a declared length when Transfer-Encoding is absent (urllib reads wire bytes)."""
    length = None
    for name, value in headers.items():
        name = name.lower()
        if name == "transfer-encoding":
            return None
        if name == "content-length" and re.fullmatch(r"[ \t]*[0-9]+[ \t]*", value):
            try:
                # A later duplicate must not weaken the size or truncation check.
                length = max(length or 0, int(value))
            except ValueError:
                continue
    return length


def _read_bounded(
    stream: BinaryIO,
    max_bytes: int,
    headers: Mapping[str, str],
    *,
    method: str = "GET",
    status: int = 200,
) -> bytes:
    """Reject oversized bodies and premature EOF on length-delimited responses."""
    too_large = f"Response body exceeds maximum allowed size of {max_bytes} bytes"
    length = None
    if method.upper() != "HEAD" and status not in (204, 304):
        length = _content_length(headers)
        if length is not None and length > max_bytes:
            raise BlockVectraError(too_large)

    body = bytearray()
    while chunk := stream.read(min(64 * 1024, max_bytes + 1 - len(body))):
        if len(body) + len(chunk) > max_bytes:
            raise BlockVectraError(too_large)
        body.extend(chunk)
    if length is not None and len(body) < length:
        raise BlockVectraError(
            f"Incomplete HTTP response body: expected {length} bytes, received {len(body)}"
        )
    return bytes(body)


class UrllibTransport:
    """Zero-dependency HTTP transport backed by Python's urllib.request (redirects disabled)."""

    def __init__(self, max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES) -> None:
        if type(max_response_bytes) is not int or max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be a positive integer")
        self._max_response_bytes = max_response_bytes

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
        try:
            req = urllib.request.Request(url, data=body, headers=headers, method=method)
            try:
                response = _NO_REDIRECT_OPENER.open(req, timeout=timeout)
            except urllib.error.HTTPError as exc:
                # HTTPError is also a response stream. Apply the same limit and close it.
                response = exc
            with response as resp:
                raw_headers = resp.headers or {}
                return HttpResponse(
                    status_code=resp.status,
                    headers={k.lower(): v for k, v in raw_headers.items()},
                    body=_read_bounded(
                        resp,
                        self._max_response_bytes,
                        raw_headers,
                        method=method,
                        status=resp.status,
                    ),
                )
        except TimeoutError:
            message = "Request timed out"
        except ValueError:
            # http.client can quote escaped header bytes that literal redaction would miss.
            message = "Invalid HTTP request: [REDACTED]"
        except (OSError, HTTPException) as exc:
            reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
            message = f"Network error: {_redact(str(reason), _request_secrets(headers))}"
        # Do not chain the original exception, which may contain credentials.
        raise BlockVectraError(message)


def _request_secrets(
    headers: Mapping[str, str], extra_secrets: Sequence[str] = ()
) -> tuple[str, ...]:
    """Match complete credentials before any shorter tokens they contain."""
    secrets = {secret for secret in extra_secrets if secret}
    for name, raw in headers.items():
        name = name.lower()
        if name not in ("x-api-key", "authorization"):
            continue
        value = raw.strip()
        if not value:
            continue
        secrets.update((raw, value))
        if name == "authorization":
            parts = value.split(None, 1)
            if len(parts) == 2 and parts[0].lower() == "bearer":
                secrets.add(parts[1])
    return tuple(sorted(secrets, key=len, reverse=True))


def _redact(value: Any, secrets: tuple[str, ...]) -> Any:
    """Remove reflected credentials from JSON error fields, including object keys."""
    if not secrets:
        return value

    # Each frame owns one child iterator. Only ancestors on the current path are cycles.
    stack: list[tuple[int, Iterator[tuple[Any, Any]], Any]] = []
    active: set[int] = set()

    def visit(item: Any) -> Any:
        if isinstance(item, str):
            for secret in secrets:
                item = item.replace(secret, "[REDACTED]")
        elif isinstance(item, (dict, list)):
            if id(item) in active:
                return "[REDACTED]"
            active.add(id(item))
            children = iter(item.items()) if isinstance(item, dict) else enumerate(item)
            target: Any = {} if isinstance(item, dict) else []
            stack.append((id(item), children, target))
            return target
        return item

    result = visit(value)
    while stack:
        identity, children, target = stack[-1]
        pair = next(children, None)
        if pair is None:
            active.remove(identity)
            stack.pop()
            continue
        key, child = pair
        if isinstance(target, list):
            target.append(visit(child))
        else:
            target[visit(key)] = visit(child)
    return result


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


# The email parser also accepts arbitrary zones and trailing text. Limit it to
# the three HTTP-date forms: IMF-fixdate, RFC 850, and asctime.
_WEEKDAY = r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)"
_HTTP_DATE = re.compile(
    _WEEKDAY + r", \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT"
    r"|(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday), "
    r"\d{2}-[A-Z][a-z]{2}-\d{2} \d{2}:\d{2}:\d{2} GMT"
    r"|" + _WEEKDAY + r" [A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2} \d{4}",
    re.ASCII,
)


def _parse_retry_after(raw: str | None, now: datetime | None = None) -> float | None:
    if not raw:
        return None
    raw = raw.strip(" \t")
    if not _HTTP_DATE.fullmatch(raw):
        try:
            value = float(raw)
        except ValueError:
            return None
        # Allow fractional delays, but no Python-specific numeric syntax.
        if math.isfinite(value) and value >= 0 and re.fullmatch(r"[0-9.]+", raw):
            return value
        return None
    try:
        deadline = parsedate_to_datetime(raw)
    except (TypeError, ValueError, OverflowError):
        return None
    if deadline.tzinfo is None:
        # HTTP asctime dates have no explicit zone and are always in UTC.
        deadline = deadline.replace(tzinfo=timezone.utc)
    current = now if now is not None else datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    return max(0.0, (deadline - current).total_seconds())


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


def _request_raw_with_status(
    transport: HttpTransport,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    body: Any = None,
    accept: str = "application/json",
    timeout: float = DEFAULT_TIMEOUT,
    user_agent: str = DEFAULT_USER_AGENT,
    extra_secrets: Sequence[str] = (),
) -> tuple[bytes, dict[str, str], int, tuple[str, ...]]:
    """Send an HTTP request and return raw bytes, lowercased headers, status, and active secrets."""
    full_url = build_url(url, "", params=params)
    req_headers: dict[str, str] = {
        "Accept": accept,
        "User-Agent": user_agent,
    }
    if headers:
        req_headers.update(headers)

    encoded_body: bytes | None = None
    if body is not None:
        encoded_body = json.dumps(body, separators=(",", ":")).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")

    redacted_error: BlockVectraError | None = None
    try:
        resp = transport.send(
            method,
            full_url,
            headers=req_headers,
            body=encoded_body,
            timeout=timeout,
        )
    except BlockVectraError as exc:
        secrets = _request_secrets(req_headers, extra_secrets)
        if not secrets:
            raise
        redacted_error = BlockVectraError(
            _redact(exc.message, secrets),
            status_code=exc.status_code,
            request_id=_redact(exc.request_id, secrets),
            code=_redact(exc.code, secrets),
            data=_redact(exc.data, secrets),
        )
    if redacted_error is not None:
        # Raise outside the except block so __context__ does not retain unsanitized secrets.
        raise redacted_error

    # Re-collect secrets after transport.send() in case a custom transport injected auth headers.
    secrets = _request_secrets(req_headers, extra_secrets)
    if 200 <= resp.status_code < 300:
        return resp.body, resp.headers, resp.status_code, secrets

    payload = _parse_json_safe(resp.body)
    request_id = _redact(resp.headers.get("x-bv-request-id"), secrets)

    if 300 <= resp.status_code < 400:
        raise BlockVectraError(
            "Unexpected HTTP redirect (automatic redirects are disabled for credential safety)",
            status_code=resp.status_code,
            request_id=request_id,
        )

    fallback = f"HTTP {resp.status_code}"
    message, code, data = _extract_error_fields(payload, fallback)
    # Check trust against the original URL before replacing reflected credentials.
    topup_url = _redact(
        extract_topup_url(headers=resp.headers, data=payload, message=message), secrets
    )
    message = _redact(message, secrets)
    code = _redact(code, secrets)
    data = _redact(data, secrets)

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
            retry_after=_parse_retry_after(_redact(resp.headers.get("retry-after"), secrets)),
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


def request_raw(
    transport: HttpTransport,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    body: Any = None,
    accept: str = "application/json",
    timeout: float = DEFAULT_TIMEOUT,
    user_agent: str = DEFAULT_USER_AGENT,
    extra_secrets: Sequence[str] = (),
) -> tuple[bytes, dict[str, str]]:
    """Send an HTTP request and return raw response bytes with lowercased headers."""
    raw_body, resp_headers, _, _ = _request_raw_with_status(
        transport,
        method,
        url,
        headers=headers,
        params=params,
        body=body,
        accept=accept,
        timeout=timeout,
        user_agent=user_agent,
        extra_secrets=extra_secrets,
    )
    return raw_body, resp_headers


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
    extra_secrets: Sequence[str] = (),
) -> tuple[Any, dict[str, str]]:
    """Send an HTTP request and return parsed JSON along with lowercased headers."""
    raw_body, resp_headers, status_code, secrets = _request_raw_with_status(
        transport,
        method,
        url,
        headers=headers,
        params=params,
        body=body,
        timeout=timeout,
        user_agent=user_agent,
        extra_secrets=extra_secrets,
    )
    payload = _parse_json_safe(raw_body)
    if payload is not None or not raw_body:
        return payload, resp_headers
    request_id = _redact(resp_headers.get("x-bv-request-id"), secrets)
    raise BlockVectraError(
        "Invalid JSON response from server",
        status_code=status_code,
        request_id=request_id,
    )
