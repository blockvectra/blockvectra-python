"""Offline coverage for transport limits and error handling."""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.client import BadStatusLine, HTTPConnection, HTTPResponse
from io import BytesIO
from unittest.mock import Mock
from urllib.response import addinfourl

import pytest

from blockvectra import (
    AuthenticationError,
    BlockVectraError,
    ConsoleClient,
    PaymentRequiredError,
    RateLimitError,
    RpcClient,
    RpcError,
)
from blockvectra._http import (
    _NO_REDIRECT_OPENER,
    DEFAULT_MAX_RESPONSE_BYTES,
    HttpResponse,
    UrllibTransport,
    _parse_retry_after,
    _read_bounded,
    _redact,
    request_json,
    validate_http_url,
)

_URL = "https://example.invalid/rpc"
_KEY = "example-api-key"
_TOKEN = "example-session-token"
_AUTH = {"X-API-Key": _KEY, "aUtHoRiZaTiOn": f"Bearer {_TOKEN}"}
_TOPUP = "https://console.blockvectra.com/billing"
_NOW = datetime(2015, 10, 21, 7, 28, tzinfo=timezone.utc)


class _Stream(BytesIO):
    """Simulate short reads and record the budget used before the stream closes."""

    def __init__(self, content: bytes, chunk_size: int = 3) -> None:
        super().__init__(content)
        self.chunk_size = chunk_size
        self.bytes_read = 0
        self.requests: list[int] = []

    def read(self, size: int = -1) -> bytes:
        assert size > 0
        self.requests.append(size)
        data = super().read(min(size, self.chunk_size))
        self.bytes_read += len(data)
        return data


def _send(
    monkeypatch: pytest.MonkeyPatch, stream: _Stream, status: int, headers: dict[str, str]
) -> HttpResponse:
    if status == 200:
        opener = Mock(return_value=addinfourl(stream, headers, _URL, status))
    else:
        opener = Mock(side_effect=urllib.error.HTTPError(_URL, status, "Error", headers, stream))
    monkeypatch.setattr(_NO_REDIRECT_OPENER, "open", opener)
    return UrllibTransport(max_response_bytes=8).send("GET", _URL, headers={}, body=None, timeout=1)


def test_default_limit_rejects_declared_body_over_16_mib(monkeypatch: pytest.MonkeyPatch) -> None:
    assert DEFAULT_MAX_RESPONSE_BYTES == 16 * 1024 * 1024
    stream = _Stream(b"")
    headers = {"content-length": str(DEFAULT_MAX_RESPONSE_BYTES + 1)}
    response = addinfourl(stream, headers, _URL, 200)
    monkeypatch.setattr(_NO_REDIRECT_OPENER, "open", Mock(return_value=response))
    with pytest.raises(BlockVectraError, match="Response body exceeds maximum allowed size"):
        UrllibTransport().send("GET", _URL, headers={}, body=None, timeout=1)
    assert not stream.requests


@pytest.mark.parametrize("limit", [0, -1, True, float("inf")])
def test_response_limit_must_be_a_positive_integer(limit: int) -> None:
    with pytest.raises(ValueError, match="max_response_bytes"):
        UrllibTransport(max_response_bytes=limit)


@pytest.mark.parametrize("status", [200, 500])
@pytest.mark.parametrize(
    "headers", [{"Content-Length": "9"}, {"Content-Length": "9", "content-length": "5"}]
)
def test_oversized_content_length_rejected_before_read(
    monkeypatch: pytest.MonkeyPatch, status: int, headers: dict[str, str]
) -> None:
    stream = _Stream(b"small")
    with pytest.raises(BlockVectraError, match="Response body exceeds maximum allowed size"):
        _send(monkeypatch, stream, status, headers)
    assert not stream.requests
    assert stream.closed


@pytest.mark.parametrize("status", [200, 500])
@pytest.mark.parametrize(
    "headers",
    [{}, {"Content-Length": "1"}, {"Content-Length": "bad"}],
)
def test_stream_stops_at_first_excess_byte(
    monkeypatch: pytest.MonkeyPatch, status: int, headers: dict[str, str]
) -> None:
    stream = _Stream(b"0123456789abcdef")
    with pytest.raises(BlockVectraError, match="Response body exceeds maximum allowed size"):
        _send(monkeypatch, stream, status, headers)
    assert stream.bytes_read == 9
    assert stream.requests == [9, 6, 3]
    assert stream.closed


def test_chunked_response_exceeds_limit_across_chunks(monkeypatch: pytest.MonkeyPatch) -> None:
    wire = BytesIO(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        b"5\r\nabcde\r\n5\r\nfghij\r\n0\r\n\r\n"
    )
    response = HTTPResponse(Mock(makefile=Mock(return_value=wire)))
    response.begin()
    monkeypatch.setattr(_NO_REDIRECT_OPENER, "open", Mock(return_value=response))
    with pytest.raises(BlockVectraError, match="Response body exceeds maximum allowed size"):
        UrllibTransport(max_response_bytes=8).send("GET", _URL, headers={}, body=None, timeout=1)
    assert wire.closed


@pytest.mark.parametrize("status", [200, 429])
def test_body_exactly_at_limit_succeeds(monkeypatch: pytest.MonkeyPatch, status: int) -> None:
    stream = _Stream(b"01234567")
    response = _send(monkeypatch, stream, status, {"Content-Length": "8"})
    assert response == HttpResponse(status, {"content-length": "8"}, b"01234567")
    assert stream.closed


@pytest.mark.parametrize("body", [b"", b'{"ok": 42}'])
def test_truncated_response_rejected_before_json_parsing(
    monkeypatch: pytest.MonkeyPatch, body: bytes
) -> None:
    wire = BytesIO(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" + body)
    response = HTTPResponse(Mock(makefile=Mock(return_value=wire)))
    response.begin()
    monkeypatch.setattr(_NO_REDIRECT_OPENER, "open", Mock(return_value=response))
    with pytest.raises(BlockVectraError, match="Incomplete HTTP response body"):
        request_json(UrllibTransport(), "GET", _URL)
    assert wire.closed


def test_truncated_http_error_is_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    stream = _Stream(b"{}")
    with pytest.raises(BlockVectraError, match="Incomplete HTTP response body"):
        _send(monkeypatch, stream, 500, {"content-length": "8"})
    assert stream.closed


@pytest.mark.parametrize(("method", "status"), [("HEAD", 200), ("GET", 204), ("GET", 304)])
def test_bodyless_response_ignores_content_length(
    monkeypatch: pytest.MonkeyPatch, method: str, status: int
) -> None:
    response = addinfourl(_Stream(b""), {"Content-Length": "100"}, _URL, status)
    monkeypatch.setattr(_NO_REDIRECT_OPENER, "open", Mock(return_value=response))
    result = UrllibTransport(max_response_bytes=8).send(
        method, _URL, headers={}, body=None, timeout=1
    )
    assert result.body == b""


def test_chunked_transfer_encoding_only_enforces_stream_limit() -> None:
    headers = {"Content-Length": "100", "Transfer-Encoding": "chunked"}
    assert _read_bounded(_Stream(b"{}"), 8, headers) == b"{}"
    with pytest.raises(BlockVectraError, match="Response body exceeds maximum allowed size"):
        _read_bounded(_Stream(b"123456789"), 8, headers)


def test_large_reads_are_split_into_bounded_chunks() -> None:
    body = b"x" * (1024 * 1024)
    stream = _Stream(body, chunk_size=len(body))
    assert _read_bounded(stream, len(body), {}) == body
    assert max(stream.requests) < len(body)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("0", 0.0),
        ("15", 15.0),
        ("2.5", 2.5),
        ("Wed, 21 Oct 2015 07:29:30 GMT", 90.0),
        ("Wed, 21 Oct 2015 07:27:59 GMT", 0.0),
        ("Wednesday, 21-Oct-15 07:29:30 GMT", 90.0),
        ("Wed Oct 21 07:28:01 2015", 1.0),
    ],
)
def test_retry_after_seconds_and_http_dates(raw: str, expected: float) -> None:
    assert _parse_retry_after(raw, now=_NOW) == expected


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "",
        "inf",
        "+inf",
        "-inf",
        "nan",
        "-5",
        "1e999",
        "1_0",
        "9" * 400,
        "not a date",
        "Wed, 32 Oct 2015 07:28:00 GMT",
        "Wed, 21 Oct 2015 07:29:30 GMT trailing",
        "Wed, 21 Oct 2015 07:29:30 ???",
    ],
)
def test_reject_invalid_retry_after(raw: str | None) -> None:
    assert _parse_retry_after(raw, now=_NOW) is None


def _transport(payload: object, status: int = 200) -> Mock:
    headers = {"x-bv-request-id": f"req-{_KEY}", "retry-after": "2.5"}
    response = HttpResponse(status, headers, json.dumps(payload).encode())
    return Mock(send=Mock(return_value=response))


def test_redact_deep_json_preserves_structure() -> None:
    data = json.loads("[" * 600 + json.dumps({_KEY: _TOKEN}) + "]" * 600)
    result = _redact(data, (_KEY, _TOKEN))
    for _ in range(600):
        (result,) = result
    assert result == {"[REDACTED]": "[REDACTED]"}


def test_redact_breaks_cycles_but_preserves_shared_children() -> None:
    shared = {"key": _KEY}
    items: list[object] = [shared, shared]
    items.append(items)
    data: dict[str, object] = {"items": items}
    data["self"] = data
    assert _redact(data, (_KEY,)) == {
        "items": [{"key": "[REDACTED]"}, {"key": "[REDACTED]"}, "[REDACTED]"],
        "self": "[REDACTED]",
    }
    assert shared["key"] == _KEY


@pytest.mark.parametrize(
    ("status", "error_type"),
    [
        (401, AuthenticationError),
        (403, AuthenticationError),
        (402, PaymentRequiredError),
        (429, RateLimitError),
        (500, BlockVectraError),
    ],
)
def test_http_errors_redact_credentials(status: int, error_type: type[BlockVectraError]) -> None:
    data = {
        "details": [{f"field-{_KEY}": [f"Bearer {_TOKEN}", _TOKEN, f"{_KEY}/{_KEY}"]}],
        "values": [None, 42, 1.5, True, "unchanged"],
        "topup_url": _TOPUP,
    }
    error = {
        "message": f"denied {_KEY}: Bearer {_TOKEN} ({_TOKEN})",
        "code": f"code-{_KEY}",
        "data": data,
    }
    with pytest.raises(error_type) as caught:
        request_json(_transport({"error": error}, status), "GET", _URL, headers=_AUTH)
    exc = caught.value
    assert type(exc) is error_type
    assert exc.message == "denied [REDACTED]: [REDACTED] ([REDACTED])"
    assert exc.request_id == "req-[REDACTED]"
    assert exc.code == "code-[REDACTED]"
    assert exc.data == {
        "details": [{"field-[REDACTED]": ["[REDACTED]", "[REDACTED]", "[REDACTED]/[REDACTED]"]}],
        "values": data["values"],
        "topup_url": _TOPUP,
    }
    assert exc.data["values"][3] is True
    assert _KEY not in str(exc) and _TOKEN not in str(exc)
    if isinstance(exc, (PaymentRequiredError, RateLimitError)):
        assert exc.topup_url == _TOPUP
    if isinstance(exc, RateLimitError):
        assert exc.retry_after == 2.5


def test_empty_credentials_and_mixed_case_bearer() -> None:
    headers = {"x-api-key": "", "Authorization": f"bEaReR   {_TOKEN} "}
    payload = {"error": f"bad {_TOKEN}", "detail": headers["Authorization"]}
    with pytest.raises(AuthenticationError) as caught:
        request_json(_transport(payload, 401), "GET", _URL, headers=headers)
    assert caught.value.data == {"error": "bad [REDACTED]", "detail": "[REDACTED]"}


@pytest.mark.parametrize("status", [200, 302])
def test_invalid_json_and_redirect_redact_request_id(status: int) -> None:
    headers = {"x-bv-request-id": f"req-{_TOKEN}"}
    transport = Mock(send=Mock(return_value=HttpResponse(status, headers, b"not JSON")))
    with pytest.raises(BlockVectraError) as caught:
        request_json(transport, "GET", _URL, headers=_AUTH)
    assert caught.value.status_code == status
    assert caught.value.request_id == "req-[REDACTED]"


def test_trusted_topup_header_is_redacted_after_validation() -> None:
    headers = {"x-bv-upgrade-url": f"{_TOPUP}?ref={_KEY}"}
    transport = Mock(send=Mock(return_value=HttpResponse(402, headers, b"{}")))
    with pytest.raises(PaymentRequiredError) as caught:
        request_json(transport, "GET", _URL, headers=_AUTH)
    assert caught.value.topup_url == f"{_TOPUP}?ref=[REDACTED]"
    assert _KEY not in str(caught.value)


@pytest.mark.parametrize("error_type", [urllib.error.URLError, BadStatusLine, ConnectionResetError])
def test_network_errors_do_not_chain_unsanitized_reason(
    monkeypatch: pytest.MonkeyPatch, error_type: type[Exception]
) -> None:
    error = error_type(f"failed: {_KEY} / Bearer {_TOKEN} / {_TOKEN}")
    monkeypatch.setattr(_NO_REDIRECT_OPENER, "open", Mock(side_effect=error))
    with pytest.raises(BlockVectraError) as caught:
        request_json(UrllibTransport(), "GET", _URL, headers=_AUTH)
    assert str(caught.value) == "Network error: failed: [REDACTED] / [REDACTED] / [REDACTED]"
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


@pytest.mark.parametrize("headers", [{"X-API-Key": _KEY}, {"Authorization": f"Bearer {_TOKEN}"}])
def test_invalid_header_value_never_echoes_credentials(
    monkeypatch: pytest.MonkeyPatch, headers: dict[str, str]
) -> None:
    def validate_headers(req: urllib.request.Request, *, timeout: float) -> None:
        connection = HTTPConnection("example.invalid", timeout=timeout)
        connection.putrequest("GET", "/")
        for name, value in req.header_items():
            connection.putheader(name, value)
        pytest.fail("Expected http.client to reject the header")

    monkeypatch.setattr(_NO_REDIRECT_OPENER, "open", validate_headers)
    invalid = {name: value + "\r\nInvalid" for name, value in headers.items()}
    with pytest.raises(BlockVectraError) as caught:
        request_json(UrllibTransport(), "GET", _URL, headers=invalid)
    assert _KEY not in str(caught.value) and _TOKEN not in str(caught.value)
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


def test_siwe_login_redacts_reflected_signature() -> None:
    signature = "0x" + "ab" * 65
    error = {"message": f"Invalid signature {signature}", "data": [{signature: signature}]}
    client = ConsoleClient(transport=_transport({"error": error}, 401))
    with pytest.raises(AuthenticationError) as caught:
        client.siwe_login("Sign in", signature)
    assert caught.value.message == "Invalid signature [REDACTED]"
    assert caught.value.data == [{"[REDACTED]": "[REDACTED]"}]


@pytest.mark.parametrize("batch", [False, True])
@pytest.mark.parametrize("code", [-32601, -32020])
def test_rpc_errors_redact_credentials(
    monkeypatch: pytest.MonkeyPatch, batch: bool, code: int
) -> None:
    error = {
        "code": code,
        "message": f"invalid {_KEY}, Bearer {_TOKEN}",
        "data": {
            "details": [{"key": _KEY, "token": _TOKEN}],
            "topup_url": f"{_TOPUP}?ref={_TOKEN}",
        },
    }
    item = {"jsonrpc": "2.0", "id": 1, "error": error}
    client = RpcClient(api_key=_KEY, transport=_transport([item] if batch else item))
    monkeypatch.setattr(client, "_auth_headers", Mock(return_value=_AUTH))
    with pytest.raises(PaymentRequiredError if code == -32020 else RpcError) as caught:
        if batch:
            client.batch("eth", [("eth_chainId", [])])
        else:
            client.call("eth", "eth_chainId")
    exc = caught.value
    assert exc.message == "invalid [REDACTED], [REDACTED]"
    assert exc.request_id == "req-[REDACTED]"
    assert exc.data == {
        "details": [{"key": "[REDACTED]", "token": "[REDACTED]"}],
        "topup_url": f"{_TOPUP}?ref=[REDACTED]",
    }
    assert exc.code == code
    if isinstance(exc, RpcError):
        assert exc.rpc_data == exc.data
        assert exc.rpc_message == exc.message
    else:
        assert exc.topup_url == exc.data["topup_url"]
    assert _KEY not in str(exc) and _TOKEN not in str(exc)


def test_successful_results_are_not_redacted() -> None:
    result = {"api_key": _KEY, "data": [_TOKEN]}
    payload, _ = request_json(_transport(result), "GET", _URL, headers=_AUTH)
    assert payload == result
    client = RpcClient(api_key=_KEY, transport=_transport({"id": 1, "result": result}))
    assert client.call("eth", "example") == result


@pytest.mark.parametrize("batch", [False, True])
def test_rpc_mismatched_id_does_not_echo_api_key(batch: bool) -> None:
    item = {"id": _KEY, "result": [_KEY]}
    client = RpcClient(api_key=_KEY, transport=_transport([item] if batch else item))
    with pytest.raises(BlockVectraError) as caught:
        if batch:
            client.batch("eth", [("eth_chainId", [])])
        else:
            client.call("eth", "eth_chainId")
    assert "[REDACTED]" in str(caught.value)
    assert _KEY not in str(caught.value)
    assert _KEY not in repr(caught.value.data)


def test_malformed_quantity_does_not_expose_conversion_error() -> None:
    client = RpcClient(api_key=_KEY, transport=_transport({"id": 1, "result": _KEY}))
    with pytest.raises(BlockVectraError, match="eth_blockNumber") as caught:
        client.block_number("eth")
    assert caught.value.data == "[REDACTED]"
    assert caught.value.__context__ is None


def test_malformed_rpc_code_does_not_expose_conversion_error() -> None:
    error = {"code": _KEY, "message": _KEY}
    client = RpcClient(api_key=_KEY, transport=_transport({"id": 1, "error": error}))
    with pytest.raises(RpcError) as caught:
        client.call("eth", "eth_chainId")
    assert caught.value.rpc_code == -32000
    assert caught.value.rpc_message == "[REDACTED]"
    assert caught.value.__context__ is None


def test_malformed_console_responses_use_outgoing_credentials() -> None:
    client = ConsoleClient(transport=_transport([f"Bearer {_TOKEN}", _TOKEN]))
    with pytest.raises(BlockVectraError) as caught:
        client.list_keys(_TOKEN)
    assert caught.value.data == ["[REDACTED]", "[REDACTED]"]
    client = ConsoleClient(api_key="unused", transport=_transport([_KEY]))
    with pytest.raises(BlockVectraError) as caught:
        client.deposit_address(api_key=_KEY)
    assert caught.value.data == ["[REDACTED]"]


def test_reject_controls_and_whitespace_before_url_parsing() -> None:
    for char in [*map(chr, range(32)), "\x7f", " ", "\u00a0"]:
        with pytest.raises(ValueError):
            validate_http_url(f"{_URL}{char}suffix")
    assert validate_http_url(f"{_URL}?q=a%20b") == f"{_URL}?q=a%20b"


@pytest.mark.parametrize(
    "url",
    [
        "file:///example",
        "ftp://example.invalid",
        "//example.invalid",
        "https:///path",
        "https://:8080",
    ],
)
def test_reject_invalid_scheme_or_missing_host(url: str) -> None:
    with pytest.raises(ValueError):
        validate_http_url(url)


def test_https_handler_enforces_tls_baseline() -> None:
    handlers = [
        h for h in _NO_REDIRECT_OPENER.handlers if isinstance(h, urllib.request.HTTPSHandler)
    ]
    (handler,) = handlers
    assert handler._context.minimum_version >= ssl.TLSVersion.TLSv1_2
    assert handler._context.verify_mode == ssl.CERT_REQUIRED
    assert handler._context.check_hostname


@pytest.mark.parametrize("encoding", ["identity", "gzip"])
def test_truncated_response_rejected_even_with_content_encoding(
    monkeypatch: pytest.MonkeyPatch, encoding: str
) -> None:
    stream = _Stream(b"12")
    with pytest.raises(BlockVectraError, match="Incomplete HTTP response body"):
        _send(monkeypatch, stream, 200, {"content-length": "4", "content-encoding": encoding})
    assert stream.closed


def test_siwe_login_redacts_signature_on_transport_error() -> None:
    sig = "0x" + "ab" * 65

    class _EchoingTransport:
        def send(self, method, url, *, headers, body, timeout):
            raise BlockVectraError(
                f"Network error echoing {sig}",
                request_id=sig,
                code=sig,
                data={"sig": sig},
            )

    client = ConsoleClient(transport=_EchoingTransport())
    with pytest.raises(BlockVectraError) as caught:
        client.siwe_login("Sign in", sig)
    assert sig not in str(caught.value)
    assert caught.value.request_id == "[REDACTED]"
    assert caught.value.code == "[REDACTED]"
    assert caught.value.data == {"sig": "[REDACTED]"}
    assert caught.value.__context__ is None
    assert caught.value.__cause__ is None
