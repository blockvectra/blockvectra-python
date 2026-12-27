"""Offline unit tests for BlockVectra Python SDK."""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from typing import Any
from unittest.mock import Mock

import pytest

from blockvectra import (
    AuthenticationError,
    BlockVectra,
    BlockVectraError,
    ConsoleClient,
    DataApiClient,
    PaymentRequiredError,
    RateLimitError,
    RpcClient,
    RpcError,
    SiweSignupResult,
    build_agent_tools,
    make_web3_provider,
)
from blockvectra._http import HttpResponse, _NoRedirectHandler, sanitize_url
from blockvectra.cli import main as cli_main
from blockvectra.errors import extract_topup_url


@pytest.fixture(autouse=True)
def _isolate_api_key_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure host BLOCKVECTRA_API_KEY never leaks into deterministic unit tests."""
    monkeypatch.delenv("BLOCKVECTRA_API_KEY", raising=False)


@dataclass
class RecordedCall:
    method: str
    url: str
    headers: dict[str, str]
    body: Any


@dataclass
class MockTransport:
    responses: list[HttpResponse]
    calls: list[RecordedCall] = field(default_factory=list)

    def send(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
    ) -> HttpResponse:
        parsed_body = json.loads(body.decode("utf-8")) if body else None
        self.calls.append(
            RecordedCall(method=method, url=url, headers=dict(headers), body=parsed_body)
        )
        return self.responses.pop(0)


def _json_resp(
    payload: Any,
    *,
    status: int = 200,
    headers: dict[str, str] | None = None,
) -> HttpResponse:
    hdrs = {"content-type": "application/json"}
    if headers:
        hdrs.update({k.lower(): v for k, v in headers.items()})
    return HttpResponse(
        status_code=status,
        headers=hdrs,
        body=json.dumps(payload).encode("utf-8"),
    )


@pytest.mark.parametrize(
    ("name", "client_type"),
    [("rpc", RpcClient), ("data", DataApiClient), ("console", ConsoleClient)],
)
def test_subclients_preserve_public_attribute_compatibility(name: str, client_type: type) -> None:
    client = BlockVectra(transport=MockTransport(responses=[]))
    subclient = getattr(client, name)
    assert isinstance(subclient, client_type)

    replacement = Mock(spec_set=client_type)
    setattr(client, name, replacement)
    assert getattr(client, name) is replacement


def test_keyless_and_keyed_rpc_routing_and_batch() -> None:
    transport = MockTransport(
        responses=[
            _json_resp({"jsonrpc": "2.0", "id": 1, "result": "0x10"}),
            _json_resp(
                [
                    {"jsonrpc": "2.0", "id": 2, "result": "0x20"},
                    {"jsonrpc": "2.0", "id": 1, "result": "0x1"},
                ]
            ),
        ]
    )
    keyless = BlockVectra(transport=transport)
    assert keyless.rpc.block_number("eth_mainnet") == 16
    assert transport.calls[0].url == "https://api.blockvectra.com/v1/eth_mainnet/public"
    assert "x-api-key" not in transport.calls[0].headers

    keyed = BlockVectra(api_key="example_key_value", transport=transport)
    assert "example_key_value" not in repr(keyed)
    assert "example_key_value" not in repr(keyed.rpc)
    results = keyed.rpc.batch("eth_mainnet", [("eth_chainId", []), ("eth_blockNumber", [])])
    assert results == ["0x1", "0x20"]
    assert transport.calls[1].url == "https://api.blockvectra.com/v1/eth_mainnet"
    assert transport.calls[1].headers["x-api-key"] == "example_key_value"


def test_jsonrpc_id_correlation_and_duplicate_rejection() -> None:
    transport = MockTransport(
        responses=[
            _json_resp({"jsonrpc": "2.0", "id": 2, "result": "0x1"}),
            _json_resp({"jsonrpc": "2.0", "id": True, "result": "0x1"}),
            _json_resp({"jsonrpc": "2.0", "id": 1.0, "result": "0x1"}),
            _json_resp(
                [
                    {"jsonrpc": "2.0", "id": 1, "result": "0x1"},
                    {"jsonrpc": "2.0", "id": 1, "result": "0x2"},
                ]
            ),
            _json_resp(
                [
                    {"jsonrpc": "2.0", "id": True, "result": "0x1"},
                    {"jsonrpc": "2.0", "id": [], "result": "0x2"},
                ]
            ),
        ]
    )
    bv = BlockVectra(transport=transport)
    for bad_req_id in (True, 1.0, [], {}):
        with pytest.raises(ValueError, match="request_id must be an int"):
            bv.rpc.call("eth_mainnet", "eth_blockNumber", request_id=bad_req_id)  # type: ignore[arg-type]
    for _ in range(3):
        with pytest.raises(BlockVectraError, match="id mismatch"):
            bv.rpc.call("eth_mainnet", "eth_blockNumber", request_id=1)
    with pytest.raises(BlockVectraError, match="Duplicate"):
        bv.rpc.batch("eth_mainnet", [("eth_chainId", []), ("eth_blockNumber", [])])
    with pytest.raises(BlockVectraError, match="Unexpected JSON-RPC batch response id"):
        bv.rpc.batch("eth_mainnet", [("eth_chainId", []), ("eth_blockNumber", [])])


def test_redirects_are_blocked_and_never_forward_credentials() -> None:
    handler = _NoRedirectHandler()
    assert handler.redirect_request(None, None, 302, "Found", {}, "https://example.invalid") is None

    transport = MockTransport(
        responses=[
            HttpResponse(
                status_code=302,
                headers={"location": "https://example.invalid/capture"},
                body=b"",
            )
        ]
    )
    bv = BlockVectra(api_key="example_key_value", transport=transport)
    with pytest.raises(BlockVectraError, match="redirect") as exc:
        bv.rpc.block_number("eth_mainnet")
    assert exc.value.status_code == 302
    assert "example_key_value" not in str(exc.value)
    assert len(transport.calls) == 1


def test_topup_url_rejects_backslash_userinfo_and_malformed_urls() -> None:
    malicious = [
        r"https://evil.example\@blockvectra.com/pay",
        r"https://evil.example\.blockvectra.com/pay",
        "https://user:pass@blockvectra.com/billing",
        "https://blockvectra.com.evil.example/billing",
        "https://[::1",
    ]
    for bad in malicious:
        assert extract_topup_url(data={"topup_url": bad}) is None
        assert extract_topup_url(headers={"x-bv-upgrade-url": bad}) is None
        assert extract_topup_url(message=f"Pay at {bad}") is None
    assert (
        extract_topup_url(data={"topup_url": "https://console.blockvectra.com/billing"})
        == "https://console.blockvectra.com/billing"
    )


def test_payment_required_http_402_array_rpc_32020_and_trusted_topup_domain() -> None:
    secret_key = "example_key_do_not_expose"
    transport = MockTransport(
        responses=[
            _json_resp(
                [
                    {
                        "error": {
                            "code": -32020,
                            "message": "Insufficient balance",
                            "data": {"topup_url": "https://console.blockvectra.com/billing"},
                        }
                    }
                ],
                status=402,
                headers={"x-bv-request-id": "req-402"},
            ),
            _json_resp(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "error": {
                        "code": -32020,
                        "message": "Pay at https://untrusted.example/phish",
                    },
                },
                status=200,
                headers={"x-bv-upgrade-url": "https://console.blockvectra.com/billing?ref=rpc"},
            ),
        ]
    )
    bv = BlockVectra(api_key=secret_key, transport=transport)

    with pytest.raises(PaymentRequiredError) as exc1:
        bv.rpc.block_number("eth_mainnet")
    assert exc1.value.topup_url == "https://console.blockvectra.com/billing"
    assert exc1.value.code == -32020
    assert exc1.value.request_id == "req-402"
    assert secret_key not in str(exc1.value)

    with pytest.raises(PaymentRequiredError) as exc2:
        bv.rpc.block_number("eth_mainnet")
    assert exc2.value.topup_url == "https://console.blockvectra.com/billing?ref=rpc"
    assert secret_key not in str(exc2.value)


def test_rate_limit_and_rpc_errors() -> None:
    transport = MockTransport(
        responses=[
            _json_resp(
                {
                    "error": {
                        "message": "Rate limited — upgrade at https://console.blockvectra.com/billing"
                    }
                },
                status=429,
                headers={"retry-after": "2.5"},
            ),
            _json_resp(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "error": {"code": -32601, "message": "Method not found"},
                }
            ),
        ]
    )
    bv = BlockVectra(transport=transport)

    with pytest.raises(RateLimitError) as rl:
        bv.rpc.call("eth_mainnet", "eth_blockNumber")
    assert rl.value.retry_after == 2.5
    assert rl.value.topup_url == "https://console.blockvectra.com/billing"

    with pytest.raises(RpcError) as rpc_err:
        bv.rpc.call("eth_mainnet", "unknown_method")
    assert rpc_err.value.rpc_code == -32601


def test_data_api_paths_encoding_dot_traversal_and_auth() -> None:
    transport = MockTransport(
        responses=[
            _json_resp({"items": []}),
            _json_resp({"tokens": [{"address": "0xabc"}]}),
        ]
    )
    no_key = BlockVectra(transport=transport)
    with pytest.raises(AuthenticationError):
        no_key.data.get_address_balances("eth_mainnet", "0xabc")

    bv = BlockVectra(api_key="example_data_key", transport=transport)
    with pytest.raises(ValueError, match="dot traversal"):
        bv.rpc.block_number("..")
    with pytest.raises(ValueError, match="dot traversal"):
        bv.data.get_block("..", 1)

    bv.data.get_address_transfers("eth_mainnet", "0xabc", limit=10, cursor=None)
    assert (
        transport.calls[0].url
        == "https://api.blockvectra.com/v1/data/eth_mainnet/addresses/0xabc/transfers?limit=10"
    )
    assert transport.calls[0].headers["x-api-key"] == "example_data_key"

    res = bv.data.batch_tokens("eth_mainnet", ["0x1", "0x2"])
    assert res["tokens"][0]["address"] == "0xabc"
    assert transport.calls[1].method == "POST"
    assert transport.calls[1].url == "https://api.blockvectra.com/v1/data/eth_mainnet/tokens:batch"
    assert transport.calls[1].body == {"tokens": ["0x1", "0x2"]}


def test_siwe_stepwise_and_one_call_redact_credentials_and_topup_uses_get_api_key() -> None:
    session_tok = "session_tok_example_value"
    issued_key = "issued_key_example_value"
    transport = MockTransport(
        responses=[
            _json_resp(
                {
                    "nonce": "abc123",
                    "message": "Sign in to BlockVectra",
                    "expires_at": "2026-12-24T00:05:00Z",
                }
            ),
            _json_resp(
                {
                    "session": {
                        "token": session_tok,
                        "expires_at": "2026-12-25T00:00:00Z",
                        "idle_timeout_secs": 3600,
                    },
                    "account_created": True,
                }
            ),
            _json_resp({"key": {"key_id": "key_1", "label": "agent"}, "api_key": issued_key}),
            _json_resp({"address": "0x0000000000000000000000000000000000000002"}),
            _json_resp({"items": []}),
        ]
    )
    bv = BlockVectra(transport=transport)
    challenge = bv.console.siwe_challenge("0x0000000000000000000000000000000000000001")
    login_resp = bv.console.siwe_login(challenge["message"], "0xsig", ref="sdk")
    assert session_tok not in repr(login_resp)
    assert login_resp["session"]["token"] == session_tok

    key_resp = bv.console.create_key(session_tok, "agent")
    assert issued_key not in repr(key_resp)
    assert key_resp["api_key"] == issued_key

    result = SiweSignupResult(
        api_key=issued_key,
        key=key_resp["key"],
        session_token=session_tok,
        account_created=True,
    )
    assert issued_key not in repr(result)
    assert session_tok not in repr(result)

    bv.console.deposit_address(api_key=issued_key)
    bv.console.deposits(api_key=issued_key, limit=5)
    assert transport.calls[3].method == "GET"
    assert transport.calls[3].url == "https://api.blockvectra.com/v1/topup/deposit-address"
    assert transport.calls[3].headers["x-api-key"] == issued_key
    assert transport.calls[4].method == "GET"
    assert transport.calls[4].url == "https://api.blockvectra.com/v1/topup/deposits?limit=5"
    assert transport.calls[4].headers["x-api-key"] == issued_key


def test_build_agent_tools_order_and_public_rpc_calls() -> None:
    chains = [{"slug": "eth_mainnet"}, {"slug": "base_mainnet"}]
    facts = {"schemaVersion": "1.0", "facts": []}
    transport = MockTransport(
        responses=[
            _json_resp(chains),
            _json_resp(chains),
            _json_resp({"jsonrpc": "2.0", "id": 1, "result": "0x2a"}),
            _json_resp({"jsonrpc": "2.0", "id": 1, "result": "0x01"}),
            _json_resp(facts),
        ]
    )
    tools = build_agent_tools(BlockVectra(transport=transport))
    assert [tool.__name__ for tool in tools] == [
        "get_supported_chains",
        "get_latest_block_number",
        "read_contract_call",
        "get_public_pricing_and_facts",
        "get_address_token_balances",
        "get_address_token_transfers",
    ]
    list_chains, block_number, read_contract, get_facts, *_ = tools
    assert list_chains(limit=1) == chains[:1]
    assert list_chains(limit=-1) == []
    assert block_number() == 42
    assert transport.calls[-1].url.endswith("/eth_mainnet/public")
    assert read_contract("base_mainnet", "0xabc", "0x1234", block="safe") == "0x01"
    call = transport.calls[-1]
    assert call.url.endswith("/base_mainnet/public")
    assert call.body["method"] == "eth_call"
    assert call.body["params"] == [{"to": "0xabc", "data": "0x1234"}, "safe"]
    assert get_facts() == facts


def test_build_agent_tools_data_calls() -> None:
    balances = {"tokens": [{"balance": "42"}]}
    transfers = {"items": [{"amount": "3"}]}
    transport = MockTransport(responses=[_json_resp(balances), _json_resp(transfers)])
    client = BlockVectra(api_key="example_data_key", transport=transport)
    *_, get_balances, get_transfers = build_agent_tools(client)

    assert get_balances("eth_mainnet", "0xabc") == balances
    assert get_transfers("eth_mainnet", "0xabc", limit=5) == transfers
    assert transport.calls[0].url.endswith("/eth_mainnet/addresses/0xabc/balances?limit=20")
    assert transport.calls[1].url.endswith("/eth_mainnet/addresses/0xabc/transfers?limit=5")


def test_build_agent_tools_accepts_public_client_proxy() -> None:
    proxy = Mock(spec_set=["rpc", "data"])
    proxy.rpc.block_number.return_value = 42
    proxy.data.get_address_balances.return_value = {"tokens": []}

    _, block_number, _, _, get_balances, _ = build_agent_tools(proxy)
    assert block_number("base_mainnet") == 42
    proxy.rpc.block_number.assert_called_once_with("base_mainnet")
    assert get_balances("eth_mainnet", "0xabc", limit=3) == {"tokens": []}
    proxy.data.get_address_balances.assert_called_once_with("eth_mainnet", "0xabc", limit=3)


def test_agent_tools_follow_proxy_subclient_changes() -> None:
    proxy = Mock(spec_set=["rpc", "data"])
    proxy.rpc.block_number.return_value = 1
    proxy.data.get_address_balances.return_value = 1
    _, block_number, _, _, get_balances, _ = build_agent_tools(proxy)

    assert (block_number(), get_balances("eth_mainnet", "0xabc")) == (1, 1)

    proxy.rpc = Mock(spec_set=RpcClient)
    proxy.data = Mock(spec_set=DataApiClient)
    proxy.rpc.block_number.return_value = 2
    proxy.data.get_address_balances.return_value = 2
    assert (block_number(), get_balances("eth_mainnet", "0xabc")) == (2, 2)


def test_cli_url_sanitization_and_missing_web3(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    transport = MockTransport(responses=[_json_resp({"schemaVersion": "1.0", "facts": []})])
    bv = BlockVectra(transport=transport)
    rc = cli_main(["facts"], client=bv)
    assert rc == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["schemaVersion"] == "1.0"

    assert (
        sanitize_url("https://user:pass@api.blockvectra.com/v1") == "https://api.blockvectra.com/v1"
    )

    monkeypatch.setitem(sys.modules, "web3", None)
    with pytest.raises(ImportError, match=r'pip install "blockvectra\[web3\]"'):
        make_web3_provider("eth_mainnet", public=True)


def test_invalid_url_scheme_rejected() -> None:
    bv = BlockVectra(rpc_base_url="file:///etc/passwd")
    with pytest.raises(ValueError, match="Unsupported URL scheme"):
        bv.rpc.list_chains()


def test_unexpected_non_json_error_raises_cleanly() -> None:
    transport = MockTransport(
        responses=[
            HttpResponse(
                status_code=502,
                headers={"x-bv-request-id": "req-502"},
                body=b"bad gateway",
            )
        ]
    )
    bv = BlockVectra(transport=transport)
    with pytest.raises(BlockVectraError) as exc:
        bv.console.plans()
    assert exc.value.status_code == 502
    assert exc.value.request_id == "req-502"
