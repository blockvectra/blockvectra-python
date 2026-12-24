"""Multi-chain JSON-RPC client for BlockVectra."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any
from urllib.parse import quote

from ._http import (
    DEFAULT_TIMEOUT,
    DEFAULT_USER_AGENT,
    HttpTransport,
    UrllibTransport,
    build_url,
    request_json,
    sanitize_url,
)
from .errors import (
    AuthenticationError,
    BlockVectraError,
    PaymentRequiredError,
    RpcError,
    extract_topup_url,
)

DEFAULT_RPC_BASE_URL = "https://api.blockvectra.com/v1"
DEFAULT_FACTS_URL = "https://blockvectra.com/api/facts.json"
_PAYMENT_REQUIRED_RPC_CODE = -32020


def _quote_segment(segment: str) -> str:
    cleaned = segment.strip()
    if not cleaned or cleaned in (".", ".."):
        raise ValueError("Path segment must not be empty or a dot traversal segment")
    return quote(cleaned, safe="")


class RpcClient:
    """Client for BlockVectra multi-chain JSON-RPC and public discovery endpoints."""

    def __init__(
        self,
        *,
        api_key: str | None = None,
        base_url: str = DEFAULT_RPC_BASE_URL,
        facts_url: str = DEFAULT_FACTS_URL,
        timeout: float = DEFAULT_TIMEOUT,
        user_agent: str = DEFAULT_USER_AGENT,
        transport: HttpTransport | None = None,
    ) -> None:
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._facts_url = facts_url
        self._timeout = timeout
        self._user_agent = user_agent
        self._transport = transport or UrllibTransport()

    def __repr__(self) -> str:
        auth = "configured" if self._api_key else "keyless"
        return f"RpcClient(base_url={sanitize_url(self._base_url)!r}, auth={auth!r})"

    def _auth_headers(self, *, use_public: bool) -> dict[str, str]:
        if use_public or not self._api_key:
            return {}
        return {"x-api-key": self._api_key}

    def _chain_endpoint(self, chain: str, *, use_public: bool) -> str:
        slug = _quote_segment(chain)
        path = f"/{slug}/public" if use_public else f"/{slug}"
        return build_url(self._base_url, path)

    def list_chains(self) -> list[dict[str, Any]]:
        """Fetch the live public catalog of supported chains (`GET /v1/chains`)."""
        payload, _ = request_json(
            self._transport,
            "GET",
            build_url(self._base_url, "/chains"),
            timeout=self._timeout,
            user_agent=self._user_agent,
        )
        if isinstance(payload, list):
            return payload
        if isinstance(payload, dict) and isinstance(payload.get("chains"), list):
            return payload["chains"]
        raise BlockVectraError("Unexpected response shape from GET /v1/chains", data=payload)

    def status(self) -> Any:
        """Fetch public chain availability and Data API feature status (`GET /v1/status`)."""
        payload, _ = request_json(
            self._transport,
            "GET",
            build_url(self._base_url, "/status"),
            timeout=self._timeout,
            user_agent=self._user_agent,
        )
        return payload

    def facts(self) -> dict[str, Any]:
        """Fetch machine-verifiable public pricing and coverage facts (`/api/facts.json`)."""
        payload, _ = request_json(
            self._transport,
            "GET",
            self._facts_url,
            timeout=self._timeout,
            user_agent=self._user_agent,
        )
        if not isinstance(payload, dict):
            raise BlockVectraError("Unexpected response shape from /api/facts.json", data=payload)
        return payload

    def account(self) -> dict[str, Any]:
        """Fetch current API key account metadata (`GET /v1/account`). Requires `api_key`."""
        if not self._api_key:
            raise AuthenticationError("An API key is required to call GET /v1/account")
        payload, _ = request_json(
            self._transport,
            "GET",
            build_url(self._base_url, "/account"),
            headers={"x-api-key": self._api_key},
            timeout=self._timeout,
            user_agent=self._user_agent,
        )
        if not isinstance(payload, dict):
            raise BlockVectraError("Unexpected response shape from GET /v1/account", data=payload)
        return payload

    def _unwrap_rpc_item(self, item: Any, headers: dict[str, str]) -> Any:
        if not isinstance(item, dict):
            raise BlockVectraError("Invalid JSON-RPC response object", data=item)
        if "error" in item and item["error"] is not None:
            err = item["error"]
            rpc_code = int(err.get("code", -32000)) if isinstance(err, dict) else -32000
            rpc_message = (
                str(err.get("message", "JSON-RPC error")) if isinstance(err, dict) else str(err)
            )
            rpc_data = err.get("data") if isinstance(err, dict) else None
            request_id = headers.get("x-bv-request-id")
            if rpc_code == _PAYMENT_REQUIRED_RPC_CODE:
                topup_url = extract_topup_url(headers=headers, data=rpc_data, message=rpc_message)
                raise PaymentRequiredError(
                    rpc_message,
                    topup_url=topup_url,
                    status_code=402,
                    request_id=request_id,
                    code=rpc_code,
                    data=rpc_data,
                )
            raise RpcError(
                rpc_code,
                rpc_message,
                rpc_data=rpc_data,
                request_id=request_id,
            )
        if "result" not in item:
            raise BlockVectraError("JSON-RPC response missing result field", data=item)
        return item["result"]

    def call(
        self,
        chain: str,
        method: str,
        params: Sequence[Any] | dict[str, Any] | None = None,
        *,
        public: bool | None = None,
        request_id: int | str = 1,
    ) -> Any:
        """Invoke a single JSON-RPC method on `chain`."""
        if type(request_id) not in (int, str):
            raise ValueError("request_id must be an int (not bool) or str")
        use_public = (not self._api_key) if public is None else public
        if not use_public and not self._api_key:
            raise AuthenticationError("An API key is required when public=False")
        normalized_params = (
            list(params)
            if isinstance(params, Sequence) and not isinstance(params, (str, bytes))
            else (params if params is not None else [])
        )
        payload = {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
            "params": normalized_params,
        }
        data, headers = request_json(
            self._transport,
            "POST",
            self._chain_endpoint(chain, use_public=use_public),
            headers=self._auth_headers(use_public=use_public),
            body=payload,
            timeout=self._timeout,
            user_agent=self._user_agent,
        )
        if not isinstance(data, dict):
            raise BlockVectraError("Invalid JSON-RPC response object", data=data)
        actual_id = data.get("id")
        if type(actual_id) is not type(request_id) or actual_id != request_id:
            raise BlockVectraError(
                f"JSON-RPC response id mismatch: expected {request_id!r}, got {actual_id!r}",
                request_id=headers.get("x-bv-request-id"),
                data=data,
            )
        return self._unwrap_rpc_item(data, headers)

    def batch(
        self,
        chain: str,
        calls: Sequence[tuple[str, Sequence[Any] | dict[str, Any] | None]],
        *,
        public: bool | None = None,
    ) -> list[Any]:
        """Invoke a batch of `(method, params)` JSON-RPC calls on `chain`."""
        if not calls:
            return []
        use_public = (not self._api_key) if public is None else public
        if not use_public and not self._api_key:
            raise AuthenticationError("An API key is required when public=False")
        payload = [
            {
                "jsonrpc": "2.0",
                "id": idx,
                "method": method,
                "params": list(params)
                if isinstance(params, Sequence) and not isinstance(params, (str, bytes))
                else (params if params is not None else []),
            }
            for idx, (method, params) in enumerate(calls, start=1)
        ]
        data, headers = request_json(
            self._transport,
            "POST",
            self._chain_endpoint(chain, use_public=use_public),
            headers=self._auth_headers(use_public=use_public),
            body=payload,
            timeout=self._timeout,
            user_agent=self._user_agent,
        )
        if not isinstance(data, list):
            raise BlockVectraError("Expected list response for JSON-RPC batch", data=data)
        expected_ids = set(range(1, len(calls) + 1))
        if len(data) != len(calls):
            raise BlockVectraError(
                f"JSON-RPC batch response count mismatch: expected {len(calls)}, got {len(data)}",
                request_id=headers.get("x-bv-request-id"),
                data=data,
            )
        by_id: dict[Any, Any] = {}
        for item in data:
            if not isinstance(item, dict) or "id" not in item:
                raise BlockVectraError("Invalid JSON-RPC batch item missing id", data=data)
            item_id = item["id"]
            if type(item_id) is not int or item_id not in expected_ids:
                raise BlockVectraError(
                    f"Unexpected JSON-RPC batch response id={item_id!r}",
                    data=data,
                )
            if item_id in by_id:
                raise BlockVectraError(
                    f"Duplicate JSON-RPC batch response id={item_id!r}",
                    data=data,
                )
            by_id[item_id] = item
        return [self._unwrap_rpc_item(by_id[idx], headers) for idx in range(1, len(calls) + 1)]

    def block_number(self, chain: str, *, public: bool | None = None) -> int:
        """Return the latest block number on `chain` as an integer."""
        raw = self.call(chain, "eth_blockNumber", [], public=public)
        if not isinstance(raw, str):
            raise BlockVectraError("Expected hex string from eth_blockNumber", data=raw)
        return int(raw, 16)

    def get_balance(
        self,
        chain: str,
        address: str,
        block: str = "latest",
        *,
        public: bool | None = None,
    ) -> int:
        """Return native balance in wei for `address` on `chain`."""
        raw = self.call(chain, "eth_getBalance", [address, block], public=public)
        if not isinstance(raw, str):
            raise BlockVectraError("Expected hex string from eth_getBalance", data=raw)
        return int(raw, 16)

    def eth_call(
        self,
        chain: str,
        tx: dict[str, Any],
        block: str = "latest",
        *,
        public: bool | None = None,
    ) -> str:
        """Execute a read-only `eth_call` on `chain`."""
        raw = self.call(chain, "eth_call", [tx, block], public=public)
        if not isinstance(raw, str):
            raise BlockVectraError("Expected hex string from eth_call", data=raw)
        return raw

    def get_logs(
        self,
        chain: str,
        filter_params: dict[str, Any],
        *,
        public: bool | None = None,
    ) -> list[dict[str, Any]]:
        """Query `eth_getLogs` with the provided EVM filter object."""
        raw = self.call(chain, "eth_getLogs", [filter_params], public=public)
        if not isinstance(raw, list):
            raise BlockVectraError("Expected list from eth_getLogs", data=raw)
        return raw

    def get_block_receipts(
        self,
        chain: str,
        block: str | int,
        *,
        public: bool | None = None,
    ) -> list[dict[str, Any]]:
        """Query `eth_getBlockReceipts` for a block number or tag."""
        block_param = hex(block) if isinstance(block, int) else block
        raw = self.call(chain, "eth_getBlockReceipts", [block_param], public=public)
        if not isinstance(raw, list):
            raise BlockVectraError("Expected list from eth_getBlockReceipts", data=raw)
        return raw
