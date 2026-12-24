"""Indexed blockchain Data API client for BlockVectra."""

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
from .errors import AuthenticationError

DEFAULT_DATA_API_BASE_URL = "https://api.blockvectra.com/v1/data"


def _seg(value: str | int) -> str:
    text = str(value).strip()
    if not text or text in (".", ".."):
        raise ValueError("Path segment must not be empty or a dot traversal segment")
    return quote(text, safe="")


class DataApiClient:
    """Client for the BlockVectra REST Data API (`https://api.blockvectra.com/v1/data`)."""

    def __init__(
        self,
        *,
        api_key: str | None = None,
        base_url: str = DEFAULT_DATA_API_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT,
        user_agent: str = DEFAULT_USER_AGENT,
        transport: HttpTransport | None = None,
    ) -> None:
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._user_agent = user_agent
        self._transport = transport or UrllibTransport()

    def __repr__(self) -> str:
        auth = "configured" if self._api_key else "unauthenticated"
        return f"DataApiClient(base_url={sanitize_url(self._base_url)!r}, auth={auth!r})"

    def _headers(self, *, require_auth: bool = True) -> dict[str, str]:
        if require_auth and not self._api_key:
            raise AuthenticationError("An API key is required for Data API requests")
        return {"x-api-key": self._api_key} if self._api_key else {}

    def _get(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        require_auth: bool = True,
    ) -> Any:
        payload, _ = request_json(
            self._transport,
            "GET",
            build_url(self._base_url, path),
            headers=self._headers(require_auth=require_auth),
            params=params,
            timeout=self._timeout,
            user_agent=self._user_agent,
        )
        return payload

    def list_chains(self) -> Any:
        """List chains with indexed Data API coverage (`GET /v1/data/chains`)."""
        return self._get("/chains", require_auth=False)

    def freshness(self, chain: str) -> Any:
        """Return indexing freshness metrics for `chain`."""
        return self._get(f"/{_seg(chain)}/status/freshness")

    def get_block(self, chain: str, number: int | str) -> Any:
        """Fetch an indexed block by number."""
        return self._get(f"/{_seg(chain)}/blocks/{_seg(number)}")

    def get_block_by_hash(self, chain: str, block_hash: str) -> Any:
        """Fetch an indexed block by hash."""
        return self._get(f"/{_seg(chain)}/blocks/hash/{_seg(block_hash)}")

    def get_block_transactions(self, chain: str, number: int | str, **params: Any) -> Any:
        """List indexed transactions in a block."""
        return self._get(f"/{_seg(chain)}/blocks/{_seg(number)}/transactions", params=params)

    def get_transaction(self, chain: str, tx_hash: str) -> Any:
        """Fetch a single indexed transaction with logs."""
        return self._get(f"/{_seg(chain)}/transactions/{_seg(tx_hash)}")

    def get_address_transactions(self, chain: str, address: str, **params: Any) -> Any:
        """List indexed transactions involving `address`."""
        return self._get(f"/{_seg(chain)}/addresses/{_seg(address)}/transactions", params=params)

    def get_address_transfers(self, chain: str, address: str, **params: Any) -> Any:
        """List token transfers involving `address`."""
        return self._get(f"/{_seg(chain)}/addresses/{_seg(address)}/transfers", params=params)

    def get_token_transfers(self, chain: str, token: str, **params: Any) -> Any:
        """List transfers for a token contract."""
        return self._get(f"/{_seg(chain)}/tokens/{_seg(token)}/transfers", params=params)

    def get_address_balances(self, chain: str, address: str, **params: Any) -> Any:
        """Fetch indexed token balances for `address`."""
        return self._get(f"/{_seg(chain)}/addresses/{_seg(address)}/balances", params=params)

    def get_token_holders(self, chain: str, token: str, **params: Any) -> Any:
        """List indexed holders for a token contract."""
        return self._get(f"/{_seg(chain)}/tokens/{_seg(token)}/holders", params=params)

    def get_token(self, chain: str, token: str) -> Any:
        """Fetch token metadata for a single token contract."""
        return self._get(f"/{_seg(chain)}/tokens/{_seg(token)}")

    def batch_tokens(self, chain: str, tokens: Sequence[str]) -> Any:
        """Fetch metadata for multiple token contracts (`POST /{chain}/tokens:batch`)."""
        payload, _ = request_json(
            self._transport,
            "POST",
            build_url(self._base_url, f"/{_seg(chain)}/tokens:batch"),
            headers=self._headers(require_auth=True),
            body={"tokens": list(tokens)},
            timeout=self._timeout,
            user_agent=self._user_agent,
        )
        return payload

    def get_nft(self, chain: str, contract: str, token_id: str | int) -> Any:
        """Fetch a single indexed NFT item."""
        return self._get(f"/{_seg(chain)}/nfts/{_seg(contract)}/{_seg(token_id)}")

    def list_nfts(self, chain: str, **params: Any) -> Any:
        """Query indexed NFTs on `chain`."""
        return self._get(f"/{_seg(chain)}/nfts", params=params)

    def get_dex_swaps(self, chain: str, **params: Any) -> Any:
        """Query indexed DEX swap events on `chain`."""
        return self._get(f"/{_seg(chain)}/dex/swaps", params=params)

    def get_dex_prices(self, chain: str, **params: Any) -> Any:
        """Query indexed DEX daily/historical prices on `chain`."""
        return self._get(f"/{_seg(chain)}/dex/prices", params=params)

    def list_stocks(self, chain: str, **params: Any) -> Any:
        """List indexed tokenized stock assets on `chain`."""
        return self._get(f"/{_seg(chain)}/stocks", params=params)

    def get_stock(self, chain: str, token: str) -> Any:
        """Fetch details for a single tokenized stock asset."""
        return self._get(f"/{_seg(chain)}/stocks/{_seg(token)}")

    def get_block_traces(self, chain: str, number: int | str) -> Any:
        """Fetch indexed execution traces for a block."""
        return self._get(f"/{_seg(chain)}/blocks/{_seg(number)}/traces")

    def get_transaction_trace(self, chain: str, tx_hash: str) -> Any:
        """Fetch indexed execution trace for a transaction."""
        return self._get(f"/{_seg(chain)}/transactions/{_seg(tx_hash)}/trace")

    def get_contract_creations(self, chain: str, address: str, **params: Any) -> Any:
        """Query contract creation records for `address`."""
        return self._get(f"/{_seg(chain)}/contracts/{_seg(address)}/creations", params=params)
