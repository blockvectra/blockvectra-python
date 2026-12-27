"""Optional Web3.py and AI agent framework helpers."""

from __future__ import annotations

import os
from collections.abc import Callable
from typing import Any, Protocol
from urllib.parse import quote

from .data import DataApiClient
from .errors import AuthenticationError
from .rpc import DEFAULT_RPC_BASE_URL, RpcClient


def make_web3_provider(
    chain: str,
    api_key: str | None = None,
    *,
    public: bool = False,
    rpc_base_url: str = DEFAULT_RPC_BASE_URL,
    timeout: float = 30.0,
) -> Any:
    """Build a `web3.HTTPProvider` configured for a BlockVectra chain endpoint."""
    try:
        from web3 import HTTPProvider
    except ImportError as exc:
        raise ImportError(
            'web3 is required for make_web3_provider. Install with: pip install "blockvectra[web3]"'
        ) from exc

    slug = chain.strip()
    if not slug or slug in (".", ".."):
        raise ValueError("chain must not be empty or a dot traversal segment")
    resolved_key = api_key if api_key is not None else os.environ.get("BLOCKVECTRA_API_KEY")
    if resolved_key is not None:
        resolved_key = resolved_key.strip() or None

    base = rpc_base_url.rstrip("/")
    encoded_chain = quote(slug, safe="")
    if public:
        endpoint = f"{base}/{encoded_chain}/public"
        request_kwargs: dict[str, Any] = {"timeout": timeout}
    else:
        if not resolved_key:
            raise AuthenticationError(
                "An API key is required when public=False (pass api_key or set BLOCKVECTRA_API_KEY)"
            )
        endpoint = f"{base}/{encoded_chain}"
        request_kwargs = {
            "timeout": timeout,
            "headers": {"x-api-key": resolved_key},
        }
    return HTTPProvider(endpoint, request_kwargs=request_kwargs)


class _AgentClient(Protocol):
    """Public subclients used by the tools, which a proxy may switch between calls."""

    @property
    def rpc(self) -> RpcClient: ...

    @property
    def data(self) -> DataApiClient: ...


def build_agent_tools(client: _AgentClient) -> list[Callable[..., Any]]:
    """Return typed agent tools that resolve the current subclient on each call."""

    def get_supported_chains(limit: int = 20) -> list[dict[str, Any]]:
        """Return supported blockchain networks from BlockVectra's live public catalog."""
        chains = client.rpc.list_chains()
        return chains[: max(0, limit)]

    def get_latest_block_number(chain: str = "eth_mainnet") -> int:
        """Return the latest block number on the specified chain."""
        return client.rpc.block_number(chain)

    def read_contract_call(
        chain: str,
        to: str,
        data: str,
        block: str = "latest",
    ) -> str:
        """Execute a read-only eth_call against a contract on the specified chain."""
        return client.rpc.eth_call(chain, {"to": to, "data": data}, block=block)

    def get_public_pricing_and_facts() -> dict[str, Any]:
        """Fetch machine-verifiable BlockVectra pricing, limits, and chain coverage facts."""
        return client.rpc.facts()

    def get_address_token_balances(chain: str, address: str, limit: int = 20) -> Any:
        """Query indexed token balances for an address via the BlockVectra Data API."""
        return client.data.get_address_balances(chain, address, limit=limit)

    def get_address_token_transfers(chain: str, address: str, limit: int = 20) -> Any:
        """Query indexed token transfers for an address via the BlockVectra Data API."""
        return client.data.get_address_transfers(chain, address, limit=limit)

    return [
        get_supported_chains,
        get_latest_block_number,
        read_contract_call,
        get_public_pricing_and_facts,
        get_address_token_balances,
        get_address_token_transfers,
    ]
