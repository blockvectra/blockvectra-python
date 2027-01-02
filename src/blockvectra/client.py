"""Top-level BlockVectra SDK client facade."""

from __future__ import annotations

import os

from ._http import DEFAULT_TIMEOUT, DEFAULT_USER_AGENT, HttpTransport, UrllibTransport
from .console import DEFAULT_CONSOLE_BASE_URL, DEFAULT_TOPUP_BASE_URL, ConsoleClient
from .data import DEFAULT_DATA_API_BASE_URL, DataApiClient
from .hypercore import DEFAULT_HYPERCORE_BASE_URL, HyperCoreClient
from .rpc import DEFAULT_FACTS_URL, DEFAULT_RPC_BASE_URL, RpcClient


class BlockVectra:
    """Unified entry point exposing `.rpc`, `.data`, `.hypercore`, and `.console` clients."""

    def __init__(
        self,
        api_key: str | None = None,
        *,
        rpc_base_url: str = DEFAULT_RPC_BASE_URL,
        data_base_url: str = DEFAULT_DATA_API_BASE_URL,
        hypercore_base_url: str = DEFAULT_HYPERCORE_BASE_URL,
        console_base_url: str = DEFAULT_CONSOLE_BASE_URL,
        topup_base_url: str = DEFAULT_TOPUP_BASE_URL,
        facts_url: str = DEFAULT_FACTS_URL,
        timeout: float = DEFAULT_TIMEOUT,
        user_agent: str = DEFAULT_USER_AGENT,
        transport: HttpTransport | None = None,
    ) -> None:
        resolved_key = api_key if api_key is not None else os.environ.get("BLOCKVECTRA_API_KEY")
        if resolved_key is not None:
            resolved_key = resolved_key.strip() or None
        shared_transport = transport or UrllibTransport()

        self._has_api_key = bool(resolved_key)
        self.rpc = RpcClient(
            api_key=resolved_key,
            base_url=rpc_base_url,
            facts_url=facts_url,
            timeout=timeout,
            user_agent=user_agent,
            transport=shared_transport,
        )
        self.data = DataApiClient(
            api_key=resolved_key,
            base_url=data_base_url,
            timeout=timeout,
            user_agent=user_agent,
            transport=shared_transport,
        )
        self.hypercore = HyperCoreClient(
            api_key=resolved_key,
            base_url=hypercore_base_url,
            timeout=timeout,
            user_agent=user_agent,
            transport=shared_transport,
        )
        self.console = ConsoleClient(
            api_key=resolved_key,
            console_base_url=console_base_url,
            topup_base_url=topup_base_url,
            timeout=timeout,
            user_agent=user_agent,
            transport=shared_transport,
        )

    def __repr__(self) -> str:
        auth = "configured" if self._has_api_key else "keyless"
        return f"BlockVectra(auth={auth!r})"

    def __enter__(self) -> BlockVectra:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None
