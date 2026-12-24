"""Official zero-dependency Python SDK for BlockVectra."""

from .client import BlockVectra
from .console import ConsoleClient, SiweSignupResult, make_eth_account_signer
from .data import DataApiClient
from .errors import (
    AuthenticationError,
    BlockVectraError,
    PaymentRequiredError,
    RateLimitError,
    RpcError,
)
from .integrations import build_agent_tools, make_web3_provider
from .rpc import RpcClient

__version__ = "0.1.0"

__all__ = [
    "AuthenticationError",
    "BlockVectra",
    "BlockVectraError",
    "ConsoleClient",
    "DataApiClient",
    "PaymentRequiredError",
    "RateLimitError",
    "RpcClient",
    "RpcError",
    "SiweSignupResult",
    "__version__",
    "build_agent_tools",
    "make_eth_account_signer",
    "make_web3_provider",
]
