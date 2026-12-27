"""Console, SIWE onboarding, billing balance, and on-chain top-up client."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from ._http import (
    DEFAULT_TIMEOUT,
    DEFAULT_USER_AGENT,
    HttpTransport,
    UrllibTransport,
    _redact,
    _request_secrets,
    build_url,
    request_json,
    sanitize_url,
)
from .errors import AuthenticationError, BlockVectraError

DEFAULT_CONSOLE_BASE_URL = "https://console-api.blockvectra.com/v1"
DEFAULT_TOPUP_BASE_URL = "https://api.blockvectra.com"
_SENSITIVE_KEYS = frozenset({"token", "api_key", "secret", "session_token"})


def _redact_mapping(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            k: ("***" if k.lower() in _SENSITIVE_KEYS else _redact_mapping(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact_mapping(item) for item in value]
    return value


class RedactedDict(dict[str, Any]):
    """Dictionary whose `__repr__` and `__str__` redact secret credential fields."""

    def __repr__(self) -> str:
        return repr(_redact_mapping(dict(self)))

    def __str__(self) -> str:
        return self.__repr__()


@dataclass(frozen=True)
class SiweSignupResult:
    """Result returned by `siwe_signup_and_create_key` with redacted repr."""

    api_key: str
    key: dict[str, Any]
    session_token: str
    account_created: bool

    def __repr__(self) -> str:
        key_id = self.key.get("key_id") if isinstance(self.key, dict) else None
        return (
            f"SiweSignupResult(key_id={key_id!r}, "
            f"account_created={self.account_created!r}, api_key='***', session_token='***')"
        )


def make_eth_account_signer(private_key: str) -> Callable[[str], str]:
    """Create an EIP-191 SIWE message signer backed by optional `eth-account`."""
    try:
        from eth_account import Account
        from eth_account.messages import encode_defunct
    except ImportError as exc:
        raise ImportError(
            "eth-account is required for make_eth_account_signer. "
            'Install with: pip install "blockvectra[siwe]"'
        ) from exc

    def _sign(message: str) -> str:
        signed = Account.sign_message(encode_defunct(text=message), private_key=private_key)
        raw_sig = signed.signature.hex()
        return raw_sig if raw_sig.startswith("0x") else f"0x{raw_sig}"

    return _sign


class ConsoleClient:
    """Client for BlockVectra Console API (`/v1/*`) and Top-up API (`/v1/topup/*`)."""

    def __init__(
        self,
        *,
        api_key: str | None = None,
        console_base_url: str = DEFAULT_CONSOLE_BASE_URL,
        topup_base_url: str = DEFAULT_TOPUP_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT,
        user_agent: str = DEFAULT_USER_AGENT,
        transport: HttpTransport | None = None,
    ) -> None:
        self._api_key = api_key
        self._console_base_url = console_base_url.rstrip("/")
        self._topup_base_url = topup_base_url.rstrip("/")
        self._timeout = timeout
        self._user_agent = user_agent
        self._transport = transport or UrllibTransport()

    def __repr__(self) -> str:
        return (
            f"ConsoleClient(console_base_url={sanitize_url(self._console_base_url)!r}, "
            f"topup_base_url={sanitize_url(self._topup_base_url)!r})"
        )

    @staticmethod
    def _bearer(session_token: str) -> dict[str, str]:
        cleaned = session_token.strip()
        if not cleaned:
            raise AuthenticationError("Session token must not be empty")
        return {"Authorization": f"Bearer {cleaned}"}

    def _api_key_headers(self, api_key: str | None = None) -> dict[str, str]:
        resolved = api_key if api_key is not None else self._api_key
        cleaned = resolved.strip() if resolved else ""
        if not cleaned:
            raise AuthenticationError("An API key is required for top-up account endpoints")
        return {"x-api-key": cleaned}

    def plans(self) -> dict[str, Any]:
        """Fetch public pricing, CU weights, and rate limits (`GET /v1/plans`)."""
        payload, _ = request_json(
            self._transport,
            "GET",
            build_url(self._console_base_url, "/plans"),
            timeout=self._timeout,
            user_agent=self._user_agent,
        )
        if not isinstance(payload, dict):
            raise BlockVectraError("Unexpected response shape from GET /v1/plans", data=payload)
        return payload

    def topup_status(self) -> dict[str, Any]:
        """Fetch live on-chain top-up availability and networks (`GET /v1/topup/status`)."""
        payload, _ = request_json(
            self._transport,
            "GET",
            build_url(self._topup_base_url, "/v1/topup/status"),
            timeout=self._timeout,
            user_agent=self._user_agent,
        )
        if not isinstance(payload, dict):
            raise BlockVectraError(
                "Unexpected response shape from GET /v1/topup/status",
                data=payload,
            )
        return payload

    def siwe_challenge(self, address: str, *, purpose: str = "login") -> dict[str, Any]:
        """Request an EIP-4361 challenge message and single-use nonce."""
        payload, _ = request_json(
            self._transport,
            "POST",
            build_url(self._console_base_url, "/auth/siwe/challenge"),
            body={"address": address, "purpose": purpose},
            timeout=self._timeout,
            user_agent=self._user_agent,
        )
        if not isinstance(payload, dict) or not isinstance(payload.get("message"), str):
            raise BlockVectraError("Unexpected response shape from POST /auth/siwe/challenge")
        return payload

    def siwe_login(
        self,
        message: str,
        signature: str,
        *,
        ref: str | None = None,
    ) -> RedactedDict:
        """Exchange a signed SIWE message for a session (`POST /auth/siwe/login`)."""
        body: dict[str, Any] = {"message": message, "signature": signature}
        if ref is not None:
            body["ref"] = ref
        payload, _ = request_json(
            self._transport,
            "POST",
            build_url(self._console_base_url, "/auth/siwe/login"),
            body=body,
            extra_secrets=(signature,),
            timeout=self._timeout,
            user_agent=self._user_agent,
        )
        session = payload.get("session") if isinstance(payload, dict) else None
        if not isinstance(session, dict) or not isinstance(session.get("token"), str):
            raise BlockVectraError("Unexpected response shape from POST /auth/siwe/login")
        return RedactedDict(payload)

    def create_key(
        self,
        session_token: str,
        label: str,
        *,
        cu_cap: int | None = None,
        expires_in_secs: int | None = None,
    ) -> RedactedDict:
        """Create a new API key using a bearer session token (`POST /v1/keys`)."""
        body: dict[str, Any] = {"label": label}
        if cu_cap is not None:
            body["cu_cap"] = cu_cap
        if expires_in_secs is not None:
            body["expires_in_secs"] = expires_in_secs
        payload, _ = request_json(
            self._transport,
            "POST",
            build_url(self._console_base_url, "/keys"),
            headers=self._bearer(session_token),
            body=body,
            timeout=self._timeout,
            user_agent=self._user_agent,
        )
        if not isinstance(payload, dict) or not isinstance(payload.get("api_key"), str):
            raise BlockVectraError("Unexpected response shape from POST /v1/keys")
        return RedactedDict(payload)

    def list_keys(self, session_token: str) -> list[dict[str, Any]]:
        """List API keys for the authenticated account (`GET /v1/keys`)."""
        headers = self._bearer(session_token)
        payload, _ = request_json(
            self._transport,
            "GET",
            build_url(self._console_base_url, "/keys"),
            headers=headers,
            timeout=self._timeout,
            user_agent=self._user_agent,
        )
        if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
            raise BlockVectraError(
                "Unexpected response shape from GET /v1/keys",
                data=_redact(payload, _request_secrets(headers)),
            )
        return payload["items"]

    def balance(self, session_token: str) -> dict[str, Any]:
        """Fetch current account balance and plan limits (`GET /v1/balance`)."""
        headers = self._bearer(session_token)
        payload, _ = request_json(
            self._transport,
            "GET",
            build_url(self._console_base_url, "/balance"),
            headers=headers,
            timeout=self._timeout,
            user_agent=self._user_agent,
        )
        if not isinstance(payload, dict):
            raise BlockVectraError(
                "Unexpected response shape from GET /v1/balance",
                data=_redact(payload, _request_secrets(headers)),
            )
        return payload

    def deposit_address(self, *, api_key: str | None = None) -> dict[str, Any]:
        """Fetch the account's on-chain top-up deposit address (`GET /v1/topup/deposit-address`)."""
        headers = self._api_key_headers(api_key)
        payload, _ = request_json(
            self._transport,
            "GET",
            build_url(self._topup_base_url, "/v1/topup/deposit-address"),
            headers=headers,
            timeout=self._timeout,
            user_agent=self._user_agent,
        )
        if not isinstance(payload, dict):
            raise BlockVectraError(
                "Unexpected response shape from GET /v1/topup/deposit-address",
                data=_redact(payload, _request_secrets(headers)),
            )
        return payload

    def deposits(
        self,
        *,
        api_key: str | None = None,
        limit: int | None = None,
        before: str | None = None,
        tx_hash: str | None = None,
    ) -> Any:
        """List on-chain top-up deposits (`GET /v1/topup/deposits`)."""
        payload, _ = request_json(
            self._transport,
            "GET",
            build_url(self._topup_base_url, "/v1/topup/deposits"),
            headers=self._api_key_headers(api_key),
            params={"limit": limit, "before": before, "tx_hash": tx_hash},
            timeout=self._timeout,
            user_agent=self._user_agent,
        )
        return payload

    def siwe_signup_and_create_key(
        self,
        address: str,
        signer: Callable[[str], str],
        *,
        label: str = "python-sdk",
        ref: str | None = None,
        cu_cap: int | None = None,
        expires_in_secs: int | None = None,
    ) -> SiweSignupResult:
        """Complete SIWE challenge, login, and API key creation in one call."""
        challenge = self.siwe_challenge(address, purpose="login")
        message = challenge["message"]
        signature = signer(message)
        session_resp = self.siwe_login(message, signature, ref=ref)
        session_token = session_resp["session"]["token"]
        key_resp = self.create_key(
            session_token,
            label,
            cu_cap=cu_cap,
            expires_in_secs=expires_in_secs,
        )
        return SiweSignupResult(
            api_key=key_resp["api_key"],
            key=key_resp.get("key", {}),
            session_token=session_token,
            account_created=bool(session_resp.get("account_created", False)),
        )
