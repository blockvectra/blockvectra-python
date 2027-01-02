"""HyperCore historical replay, Info API, bulk export, and exact Decimal candle builder.

Zero external dependencies. Mirrors the BlockVectra gateway contract:
- GET  /v1/data/hypercore_mainnet/freshness
- POST /v1/hypercore/info
- GET  /v1/hypercore/replay   (JSON or NDJSON, cursor-paginated, same fill schema as WSS /stream)
- POST /v1/hypercore/jobs     (Cloudflare R2 $0-egress Parquet bulk export)
- GET  /v1/hypercore/jobs/{job_id}
"""

from __future__ import annotations

import json
import math
import re
import time
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, localcontext
from typing import Any
from urllib.parse import quote

from ._http import (
    DEFAULT_TIMEOUT,
    DEFAULT_USER_AGENT,
    HttpTransport,
    UrllibTransport,
    _redact,
    _request_raw_with_status,
    build_url,
    request_json,
    sanitize_url,
)
from .errors import AuthenticationError, BlockVectraError

DEFAULT_HYPERCORE_BASE_URL = "https://api.blockvectra.com"

REPLAY_STREAMS = ("fills", "misc_events")
BULK_DATASETS: dict[str, str] = {
    "fills": "node_fills_by_block",
    "misc_events": "misc_events_by_block",
}
# `fail_on_gap` passes only a proven-complete window, as in the TypeScript SDK and MCP bridge.
FAIL_ON_GAP_COVERAGE_STATUS = "complete"
MAX_BULK_WINDOW_MS = 90 * 86_400_000

_ETH_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_REPLAY_COIN_RE = re.compile(r"^[A-Za-z0-9_\-/@]{1,32}$")
_BULK_COIN_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_NON_NEG_INT_RE = re.compile(r"^[0-9]+$")
_HEADER_TOKEN_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")


@dataclass(frozen=True)
class HyperCoreResponseHeaders:
    """Integrity, pagination, and billing headers returned by HyperCore endpoints."""

    as_of_height: str | None = None
    coverage_status: str | None = None
    unresolved_gap_count: int | None = None
    replay_tier: str | None = None
    next_cursor: str | None = None
    cache_policy: str | None = None
    cu_charged: int | None = None


@dataclass(frozen=True)
class ReplayPage:
    """One page of HyperCore replay events with parsed integrity headers."""

    events: tuple[dict[str, Any], ...]
    headers: HyperCoreResponseHeaders
    next_cursor: str | None = None


@dataclass(frozen=True)
class ReplayCandle:
    """Exact-precision OHLCV + buy/sell volume + cumulative volume delta candle."""

    bucket_ms: int
    open: Decimal
    high: Decimal
    low: Decimal
    close: Decimal
    volume: Decimal
    buy_volume: Decimal
    sell_volume: Decimal
    cvd: Decimal
    fills_count: int


def _clean_header(headers: Mapping[str, str], name: str) -> str | None:
    raw = headers.get(name)
    if raw is None:
        return None
    trimmed = raw.strip()
    return trimmed if trimmed else None


def _parse_non_neg_int_header(
    headers: Mapping[str, str],
    name: str,
    secrets: Sequence[str] = (),
) -> int | None:
    if name not in headers:
        return None
    raw = headers[name].strip()
    if not _NON_NEG_INT_RE.fullmatch(raw):
        safe_raw = _redact(raw, tuple(secrets)) if secrets else raw
        raise BlockVectraError(f"Malformed integer header {name}: {safe_raw!r}")
    return int(raw)


def _parse_non_empty_header(
    headers: Mapping[str, str],
    name: str,
    secrets: Sequence[str] = (),
) -> str | None:
    if name not in headers:
        return None
    raw = headers[name].strip()
    if not raw:
        raise BlockVectraError(f"Empty {name} header")
    return raw


def parse_hypercore_headers(
    headers: Mapping[str, str],
    *,
    secrets: Sequence[str] = (),
) -> HyperCoreResponseHeaders:
    """Parse HyperCore integrity and pagination response headers fail-closed."""
    lowered = {k.lower(): v for k, v in headers.items()}

    as_of_height_int = _parse_non_neg_int_header(
        lowered, "x-hypercore-as-of-height", secrets=secrets
    )
    as_of_height = str(as_of_height_int) if as_of_height_int is not None else None

    coverage_status: str | None = None
    if "x-hypercore-coverage-status" in lowered:
        raw_cov = lowered["x-hypercore-coverage-status"].strip()
        if not _HEADER_TOKEN_RE.fullmatch(raw_cov):
            safe_cov = _redact(raw_cov, tuple(secrets)) if secrets else raw_cov
            raise BlockVectraError(f"Invalid x-hypercore-coverage-status header: {safe_cov!r}")
        coverage_status = raw_cov.lower()

    replay_tier: str | None = None
    if "x-hypercore-replay-tier" in lowered:
        raw_tier = lowered["x-hypercore-replay-tier"].strip()
        if not _HEADER_TOKEN_RE.fullmatch(raw_tier):
            safe_tier = _redact(raw_tier, tuple(secrets)) if secrets else raw_tier
            raise BlockVectraError(f"Invalid x-hypercore-replay-tier header: {safe_tier!r}")
        replay_tier = raw_tier

    replay_cursor = _parse_non_empty_header(lowered, "x-replay-next-cursor", secrets=secrets)
    generic_cursor = _parse_non_empty_header(lowered, "x-next-cursor", secrets=secrets)
    if replay_cursor is not None and generic_cursor is not None and replay_cursor != generic_cursor:
        raise BlockVectraError("Conflicting x-replay-next-cursor and x-next-cursor headers")
    next_cursor = replay_cursor or generic_cursor

    return HyperCoreResponseHeaders(
        as_of_height=as_of_height,
        coverage_status=coverage_status,
        unresolved_gap_count=_parse_non_neg_int_header(
            lowered, "x-hypercore-unresolved-gap-count", secrets=secrets
        ),
        replay_tier=replay_tier,
        next_cursor=next_cursor,
        cache_policy=_clean_header(lowered, "x-cache-policy"),
        cu_charged=_parse_non_neg_int_header(lowered, "x-bv-cu-charged", secrets=secrets),
    )


def _validate_wallet(wallet: str, *, field_name: str = "wallet") -> str:
    cleaned = wallet.strip()
    if not _ETH_ADDRESS_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid {field_name}: expected 0x-prefixed 40-hex EVM address")
    return cleaned


def _validate_replay_coin(coin: str) -> str:
    cleaned = coin.strip()
    if not _REPLAY_COIN_RE.fullmatch(cleaned):
        raise ValueError("Invalid coin filter: expected 1..32 chars matching [A-Za-z0-9_-/@]")
    return cleaned


def _validate_bulk_coin(coin: str) -> str:
    cleaned = coin.strip()
    if not cleaned or len(cleaned.encode("utf-8")) > 128 or _BULK_COIN_CONTROL_RE.search(cleaned):
        raise ValueError("Invalid bulk coin filter: must be 1..128 UTF-8 printable bytes")
    return cleaned


def _validate_non_neg_int(value: int, field_name: str) -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f"{field_name} must be a non-negative integer")
    return value


def _validate_path_segment(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned or cleaned in (".", "..") or "/" in cleaned or "\\" in cleaned:
        raise ValueError(f"Invalid {field_name}: must be a single non-empty path segment")
    return quote(cleaned, safe="")


def _parse_replay_body(raw_body: bytes) -> tuple[tuple[dict[str, Any], ...], str | None]:
    """Decode JSON (array, envelope, or single-line NDJSON object) or multi-line NDJSON."""
    if not raw_body.strip():
        return (), None
    try:
        text = raw_body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BlockVectraError("Replay response is not valid UTF-8") from exc

    stripped = text.strip()
    try:
        parsed = json.loads(stripped, parse_float=Decimal)
    except json.JSONDecodeError:
        events: list[dict[str, Any]] = []
        for idx, line in enumerate(stripped.splitlines(), start=1):
            row = line.strip()
            if not row:
                continue
            try:
                item = json.loads(row, parse_float=Decimal)
            except json.JSONDecodeError as exc:
                raise BlockVectraError(f"Malformed NDJSON replay line {idx}") from exc
            if not isinstance(item, dict):
                raise BlockVectraError(f"NDJSON replay line {idx} must be a JSON object") from None
            events.append(item)
        return tuple(events), None

    if isinstance(parsed, list):
        if not all(isinstance(item, dict) for item in parsed):
            raise BlockVectraError("Replay JSON array elements must be objects")
        return tuple(parsed), None

    if isinstance(parsed, dict):
        body_cursor_raw = parsed.get("next_cursor") or parsed.get("nextCursor")
        body_cursor = (
            body_cursor_raw.strip()
            if isinstance(body_cursor_raw, str) and body_cursor_raw.strip()
            else None
        )
        for key in ("events", "items", "fills", "data"):
            if key in parsed:
                items = parsed[key]
                if not isinstance(items, list) or not all(isinstance(x, dict) for x in items):
                    raise BlockVectraError(
                        f"Replay envelope field {key!r} must be a list of objects"
                    )
                return tuple(items), body_cursor
        # Single-line NDJSON fill/event object (not an envelope).
        if any(k in parsed for k in ("time", "time_ms", "timeMs", "block_time_ms")):
            return (parsed,), body_cursor
        raise BlockVectraError("Replay JSON object missing events/items/fills/data list")

    raise BlockVectraError("Unexpected JSON type in replay response")


def _extract_event_time_ms(event: Mapping[str, Any]) -> int:
    for key in ("time", "time_ms", "timeMs", "block_time_ms"):
        if key in event:
            val = event[key]
            if type(val) is int and val >= 0:
                return val
            raise ValueError(f"Invalid event timestamp field {key!r}: expected non-negative int")
    raise ValueError(
        "Replay event missing timestamp field ('time', 'time_ms', 'timeMs', or 'block_time_ms')"
    )


def _parse_decimal(raw: Any, field_name: str) -> Decimal:
    if isinstance(raw, bool) or raw is None:
        raise ValueError(f"Invalid {field_name}: {raw!r}")
    if isinstance(raw, Decimal):
        dec = raw
    else:
        try:
            dec = Decimal(str(raw))
        except InvalidOperation as exc:
            raise ValueError(f"Invalid decimal {field_name}: {raw!r}") from exc
    if not dec.is_finite():
        raise ValueError(f"Non-finite decimal {field_name}: {raw!r}")
    return dec


def build_replay_candles(
    fills: Iterable[Mapping[str, Any]],
    *,
    interval_sec: int = 60,
    dedup_sides: bool = True,
) -> list[ReplayCandle]:
    """Aggregate single-coin tick-level HyperCore fills into exact Decimal OHLCV + CVD candles.

    - Uses high-precision fixed-point `Decimal` arithmetic (never `float`).
    - Fails closed on mixed coins, missing/non-positive price/size, bad timestamps, or unknown side.
    - When `dedup_sides=True` (default), filters out passive maker duplicates (`crossed=False`)
      when full-market fills include both sides of the same trade so volume/CVD are not distorted.
    """
    if type(interval_sec) is not int or interval_sec <= 0:
        raise ValueError("interval_sec must be a positive integer")
    interval_ms = interval_sec * 1000
    raw_fills = list(fills)
    if not raw_fills:
        return []

    coins_seen = {
        str(fill["coin"]).strip()
        for fill in raw_fills
        if "coin" in fill and fill["coin"] is not None
    }
    if len(coins_seen) > 1:
        raise ValueError(
            "Cannot aggregate fills from multiple coins into one candle series: "
            f"{sorted(coins_seen)}"
        )

    if dedup_sides:
        taker_tids = {
            fill["tid"]
            for fill in raw_fills
            if fill.get("crossed") is True and "tid" in fill and fill["tid"] is not None
        }
        if taker_tids:
            raw_fills = [
                fill
                for fill in raw_fills
                if not (fill.get("crossed") is False and fill.get("tid") in taker_tids)
            ]

    ordered = sorted(raw_fills, key=_extract_event_time_ms)
    if not ordered:
        return []

    candles: list[ReplayCandle] = []
    with localcontext() as ctx:
        ctx.prec = 64
        cumulative_cvd = Decimal("0")
        current_bucket: int | None = None
        c_open = c_high = c_low = c_close = Decimal("0")
        c_vol = c_buy = c_sell = Decimal("0")
        c_count = 0

        def flush() -> None:
            assert current_bucket is not None
            candles.append(
                ReplayCandle(
                    bucket_ms=current_bucket,
                    open=c_open,
                    high=c_high,
                    low=c_low,
                    close=c_close,
                    volume=c_vol,
                    buy_volume=c_buy,
                    sell_volume=c_sell,
                    cvd=cumulative_cvd,
                    fills_count=c_count,
                )
            )

        for fill in ordered:
            ts_ms = _extract_event_time_ms(fill)
            raw_px = fill.get("px") if "px" in fill else fill.get("price")
            raw_sz = fill.get("sz") if "sz" in fill else fill.get("size")
            px = _parse_decimal(raw_px, "price")
            sz = _parse_decimal(raw_sz, "size")
            if px <= 0 or sz <= 0:
                raise ValueError("Fill price and size must be strictly positive")

            side = str(fill.get("side", "")).strip().upper()
            if side in ("B", "BUY"):
                is_buy = True
            elif side in ("A", "S", "SELL"):
                is_buy = False
            else:
                raise ValueError(f"Unknown fill side: {fill.get('side')!r}")

            bucket = (ts_ms // interval_ms) * interval_ms
            if current_bucket is None:
                current_bucket = bucket
                c_open = c_high = c_low = c_close = px
                c_vol = c_buy = c_sell = Decimal("0")
                c_count = 0
            elif bucket != current_bucket:
                flush()
                current_bucket = bucket
                c_open = c_high = c_low = c_close = px
                c_vol = c_buy = c_sell = Decimal("0")
                c_count = 0
            else:
                if px > c_high:
                    c_high = px
                if px < c_low:
                    c_low = px
                c_close = px

            c_vol += sz
            if is_buy:
                c_buy += sz
                cumulative_cvd += sz
            else:
                c_sell += sz
                cumulative_cvd -= sz
            c_count += 1

        if current_bucket is not None:
            flush()
    return candles


class HyperCoreClient:
    """Client for BlockVectra HyperCore Info, Replay, Freshness, and R2 Bulk Export APIs."""

    def __init__(
        self,
        *,
        api_key: str | None = None,
        base_url: str = DEFAULT_HYPERCORE_BASE_URL,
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
        auth = "configured" if self._api_key else "keyless"
        return f"HyperCoreClient(base_url={sanitize_url(self._base_url)!r}, auth={auth!r})"

    def _headers(self, *, require_auth: bool = False) -> dict[str, str]:
        if require_auth and not self._api_key:
            raise AuthenticationError("An API key is required for this HyperCore endpoint")
        return {"x-api-key": self._api_key} if self._api_key else {}

    def _own_secrets(self) -> tuple[str, ...]:
        return (self._api_key,) if self._api_key else ()

    def _json_with_headers(
        self,
        method: str,
        path: str,
        *,
        body: Any = None,
        require_auth: bool = False,
    ) -> tuple[Any, HyperCoreResponseHeaders]:
        raw_body, raw_headers, status_code, secrets = _request_raw_with_status(
            self._transport,
            method,
            build_url(self._base_url, path),
            headers=self._headers(require_auth=require_auth),
            body=body,
            timeout=self._timeout,
            user_agent=self._user_agent,
        )
        try:
            payload = json.loads(raw_body.decode("utf-8")) if raw_body else None
        except (UnicodeDecodeError, json.JSONDecodeError):
            request_id = _redact(raw_headers.get("x-bv-request-id"), secrets)
            raise BlockVectraError(
                "Invalid JSON response from server",
                status_code=status_code,
                request_id=request_id,
            ) from None
        return payload, parse_hypercore_headers(raw_headers, secrets=secrets)

    def freshness(self) -> tuple[dict[str, Any], HyperCoreResponseHeaders]:
        """Fetch live HyperCore archive freshness and coverage status (public)."""
        payload, hc_headers = self._json_with_headers(
            "GET",
            "/v1/data/hypercore_mainnet/freshness",
            require_auth=False,
        )
        if not isinstance(payload, dict):
            raise BlockVectraError("Expected JSON object from HyperCore freshness endpoint")
        return payload, hc_headers

    def info(
        self,
        payload: dict[str, Any],
        *,
        require_auth: bool = False,
    ) -> tuple[Any, HyperCoreResponseHeaders]:
        """Call `POST /v1/hypercore/info` with a Hyperliquid Info request body."""
        if not isinstance(payload, dict) or not payload.get("type"):
            raise ValueError("HyperCore info payload must be a dict with a non-empty 'type'")
        return self._json_with_headers(
            "POST",
            "/v1/hypercore/info",
            body=payload,
            require_auth=require_auth,
        )

    def all_mids(self) -> Any:
        """Fetch current mid prices for all HyperCore assets (`type: allMids`)."""
        data, _ = self.info({"type": "allMids"}, require_auth=False)
        return data

    def user_state(self, wallet: str) -> Any:
        """Fetch margin, collateral, and perp positions for `wallet` (Paid API key required)."""
        data, _ = self.info(
            {"type": "clearinghouseState", "user": _validate_wallet(wallet)},
            require_auth=True,
        )
        return data

    def user_fills_by_time(
        self,
        wallet: str,
        start_time_ms: int,
        *,
        end_time_ms: int | None = None,
    ) -> Any:
        """Fetch fills for `wallet` starting at `start_time_ms` (Paid API key required)."""
        start = _validate_non_neg_int(start_time_ms, "start_time_ms")
        body: dict[str, Any] = {
            "type": "userFillsByTime",
            "user": _validate_wallet(wallet),
            "startTime": start,
        }
        if end_time_ms is not None:
            end = _validate_non_neg_int(end_time_ms, "end_time_ms")
            if end < start:
                raise ValueError("end_time_ms must be >= start_time_ms")
            body["endTime"] = end
        data, _ = self.info(body, require_auth=True)
        return data

    def _replay_page_with_secrets(
        self,
        *,
        stream: str = "fills",
        from_time_ms: int | None = None,
        to_time_ms: int | None = None,
        cursor: str | None = None,
        coin: str | None = None,
        wallet: str | None = None,
        fail_on_gap: bool = False,
    ) -> tuple[ReplayPage, tuple[str, ...]]:
        if stream not in REPLAY_STREAMS:
            raise ValueError(
                f"Unsupported HyperCore replay stream {stream!r}; expected {REPLAY_STREAMS}"
            )
        params: dict[str, Any] = {"stream": stream}
        cleaned_cursor = cursor.strip() if isinstance(cursor, str) and cursor.strip() else None
        if cleaned_cursor is not None:
            params["cursor"] = cleaned_cursor
        elif from_time_ms is None:
            raise ValueError("replay_page requires either 'cursor' or 'from_time_ms'")

        if from_time_ms is not None:
            start = _validate_non_neg_int(from_time_ms, "from_time_ms")
            params["from_time"] = start
            if to_time_ms is not None:
                end = _validate_non_neg_int(to_time_ms, "to_time_ms")
                if end < start:
                    raise ValueError("to_time_ms must be >= from_time_ms")
                params["to_time"] = end
        elif to_time_ms is not None:
            params["to_time"] = _validate_non_neg_int(to_time_ms, "to_time_ms")

        if coin is not None:
            params["coin"] = _validate_replay_coin(coin)
        if wallet is not None:
            params["wallet"] = _validate_wallet(wallet)

        raw_body, raw_headers, _, secrets = _request_raw_with_status(
            self._transport,
            "GET",
            build_url(self._base_url, "/v1/hypercore/replay"),
            headers=self._headers(require_auth=False),
            params=params,
            accept="application/x-ndjson, application/json",
            timeout=self._timeout,
            user_agent=self._user_agent,
        )
        hc_headers = parse_hypercore_headers(raw_headers, secrets=secrets)
        if fail_on_gap:
            if hc_headers.coverage_status != FAIL_ON_GAP_COVERAGE_STATUS:
                raise BlockVectraError(
                    "HyperCore replay requires complete coverage status, "
                    f"got {hc_headers.coverage_status!r}"
                )
            if hc_headers.unresolved_gap_count != 0:
                raise BlockVectraError(
                    "HyperCore replay reported "
                    f"unresolved_gap_count={hc_headers.unresolved_gap_count!r}"
                )

        events, body_cursor = _parse_replay_body(raw_body)
        next_cursor = hc_headers.next_cursor or body_cursor
        return ReplayPage(events=events, headers=hc_headers, next_cursor=next_cursor), secrets

    def replay_page(
        self,
        *,
        stream: str = "fills",
        from_time_ms: int | None = None,
        to_time_ms: int | None = None,
        cursor: str | None = None,
        coin: str | None = None,
        wallet: str | None = None,
        fail_on_gap: bool = False,
    ) -> ReplayPage:
        """Fetch one page from `GET /v1/hypercore/replay` with fail-closed header validation.

        `fail_on_gap=True` accepts a page only when `coverage_status == "complete"` and
        `unresolved_gap_count == 0`.
        """
        page, _ = self._replay_page_with_secrets(
            stream=stream,
            from_time_ms=from_time_ms,
            to_time_ms=to_time_ms,
            cursor=cursor,
            coin=coin,
            wallet=wallet,
            fail_on_gap=fail_on_gap,
        )
        return page

    def iter_replay(
        self,
        *,
        stream: str = "fills",
        from_time_ms: int | None = None,
        to_time_ms: int | None = None,
        cursor: str | None = None,
        coin: str | None = None,
        wallet: str | None = None,
        speed: float | None = None,
        max_pages: int = 1000,
        fail_on_gap: bool = False,
        sleep_fn: Callable[[float], Any] = time.sleep,
    ) -> Iterator[dict[str, Any]]:
        """Stream HyperCore replay events across cursor pages with optional client virtual clock.

        - Preserves `from_time_ms`, `to_time_ms`, `coin`, and `wallet` on every cursor page.
        - `speed=None` or `speed=0` replays at full speed (MAX); `speed > 0` paces events locally
          via `sleep_fn` (`delta_ms / 1000.0 / speed`) with zero server-side sleeping.
        - Fails closed on cursor loops and `max_pages` exhaustion (never silently truncates).
        - `fail_on_gap=True` accepts a page only when `coverage_status == "complete"` and
          `unresolved_gap_count == 0`.
        - Treats `404 no_data` on continuation pages as a clean end-of-stream.
        """
        if type(max_pages) is not int or max_pages <= 0:
            raise ValueError("max_pages must be a positive integer")
        if speed is not None:
            if isinstance(speed, bool) or not isinstance(speed, (int, float)):
                raise ValueError("speed must be a non-negative finite number or None")
            if not math.isfinite(speed) or speed < 0:
                raise ValueError("speed must be a non-negative finite number or None")

        pacing_speed = float(speed) if speed is not None and speed > 0 else None
        cleaned_initial_cursor = (
            cursor.strip() if isinstance(cursor, str) and cursor.strip() else None
        )
        next_cursor = cleaned_initial_cursor
        seen_cursors: set[str] = set()
        if cleaned_initial_cursor is not None:
            seen_cursors.add(cleaned_initial_cursor)

        high_water_ts_ms: int | None = None
        for page_idx in range(max_pages):
            try:
                page, active_secrets = self._replay_page_with_secrets(
                    stream=stream,
                    from_time_ms=from_time_ms,
                    to_time_ms=to_time_ms,
                    cursor=next_cursor,
                    coin=coin,
                    wallet=wallet,
                    fail_on_gap=fail_on_gap,
                )
            except BlockVectraError as exc:
                is_continuation = page_idx > 0 or cleaned_initial_cursor is not None
                if is_continuation and exc.status_code == 404 and exc.code == "no_data":
                    return
                raise

            for event in page.events:
                if pacing_speed is not None:
                    ts_ms = _extract_event_time_ms(event)
                    if high_water_ts_ms is not None and ts_ms > high_water_ts_ms:
                        sleep_fn((ts_ms - high_water_ts_ms) / 1000.0 / pacing_speed)
                    if high_water_ts_ms is None or ts_ms > high_water_ts_ms:
                        high_water_ts_ms = ts_ms
                yield event

            if not page.next_cursor:
                return
            if page.next_cursor in seen_cursors:
                safe_cursor = _redact(page.next_cursor, active_secrets)
                raise BlockVectraError(f"Replay cursor loop detected: {safe_cursor!r}")
            seen_cursors.add(page.next_cursor)
            next_cursor = page.next_cursor

        raise BlockVectraError(
            f"Replay exceeded max_pages={max_pages} with additional pages remaining"
        )

    def create_bulk_job(
        self,
        *,
        stream: str = "fills",
        start_time_ms: int,
        end_time_ms: int,
        coin: str | None = None,
        wallet: str | None = None,
        fmt: str = "parquet",
    ) -> dict[str, Any]:
        """Queue a Cloudflare R2 $0-egress bulk export job (`POST /v1/hypercore/jobs`)."""
        if stream not in BULK_DATASETS:
            raise ValueError(f"Unsupported bulk stream {stream!r}; expected {tuple(BULK_DATASETS)}")
        if fmt != "parquet":
            raise ValueError("Unsupported bulk export format; only 'parquet' is supported")
        start = _validate_non_neg_int(start_time_ms, "start_time_ms")
        end = _validate_non_neg_int(end_time_ms, "end_time_ms")
        if end <= start:
            raise ValueError("end_time_ms must be strictly greater than start_time_ms")
        if end - start > MAX_BULK_WINDOW_MS:
            raise ValueError("Bulk export window must not exceed 90 days")

        body: dict[str, Any] = {
            "dataset": BULK_DATASETS[stream],
            "format": fmt,
            "start_time_ms": start,
            "end_time_ms": end,
        }
        if coin is not None:
            body["coin"] = _validate_bulk_coin(coin)
        if wallet is not None:
            body["user"] = _validate_wallet(wallet)

        payload, _ = request_json(
            self._transport,
            "POST",
            build_url(self._base_url, "/v1/hypercore/jobs"),
            headers=self._headers(require_auth=True),
            body=body,
            timeout=self._timeout,
            user_agent=self._user_agent,
        )
        if not isinstance(payload, dict):
            raise BlockVectraError("Expected JSON object from HyperCore bulk job endpoint")
        return payload

    def get_bulk_job(self, job_id: str) -> dict[str, Any]:
        """Fetch status and R2 download URL for a HyperCore bulk export job."""
        seg = _validate_path_segment(job_id, "job_id")
        payload, _ = request_json(
            self._transport,
            "GET",
            build_url(self._base_url, f"/v1/hypercore/jobs/{seg}"),
            headers=self._headers(require_auth=True),
            timeout=self._timeout,
            user_agent=self._user_agent,
        )
        if not isinstance(payload, dict):
            raise BlockVectraError("Expected JSON object from HyperCore bulk job status endpoint")
        return payload
