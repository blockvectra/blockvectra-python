"""Offline unit tests for BlockVectra HyperCore replay, info, bulk export, and candle builder."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

import pytest

from blockvectra import (
    AuthenticationError,
    BlockVectra,
    BlockVectraError,
    HyperCoreResponseHeaders,
    ReplayCandle,
    build_replay_candles,
)
from blockvectra._http import HttpResponse, request_json
from blockvectra.hypercore import MAX_BULK_WINDOW_MS, parse_hypercore_headers


@pytest.fixture(autouse=True)
def _isolate_api_key_env(monkeypatch: pytest.MonkeyPatch) -> None:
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
    inject_auth_header: str | None = None

    def send(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
    ) -> HttpResponse:
        if self.inject_auth_header is not None:
            headers["Authorization"] = self.inject_auth_header
        parsed_body = json.loads(body.decode("utf-8")) if body else None
        self.calls.append(
            RecordedCall(method=method, url=url, headers=dict(headers), body=parsed_body)
        )
        return self.responses.pop(0)


def _raw_resp(
    body: bytes,
    *,
    status: int = 200,
    headers: dict[str, str] | None = None,
) -> HttpResponse:
    hdrs: dict[str, str] = {}
    if headers:
        hdrs.update({k.lower(): v for k, v in headers.items()})
    return HttpResponse(status_code=status, headers=hdrs, body=body)


def _json_resp(
    payload: Any,
    *,
    status: int = 200,
    headers: dict[str, str] | None = None,
) -> HttpResponse:
    hdrs = {"content-type": "application/json"}
    if headers:
        hdrs.update(headers)
    return _raw_resp(json.dumps(payload).encode("utf-8"), status=status, headers=hdrs)


WALLET = "0x9b4f00000000000000000000000000000000c31a"


def test_http_redaction_for_transport_injected_auth_and_status_preservation() -> None:
    secret = "injected_secret_token_999"
    # Transport mutates headers in send() to add Authorization; errors must still redact it.
    transport = MockTransport(
        responses=[
            _raw_resp(
                f"invalid json echoing {secret}".encode(),
                status=201,
                headers={"x-bv-request-id": f"req-{secret}"},
            ),
            _json_resp({"error": f"unauthorized {secret}"}, status=401),
        ],
        inject_auth_header=f"Bearer {secret}",
    )
    with pytest.raises(BlockVectraError) as exc_201:
        request_json(transport, "GET", "https://api.blockvectra.com/v1/test")
    assert exc_201.value.status_code == 201
    assert secret not in str(exc_201.value)
    assert secret not in (exc_201.value.request_id or "")

    with pytest.raises(AuthenticationError) as exc_401:
        request_json(transport, "GET", "https://api.blockvectra.com/v1/test")
    assert secret not in str(exc_401.value)


def test_parse_hypercore_headers_fail_closed_and_redacts_secrets() -> None:
    parsed = parse_hypercore_headers(
        {
            "X-HyperCore-As-Of-Height": "512000123",
            "X-HyperCore-Coverage-Status": "complete",
            "X-HyperCore-Unresolved-Gap-Count": "0",
            "X-HyperCore-Replay-Tier": "hot",
            "X-Replay-Next-Cursor": "cur_002",
            "X-Cache-Policy": "public, max-age=1",
            "X-BV-CU-Charged": "5",
        }
    )
    assert parsed == HyperCoreResponseHeaders(
        as_of_height="512000123",
        coverage_status="complete",
        unresolved_gap_count=0,
        replay_tier="hot",
        next_cursor="cur_002",
        cache_policy="public, max-age=1",
        cu_charged=5,
    )

    fallback = parse_hypercore_headers({"x-next-cursor": "fallback_cur"})
    assert fallback.next_cursor == "fallback_cur"

    for bad_headers in (
        {"x-hypercore-unresolved-gap-count": "-1"},
        {"x-hypercore-unresolved-gap-count": "   "},
        {"x-hypercore-as-of-height": "-5"},
        {"x-hypercore-coverage-status": "???"},
        {"x-hypercore-replay-tier": "   "},
        {"x-hypercore-replay-tier": "bad tier!"},
        {"x-replay-next-cursor": "   "},
        {"x-next-cursor": "   "},
        {"x-bv-cu-charged": "   "},
        {"x-replay-next-cursor": "c1", "x-next-cursor": "c2"},
    ):
        with pytest.raises(BlockVectraError):
            parse_hypercore_headers(bad_headers)

    for real_cov in ("cold_archive", "hot_tail", "hot_and_cold"):
        hdr = parse_hypercore_headers({"x-hypercore-coverage-status": real_cov})
        assert hdr.coverage_status == real_cov

    # Case-sensitive secret redaction on coverage_status, freshness/info, and cursor loop.
    mixed_secret = "SecretToken_AbC123"
    with pytest.raises(BlockVectraError) as exc_cov:
        parse_hypercore_headers(
            {"x-hypercore-coverage-status": f"bad!{mixed_secret}"},
            secrets=(mixed_secret,),
        )
    assert mixed_secret not in str(exc_cov.value)

    injected_transport = MockTransport(
        responses=[
            _json_resp(
                {"healthy": True},
                headers={"x-hypercore-as-of-height": f"bad-{mixed_secret}"},
            ),
            _json_resp(
                {"ok": True},
                headers={"x-hypercore-coverage-status": f"bad!{mixed_secret}"},
            ),
            _json_resp(
                {"events": [{"time": 1000}]},
                headers={"x-replay-next-cursor": f"c-{mixed_secret}"},
            ),
            _json_resp(
                {"events": [{"time": 2000}]},
                headers={"x-replay-next-cursor": f"c-{mixed_secret}"},
            ),
        ],
        inject_auth_header=f"Bearer {mixed_secret}",
    )
    bv_inj = BlockVectra(transport=injected_transport)
    with pytest.raises(BlockVectraError) as exc_fresh:
        bv_inj.hypercore.freshness()
    assert mixed_secret not in str(exc_fresh.value)
    with pytest.raises(BlockVectraError) as exc_info_ep:
        bv_inj.hypercore.info({"type": "allMids"})
    assert mixed_secret not in str(exc_info_ep.value)
    with pytest.raises(BlockVectraError) as exc_loop_inj:
        list(bv_inj.hypercore.iter_replay(from_time_ms=1000))
    assert mixed_secret not in str(exc_loop_inj.value)


def test_freshness_and_info_endpoints() -> None:
    transport = MockTransport(
        responses=[
            _json_resp(
                {"healthy": True, "available_days": 517, "unresolved_gap_count": 0},
                headers={"x-hypercore-coverage-status": "complete"},
            ),
            _json_resp({"BTC": "94200.5", "ETH": "3420.1"}),
            _json_resp({"marginSummary": {"accountValue": "10000"}}),
            _json_resp([{"coin": "BTC", "px": "94200", "sz": "0.5", "time": 1766620800000}]),
        ]
    )
    bv = BlockVectra(api_key="rgw_test_key", transport=transport)

    snap, hdrs = bv.hypercore.freshness()
    assert snap["available_days"] == 517
    assert hdrs.coverage_status == "complete"
    assert (
        transport.calls[0].url == "https://api.blockvectra.com/v1/data/hypercore_mainnet/freshness"
    )

    mids = bv.hypercore.all_mids()
    assert mids["BTC"] == "94200.5"
    assert transport.calls[1].body == {"type": "allMids"}

    state = bv.hypercore.user_state(WALLET)
    assert state["marginSummary"]["accountValue"] == "10000"
    assert transport.calls[2].headers["x-api-key"] == "rgw_test_key"

    fills = bv.hypercore.user_fills_by_time(WALLET, 1766620800000, end_time_ms=1766624400000)
    assert len(fills) == 1
    assert transport.calls[3].body == {
        "type": "userFillsByTime",
        "user": WALLET,
        "startTime": 1766620800000,
        "endTime": 1766624400000,
    }


def test_paid_endpoints_require_api_key_and_validate_inputs() -> None:
    bv = BlockVectra(transport=MockTransport(responses=[]))
    with pytest.raises(AuthenticationError):
        bv.hypercore.user_state(WALLET)
    with pytest.raises(AuthenticationError):
        bv.hypercore.create_bulk_job(start_time_ms=100, end_time_ms=200)
    with pytest.raises(ValueError, match="Invalid wallet"):
        bv.hypercore.replay_page(from_time_ms=100, wallet="not-an-address")
    with pytest.raises(ValueError, match="Invalid coin"):
        bv.hypercore.replay_page(from_time_ms=100, coin="BTC;DROP TABLE")
    with pytest.raises(ValueError, match="to_time_ms must be >= from_time_ms"):
        bv.hypercore.replay_page(from_time_ms=200, to_time_ms=100)
    with pytest.raises(ValueError, match="Unsupported HyperCore replay stream"):
        bv.hypercore.replay_page(stream="raw_book_diffs", from_time_ms=100)


def test_iter_replay_single_line_ndjson_block_time_ms_preserves_bounds_and_404_eof() -> None:
    # Single-line NDJSON using real read-service `block_time_ms` field.
    page1_single_ndjson = (
        b'{"block_time_ms":1766620800000,"coin":"BTC","px":"94200.5",'
        b'"sz":"0.25","side":"B","tid":1}\n'
    )
    page2_ndjson = (
        b'{"block_time_ms":1766620805000,"coin":"BTC","px":"94210.0","sz":"0.50","side":"S","tid":2}\n'
        b'{"block_time_ms":1766620803000,"coin":"BTC","px":"94208.0","sz":"0.10","side":"B","tid":3}\n'
        b'{"block_time_ms":1766620815000,"coin":"BTC","px":"94225.25","sz":"1.0","side":"B","tid":4}\n'
    )
    transport = MockTransport(
        responses=[
            _raw_resp(
                page1_single_ndjson,
                headers={
                    "content-type": "application/x-ndjson",
                    "x-replay-next-cursor": "cur_page_2",
                    "x-hypercore-unresolved-gap-count": "0",
                    "x-hypercore-coverage-status": "complete",
                },
            ),
            _raw_resp(
                page2_ndjson,
                headers={
                    "content-type": "application/x-ndjson",
                    "x-replay-next-cursor": "cur_page_3",
                    "x-hypercore-unresolved-gap-count": "0",
                    "x-hypercore-coverage-status": "complete",
                },
            ),
            # Continuation page returning 404 no_data is a valid end-of-stream.
            _json_resp({"error": {"code": "no_data", "message": "no more data"}}, status=404),
        ]
    )
    bv = BlockVectra(api_key="rgw_quant", transport=transport)
    sleeps: list[float] = []

    events = list(
        bv.hypercore.iter_replay(
            stream="fills",
            from_time_ms=1766620800000,
            to_time_ms=1766620820000,
            coin="BTC",
            wallet=WALLET,
            speed=10,
            fail_on_gap=True,
            sleep_fn=sleeps.append,
        )
    )

    assert [e["tid"] for e in events] == [1, 2, 3, 4]
    # 5s/10x = 0.5s; out-of-order 1766620803000 does not sleep or reset high-water; 10s/10x = 1.0s.
    assert sleeps == pytest.approx([0.5, 1.0])
    # Continuation pages MUST keep cursor + from_time + to_time + coin + wallet.
    assert "cursor=cur_page_2" in transport.calls[1].url
    assert "from_time=1766620800000" in transport.calls[1].url
    assert "to_time=1766620820000" in transport.calls[1].url
    assert "coin=BTC" in transport.calls[1].url
    assert f"wallet={WALLET}" in transport.calls[1].url


def test_iter_replay_cursor_loop_redaction_max_pages_and_strict_fail_on_gap() -> None:
    secret = "rgw_loop_secret"
    loop_transport = MockTransport(
        responses=[
            _json_resp(
                {"events": [{"time": 1000}]},
                headers={"x-replay-next-cursor": f"cur_{secret}"},
            ),
            _json_resp(
                {"events": [{"time": 2000}]},
                headers={"x-replay-next-cursor": f"cur_{secret}"},
            ),
        ]
    )
    bv_loop = BlockVectra(api_key=secret, transport=loop_transport)
    with pytest.raises(BlockVectraError, match="cursor loop") as exc_loop:
        list(bv_loop.hypercore.iter_replay(from_time_ms=1000))
    assert secret not in str(exc_loop.value)

    # Exceeding max_pages with a remaining cursor MUST fail closed (never silently truncate).
    trunc_transport = MockTransport(
        responses=[
            _json_resp({"events": [{"time": 1000}]}, headers={"x-replay-next-cursor": "cur_next"})
        ]
    )
    bv_trunc = BlockVectra(transport=trunc_transport)
    with pytest.raises(BlockVectraError, match="exceeded max_pages=1"):
        list(bv_trunc.hypercore.iter_replay(from_time_ms=1000, max_pages=1))

    # Explicit continuation cursor hitting 404 no_data on first call is also clean EOF.
    eof_transport = MockTransport(
        responses=[
            _json_resp({"error": {"code": "no_data", "message": "end of stream"}}, status=404)
        ]
    )
    assert list(BlockVectra(transport=eof_transport).hypercore.iter_replay(cursor="cur_end")) == []

    # Strict fail_on_gap rejects partial+0, missing gap header, and non-zero gap count.
    for bad_hdrs in (
        {"x-hypercore-unresolved-gap-count": "2", "x-hypercore-coverage-status": "complete"},
        {"x-hypercore-unresolved-gap-count": "0", "x-hypercore-coverage-status": "partial"},
        {"x-hypercore-coverage-status": "complete"},
        # Only a proven `complete` window passes; these statuses do not prove per-block coverage.
        {"x-hypercore-unresolved-gap-count": "0", "x-hypercore-coverage-status": "cold_archive"},
        {"x-hypercore-unresolved-gap-count": "0", "x-hypercore-coverage-status": "hot_tail"},
        {"x-hypercore-unresolved-gap-count": "0", "x-hypercore-coverage-status": "hot_and_cold"},
    ):
        bv_gap = BlockVectra(
            transport=MockTransport(responses=[_json_resp({"events": []}, headers=bad_hdrs)])
        )
        with pytest.raises(BlockVectraError):
            list(bv_gap.hypercore.iter_replay(from_time_ms=1000, fail_on_gap=True))

    # The only window `fail_on_gap` accepts is `complete` with zero unresolved gaps.
    ok_transport = MockTransport(
        responses=[
            _json_resp(
                {"events": []},
                headers={
                    "x-hypercore-unresolved-gap-count": "0",
                    "x-hypercore-coverage-status": "complete",
                },
            )
        ]
    )
    bv_ok = BlockVectra(transport=ok_transport)
    assert list(bv_ok.hypercore.iter_replay(from_time_ms=1000, fail_on_gap=True)) == []

    bv_speed = BlockVectra(transport=MockTransport(responses=[]))
    for bad_speed in (-1, math.nan, math.inf, True):
        with pytest.raises(ValueError, match="speed"):
            list(bv_speed.hypercore.iter_replay(from_time_ms=1000, speed=bad_speed))


def test_bulk_job_lifecycle_window_limits_and_path_traversal_guard() -> None:
    transport = MockTransport(
        responses=[
            _json_resp({"job_id": "job_123", "status": "queued"}),
            _json_resp(
                {
                    "job_id": "job_123",
                    "status": "ready",
                    "download_url": "https://r2.example/job_123.parquet",
                }
            ),
        ]
    )
    bv = BlockVectra(api_key="rgw_bulk", transport=transport)
    created = bv.hypercore.create_bulk_job(
        stream="fills",
        start_time_ms=1766620800000,
        end_time_ms=1766624400000,
        coin="ETH",
        wallet=WALLET,
    )
    assert created["job_id"] == "job_123"
    assert transport.calls[0].method == "POST"
    assert transport.calls[0].headers["x-api-key"] == "rgw_bulk"
    assert transport.calls[0].body == {
        "dataset": "node_fills_by_block",
        "format": "parquet",
        "start_time_ms": 1766620800000,
        "end_time_ms": 1766624400000,
        "coin": "ETH",
        "user": WALLET,
    }

    status = bv.hypercore.get_bulk_job("job_123")
    assert status["status"] == "ready"
    assert transport.calls[1].method == "GET"
    assert transport.calls[1].headers["x-api-key"] == "rgw_bulk"
    assert transport.calls[1].url == "https://api.blockvectra.com/v1/hypercore/jobs/job_123"

    with pytest.raises(ValueError, match="strictly greater"):
        bv.hypercore.create_bulk_job(start_time_ms=1000, end_time_ms=1000)
    with pytest.raises(ValueError, match="90 days"):
        bv.hypercore.create_bulk_job(start_time_ms=1000, end_time_ms=1000 + MAX_BULK_WINDOW_MS + 1)
    with pytest.raises(ValueError, match="128 UTF-8"):
        bv.hypercore.create_bulk_job(start_time_ms=1000, end_time_ms=2000, coin="币" * 43)
    for bad_id in ("", "..", "job/../../etc"):
        with pytest.raises(ValueError, match="Invalid job_id"):
            bv.hypercore.get_bulk_job(bad_id)


def test_build_replay_candles_exact_decimal_dedup_sides_and_mixed_coin_guard() -> None:
    # Full-market fills contain both taker (crossed=True) and maker (crossed=False) legs for tid=1,
    # plus an independent maker fill (tid=99, crossed=False) that MUST NOT be dropped.
    fills = [
        {
            "block_time_ms": 60_100,
            "coin": "BTC",
            "px": "0.1",
            "sz": "0.2",
            "side": "B",
            "crossed": True,
            "tid": 1,
        },
        {
            "block_time_ms": 60_100,
            "coin": "BTC",
            "px": "0.1",
            "sz": "0.2",
            "side": "A",
            "crossed": False,
            "tid": 1,
        },
        {
            "block_time_ms": 60_500,
            "coin": "BTC",
            "px": "0.3",
            "sz": "0.1",
            "side": "S",
            "crossed": True,
            "tid": 2,
        },
        {
            "block_time_ms": 61_000,
            "coin": "BTC",
            "px": "0.2",
            "sz": "0.3",
            "side": "B",
            "crossed": False,
            "tid": 99,
        },
        {
            "block_time_ms": 120_000,
            "coin": "BTC",
            "px": "0.4",
            "sz": "0.5",
            "side": "A",
            "crossed": True,
            "tid": 4,
        },
    ]
    candles = build_replay_candles(fills, interval_sec=60)
    assert candles == [
        ReplayCandle(
            bucket_ms=60_000,
            open=Decimal("0.1"),
            high=Decimal("0.3"),
            low=Decimal("0.1"),
            close=Decimal("0.2"),
            volume=Decimal("0.6"),
            buy_volume=Decimal("0.5"),
            sell_volume=Decimal("0.1"),
            cvd=Decimal("0.4"),
            fills_count=3,
        ),
        ReplayCandle(
            bucket_ms=120_000,
            open=Decimal("0.4"),
            high=Decimal("0.4"),
            low=Decimal("0.4"),
            close=Decimal("0.4"),
            volume=Decimal("0.5"),
            buy_volume=Decimal("0"),
            sell_volume=Decimal("0.5"),
            cvd=Decimal("-0.1"),
            fills_count=1,
        ),
    ]

    # High-precision Decimal accumulation must not lose digits beyond default 28-digit context.
    precise = build_replay_candles(
        [
            {
                "time": 60_000,
                "px": "1.1234567890123456789",
                "sz": "100000000000.000000000000000000",
                "side": "B",
            },
            {
                "time": 60_100,
                "px": "1.1234567890123456789",
                "sz": "0.000000000000000001",
                "side": "B",
            },
        ]
    )
    assert precise[0].open == Decimal("1.1234567890123456789")
    assert precise[0].volume == Decimal("100000000000.000000000000000001")

    with pytest.raises(ValueError, match="multiple coins"):
        build_replay_candles(
            [
                {"time": 1000, "coin": "BTC", "px": "10", "sz": "1", "side": "B"},
                {"time": 2000, "coin": "ETH", "px": "10", "sz": "1", "side": "B"},
            ]
        )
    with pytest.raises(ValueError, match="strictly positive"):
        build_replay_candles([{"time": 1000, "px": "0", "sz": "1", "side": "B"}])
    with pytest.raises(ValueError, match="Unknown fill side"):
        build_replay_candles([{"time": 1000, "px": "10", "sz": "1", "side": "X"}])
    with pytest.raises(ValueError, match="interval_sec"):
        build_replay_candles(fills, interval_sec=0)
