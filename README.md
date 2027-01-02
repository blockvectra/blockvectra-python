# blockvectra

Official zero-dependency Python SDK for [BlockVectra](https://blockvectra.com) — multi-chain JSON-RPC, indexed Data API, programmatic wallet (SIWE) onboarding, HTTP 402 top-up guidance, and AI agent tooling.

- **Zero required dependencies**: built solely on the Python 3.10+ standard library.
- **Keyless public reads**: query supported networks immediately with no API key.
- **Programmatic SIWE onboarding**: create an account and issue an API key from a wallet signature without a credit card.
- **Data API coverage**: blocks, transactions, transfers, balances, holders, tokens, NFTs, DEX swaps/prices, tokenized stocks, and traces.
- **Agent-friendly errors**: HTTP 402 (`PaymentRequiredError`) and JSON-RPC `-32020` automatically surface the `topup_url` for self-serve funding.

## Installation

```bash
pip install blockvectra
```

Optional extras:

```bash
pip install "blockvectra[web3]"   # Web3.py HTTPProvider helper
pip install "blockvectra[siwe]"   # eth-account SIWE message signer helper
```

## Quickstart (Keyless Public Read)

```python
from blockvectra import BlockVectra

bv = BlockVectra()
print("Ethereum block:", bv.rpc.block_number("eth_mainnet"))
print("Supported chains:", len(bv.rpc.list_chains()))
```

## Authenticated JSON-RPC & Data API

Pass `api_key` explicitly or set `BLOCKVECTRA_API_KEY`:

```python
from blockvectra import BlockVectra, PaymentRequiredError

bv = BlockVectra(api_key="rgw_...")

try:
    block = bv.rpc.block_number("eth_mainnet")
    txs = bv.data.get_address_transactions(
        "eth_mainnet", "0x0000000000000000000000000000000000000000", limit=5
    )
except PaymentRequiredError as exc:
    print("Top up balance at:", exc.topup_url)
```

## Programmatic SIWE Signup (No Credit Card)

```python
from blockvectra import BlockVectra, make_eth_account_signer

bv = BlockVectra()
signer = make_eth_account_signer(private_key)
result = bv.console.siwe_signup_and_create_key(
    address="0xYourChecksumAddress",
    signer=signer,
    label="python-agent",
)
print("Account created:", result.account_created)
```

## HyperCore Historical Replay & Bulk Export

```python
from blockvectra import BlockVectra, build_replay_candles

bv = BlockVectra(api_key="rgw_...")

# Same fill schema as live WSS /v1/hypercore/stream with local virtual clock (1x..100x or None for MAX)
fills = list(
    bv.hypercore.iter_replay(
        stream="fills",
        from_time_ms=1766620800000,
        to_time_ms=1766624400000,
        coin="BTC",
        speed=10,
        fail_on_gap=True,
    )
)
candles = build_replay_candles(fills, interval_sec=60)
```

`fail_on_gap=True` only accepts pages with `coverage_status == "complete"` and `unresolved_gap_count == 0`; any other status (including `cold_archive`, `hot_tail` and `hot_and_cold`) raises `BlockVectraError`.

## Web3.py & AI Agent Tools

```python
from web3 import Web3
from blockvectra import BlockVectra, build_agent_tools, make_web3_provider

w3 = Web3(make_web3_provider("eth_mainnet", public=True))
print(w3.eth.block_number)

# Plain typed Python functions ready for Pydantic AI, OpenAI Agents SDK, or LangGraph
tools = build_agent_tools(BlockVectra())
```

## CLI

```bash
blockvectra block-number eth_mainnet
blockvectra chains
blockvectra plans
blockvectra facts
```

## Documentation

- API Docs: https://docs.blockvectra.com
- OpenAPI Catalog: https://blockvectra.com/.well-known/api-catalog
- Machine-Verifiable Facts: https://blockvectra.com/api/facts.json
- Hosted MCP: https://docs.blockvectra.com/mcp

## License

MIT
