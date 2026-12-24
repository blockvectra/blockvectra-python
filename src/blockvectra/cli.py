"""Minimal CLI entry point (`blockvectra` / `python -m blockvectra`)."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from .client import BlockVectra
from .errors import BlockVectraError


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser for the BlockVectra CLI."""
    parser = argparse.ArgumentParser(
        prog="blockvectra",
        description="Query BlockVectra multi-chain JSON-RPC, pricing plans, and public facts.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    chains_cmd = sub.add_parser("chains", help="List supported chains from GET /v1/chains")
    chains_cmd.add_argument("--limit", type=int, default=20, help="Maximum chains to display")

    block_cmd = sub.add_parser("block-number", help="Query latest block number for a chain")
    block_cmd.add_argument("chain", help="Chain slug, e.g. eth_mainnet or bsc_mainnet")

    sub.add_parser("plans", help="Show public pricing and rate-limit configuration")
    sub.add_parser("facts", help="Show machine-verifiable public facts (/api/facts.json)")
    return parser


def main(argv: Sequence[str] | None = None, *, client: BlockVectra | None = None) -> int:
    """Run the CLI and return a POSIX exit code."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    bv = client or BlockVectra()

    try:
        if args.command == "chains":
            chains = bv.rpc.list_chains()
            out = {"total": len(chains), "chains": chains[: max(0, args.limit)]}
        elif args.command == "block-number":
            out = {"chain": args.chain, "block_number": bv.rpc.block_number(args.chain)}
        elif args.command == "plans":
            out = bv.console.plans()
        elif args.command == "facts":
            out = bv.rpc.facts()
        else:  # pragma: no cover
            parser.error(f"Unknown command: {args.command}")
            return 2
    except BlockVectraError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0
