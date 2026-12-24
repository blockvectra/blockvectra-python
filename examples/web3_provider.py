"""Example: connect Web3.py to BlockVectra."""

import os

from web3 import Web3

from blockvectra import make_web3_provider


def main() -> None:
    api_key = os.environ.get("BLOCKVECTRA_API_KEY")
    provider = make_web3_provider("eth_mainnet", api_key=api_key, public=not bool(api_key))
    w3 = Web3(provider)
    print("Latest Ethereum block:", w3.eth.block_number)


if __name__ == "__main__":
    main()
