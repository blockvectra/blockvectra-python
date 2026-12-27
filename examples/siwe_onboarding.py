"""Example: programmatic SIWE onboarding without a credit card."""

import os

from blockvectra import ConsoleClient, make_eth_account_signer


def main() -> None:
    address = os.environ["WALLET_ADDRESS"]
    private_key = os.environ["WALLET_PRIVATE_KEY"]

    console = ConsoleClient()
    result = console.siwe_signup_and_create_key(
        address=address,
        signer=make_eth_account_signer(private_key),
        label="python-example",
    )
    print("Created account:", result.account_created)
    print("Issued key summary:", repr(result))


if __name__ == "__main__":
    main()
