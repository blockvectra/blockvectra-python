"""Example: expose BlockVectra tools to AI agent frameworks."""

from blockvectra import BlockVectra, build_agent_tools


def main() -> None:
    client = BlockVectra()
    tools = build_agent_tools(client)
    print("Registered tools:", [fn.__name__ for fn in tools])
    print("Latest Ethereum block:", tools[1]("eth_mainnet"))


if __name__ == "__main__":
    main()
