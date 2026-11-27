"""Run with the contract repository's own Python (``python/.venv/bin/python -I -B``), never with
this SDK's: makes a link string with that repository's ``make_delegate_link`` from fixed inputs, on
a stand-in node that answers only what it asks (the chain, the latest block's time, the nonce, and
the registry's digest as its own library computes it), and reads back a string given on stdin
with its ``parse_delegate_link``. Prints one JSON object. Writes nothing."""
import json
import sys

from eth_abi import decode, encode
from eth_account import Account
from eth_utils import function_abi_to_4byte_selector
from web3 import Web3

from yiedl_competition.v3 import subaccounts
from yiedl_competition.v3.abi import load_abi


def main():
    """``argv[1]``: the inputs as JSON. Stdin: a string to parse."""
    inputs = json.loads(sys.argv[1])
    inputs["nonces"] = {Web3.to_checksum_address(r): n for r, n in inputs["nonces"].items()}
    abi = {function_abi_to_4byte_selector(e).hex(): e for e in load_abi("SubaccountRegistry")
           if e["type"] == "function"}

    def make_request(_provider, method, params):
        def ok(result):
            return {"jsonrpc": "2.0", "id": 1, "result": result}

        if method == "eth_chainId":
            return ok(hex(inputs["chain_id"]))
        if method == "eth_getBlockByNumber":
            zero = "0x" + "00" * 32
            return ok({"number": "0x10", "hash": "0x" + "11" * 32, "parentHash": zero,
                       "timestamp": hex(inputs["time"]), "gasLimit": "0x1", "gasUsed": "0x0",
                       "transactions": [], "miner": "0x" + "00" * 20, "difficulty": "0x0",
                       "extraData": "0x", "logsBloom": "0x" + "00" * 256, "size": "0x1",
                       "nonce": "0x0000000000000000", "sha3Uncles": zero, "stateRoot": zero,
                       "receiptsRoot": zero, "transactionsRoot": zero, "uncles": [],
                       "mixHash": zero, "baseFeePerGas": "0x1"})
        if method == "eth_call":
            registry = Web3.to_checksum_address(params[0]["to"])
            entry = abi[params[0]["data"][2:10]]
            args = decode([i["type"] for i in entry["inputs"]], bytes.fromhex(params[0]["data"][10:]))
            if entry["name"] == "nonces":
                return ok("0x" + encode(["uint256"], [inputs["nonces"][registry]]).hex())
            if entry["name"] == "delegateLinkDigest":
                digest = subaccounts.delegate_link_digest(inputs["chain_id"], registry, *args)
                return ok("0x" + encode(["bytes32"], [digest]).hex())
        raise AssertionError(f"unexpected {method}")

    Web3.HTTPProvider.make_request = make_request
    subaccounts.Account.create = staticmethod(lambda *_: Account.from_key(inputs["link_key"]))
    made = subaccounts.make_delegate_link(
        "http://127.0.0.1:1", inputs["delegate_key"], inputs["registries"],
        chain_id=inputs["chain_id"], valid_seconds=inputs["valid_seconds"], max_clock_drift=None,
    )
    given = sys.stdin.read()
    parsed = subaccounts.parse_delegate_link(given) if given.strip() else None
    print(json.dumps({
        "made": made,
        "parsed": parsed and {
            "chain_id": parsed.chain_id, "delegate": parsed.delegate,
            "link_key": parsed.link_key_secret, "valid_until": parsed.valid_until,
            "registries": {r: [n, "0x" + bytes(s).hex()] for r, (n, s) in parsed.signatures.items()},
        },
    }))


if __name__ == "__main__":
    main()
