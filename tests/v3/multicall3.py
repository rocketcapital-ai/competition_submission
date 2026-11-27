"""Multicall3 on a local anvil chain, which does not have it.

The SDK reads what must come from one block through Multicall3 at its usual address. On HyperEVM
it is there; anvil starts without it, so the tests put the same program there with
``anvil_setCode``. ``vectors/multicall3-runtime.hex`` is the code HyperEVM serves at that address
(``eth_getCode`` through the public RPC, read on 23 Nov 2026), whose hash is ``CODE_HASH``, the
hash of the canonical Multicall3."""
from pathlib import Path

from eth_utils import keccak

from yiedl.v3 import client

CODE = (Path(__file__).parent / "vectors" / "multicall3-runtime.hex").read_text("ascii").strip()
CODE_HASH = "0xd5c15df687b16f2ff992fc8d767b4216323184a2bbc6ee2f9c398c318e770891"


def install(w3) -> None:
    """Puts Multicall3 at its usual address on the local chain ``w3`` reads."""
    assert "0x" + keccak(hexstr=CODE).hex() == CODE_HASH
    w3.provider.make_request("anvil_setCode", [client.MULTICALL3, CODE])
    assert "0x" + keccak(w3.eth.get_code(client.MULTICALL3)).hex() == CODE_HASH
