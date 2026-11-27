"""Shared by the v3 tests: the operations repository's local chain, and what an owner does there.

The owner's side (creating subaccounts, funding them, linking the delegate with its link string,
aborting a round through a subaccount) is never done by the SDK; here the tests do it themselves,
with raw web3 and anvil's public test keys, so that the SDK can be run against it."""
import json
import os
import subprocess
from unittest import mock

import pytest
from eth_account import Account
from web3 import Web3

import multicall3  # pylint: disable=import-error
import owner_side  # pylint: disable=import-error
from yiedl.v3 import LocalKeySigner, YiedlAPI, client, link

OPERATIONS_REPO = os.environ.get("YIEDL_V3_OPERATIONS_REPO")


@pytest.fixture(autouse=True)
def no_waiting_on_rate_limits(monkeypatch):
    """A rate-limited answer is not waited for in tests, unless a test sets the waits itself."""
    monkeypatch.setattr("yiedl.v3.client.RATE_LIMIT_WAITS", ())
    monkeypatch.setattr("yiedl.v3.client.NODE_BEHIND_WAITS", ())


class Chain:
    """The local chain process: what it printed at the start, its commands, and the owners'
    actions."""

    def __init__(self, process):
        self.process = process
        self.info = json.loads(process.stdout.readline())
        self.w3 = Web3(Web3.HTTPProvider(self.info["rpc_url"]))
        multicall3.install(self.w3)  # anvil starts without it; HyperEVM has it
        self.competition = self.w3.eth.contract(address=self.info["competition"],
                                                abi=client.competition_abi())
        self.registry_address = self.competition.functions.subaccountRegistry().call()
        self.registry = self.w3.eth.contract(address=self.registry_address,
                                             abi=client.registry_abi())

    def command(self, word: str) -> dict:
        """Sends ``close`` or ``settle`` and returns the answer."""
        self.process.stdin.write(word + "\n")
        self.process.stdin.flush()
        answer = json.loads(self.process.stdout.readline())
        assert "error" not in answer, answer
        return answer

    @property
    def chain_id(self) -> int:
        """The local chain's id: anvil's own, not HyperEVM's."""
        return self.w3.eth.chain_id

    def address(self, name: str) -> str:
        """The address of the account ``name``."""
        return self.info["accounts"][name]["address"]

    def api(self, name: str, **more) -> YiedlAPI:
        """The SDK signing as the account ``name``, a delegate."""
        signer = LocalKeySigner(self.info["accounts"][name]["private_key"])
        more.setdefault("chain_id", self.chain_id)
        more.setdefault("registry_address", self.registry_address)
        return YiedlAPI(self.info["rpc_url"], self.info["competition"], signer=signer, **more)

    # ── The owner's side, never done by the SDK ───────────────────────────────────────────────

    def send(self, name: str, call) -> dict:
        """Sends ``call`` signed by the account ``name`` and returns its receipt, which must
        show success."""
        sender = self.address(name)
        transaction = call.build_transaction({
            "from": sender, "nonce": self.w3.eth.get_transaction_count(sender),
            "chainId": self.chain_id,
        })
        signed = Account.sign_transaction(  # pylint: disable=no-value-for-parameter
            transaction, self.info["accounts"][name]["private_key"])
        receipt = self.w3.eth.wait_for_transaction_receipt(
            self.w3.eth.send_raw_transaction(signed.raw_transaction))
        assert receipt["status"] == 1, receipt
        return receipt

    def subaccounts(self, owner: str) -> list[str]:
        """The owner's subaccounts, as the registry lists them."""
        return self.registry.functions.getSubaccounts(self.address(owner), 0, 100).call()[0]

    def create_subaccount(self, owner: str) -> str:
        """A new subaccount of ``owner``; its address."""
        self.send(owner, self.registry.functions.createSubaccount())
        return self.subaccounts(owner)[-1]

    def fund(self, owner: str, subaccount: str, tokens: int) -> None:
        """Moves ``tokens`` whole tokens from the owner's wallet into the subaccount: an approval
        of exactly that much to the registry, then the subaccount's ``fund``."""
        token = self.w3.eth.contract(address=self.info["token"], abi=_TOKEN_ABI)
        units = tokens * 10 ** token.functions.decimals().call()
        self.send(owner, token.functions.approve(self.registry_address, units))
        self.send(owner, self.subaccount(subaccount).functions.fund(units))

    def link(self, owner: str, delegate: str) -> None:
        """Links ``delegate`` (an account's name) as ``owner``'s delegate, as the participant
        and the website do: the delegate's SDK makes the string, the owner's wallet sends it.
        This chain's clock starts in 2023: the SDK's comparison with this computer's clock is
        given the chain's own time, for this call only."""
        chain_time = self.w3.eth.get_block("latest")["timestamp"]
        with mock.patch.object(link.time, "time", lambda: chain_time):
            text = self.api(delegate).make_link_string().text
        self.send(owner, owner_side.link_call(self.registry, self.address(owner), text,
                                              self.chain_id))

    def unlink(self, owner: str) -> None:
        """The owner removes its delegate."""
        self.send(owner, self.registry.functions.removeDelegate())

    def subaccount(self, address: str):
        """The subaccount at ``address``, as a web3 contract."""
        return self.w3.eth.contract(address=address, abi=client.subaccount_abi())

    def wallet_tokens(self, name: str) -> int:
        """The account's tokens in its wallet, in whole tokens."""
        token = self.w3.eth.contract(address=self.info["token"], abi=_TOKEN_ABI)
        units = token.functions.balanceOf(self.address(name)).call()
        return units // 10 ** token.functions.decimals().call()


_TOKEN_ABI = [
    {"type": "function", "name": "approve", "stateMutability": "nonpayable",
     "inputs": [{"type": "address", "name": "a"}, {"type": "uint256", "name": "b"}],
     "outputs": [{"type": "bool", "name": ""}]},
    {"type": "function", "name": "decimals", "stateMutability": "view", "inputs": [],
     "outputs": [{"type": "uint8", "name": ""}]},
    {"type": "function", "name": "balanceOf", "stateMutability": "view",
     "inputs": [{"type": "address", "name": "a"}], "outputs": [{"type": "uint256", "name": ""}]},
]


@pytest.fixture(scope="module")
def chain():
    """A fresh chain with one open round of 20 assets and four funded accounts, per test file."""
    with subprocess.Popen(
        ["cargo", "run", "--quiet", "-p", "yiedl-v3", "--example", "local_chain"],
        cwd=OPERATIONS_REPO, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    ) as process:
        try:
            yield Chain(process)
        finally:
            process.stdin.write("quit\n")
            process.stdin.flush()
            process.wait(timeout=30)


@pytest.fixture(autouse=True)
def private_home(monkeypatch, tmp_path_factory):
    """The SDK's notes of a key given without a file go to the home folder: a fresh one per
    test, never the real one."""
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("YIEDL_PIN_FILE", raising=False)
    return home
