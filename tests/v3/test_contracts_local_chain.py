"""The link, the status and submissions through a subaccount against the contracts themselves, on a
local anvil chain this test deploys to: the contract repository's build (its ``out/`` folders,
read only), with ``YIEDL_CONTRACTS_REPO`` naming that repository's folder, or a folder laid out
the same way holding a build of one commit (the repository's own ``out/`` follows whatever its
working tree holds):

    YIEDL_CONTRACTS_REPO=/path/to/handover-yiedl-competition pytest tests/v3/test_contracts_local_chain.py

Without the variable the test is skipped. Accounts are anvil's public test account 0 (the
competition's manager) and fresh keys made for the test. What an owner does (subaccounts, funding,
linking the delegate with its string) is done by the test itself, as the website would
(``owner_side.py``).
"""
# pylint: disable=redefined-outer-name
import json
import os
import socket
import subprocess
import time
from decimal import Decimal
from pathlib import Path

import pytest
from coincurve import PrivateKey
from eth_account import Account
from eth_utils import keccak
from web3 import Web3
from web3.exceptions import ContractCustomError

import multicall3  # pylint: disable=import-error
import owner_side  # pylint: disable=import-error
from yiedl.v3 import (
    MISSING, LocalKeySigner, NotLinked, OwnerChanged, SigningRefused, SubaccountRefused,
    UpgradeChanged, YiedlAPI,
    client, deployments, payload, seal,
)

E18 = 10**18

REPO = os.environ.get("YIEDL_CONTRACTS_REPO")
pytestmark = pytest.mark.skipif(not REPO, reason="set YIEDL_CONTRACTS_REPO to run")

MANAGER_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"  # anvil 0
ADMIN_PK = PrivateKey(bytes.fromhex("aa" * 32)).public_key.format(compressed=True)
_ARTIFACTS = {
    "competition": "contracts/v3-subaccounts/out/YiedlCompetition.sol/YiedlCompetition.json",
    "registry": "contracts/v3-subaccounts/out/SubaccountRegistry.sol/SubaccountRegistry.json",
    "subaccount": "contracts/v3-subaccounts/out/Subaccount.sol/Subaccount.json",
    "beacon": "contracts/v3-subaccounts/out/UpgradeableBeacon.sol/UpgradeableBeacon.json",
    "proxy": "contracts/v3-subaccounts/out/TransparentUpgradeableProxy.sol/"
             "TransparentUpgradeableProxy.json",
    "oracle": "contracts/v3/contracts/out/MockPriceOracle.sol/MockPriceOracle.json",
    "scoring": "contracts/v3/contracts/out/UpDownYiedlScoring.sol/UpDownYiedlScoring.json",
    "neutral": "contracts/v3-subaccounts/out/NeutralYiedlScoring.sol/NeutralYiedlScoring.json",
    "token": "contracts/yiedl-token/out/ChildToken.sol/ChildToken.json",
}


def _artifact(name):
    artifact = json.loads((Path(REPO) / _ARTIFACTS[name]).read_text("utf-8"))
    return {"abi": artifact["abi"], "bytecode": artifact["bytecode"]["object"]}


class Local:  # pylint: disable=too-many-instance-attributes
    """The deployed contracts and the test's own wallets."""

    def __init__(self, url):
        self.url = url
        self.w3 = Web3(Web3.HTTPProvider(url))
        self.chain_id = self.w3.eth.chain_id
        self.manager = Account.from_key(MANAGER_KEY)  # pylint: disable=no-value-for-parameter
        self.keys = {name: Account.create() for name in  # pylint: disable=no-value-for-parameter
                     ("alice", "bob", "charlie", "dave", "erin", "frank", "gina")}
        for account in self.keys.values():
            self.w3.provider.make_request("anvil_setBalance", [account.address, hex(10**20)])

    def send(self, account, call):
        """Sends ``call`` from ``account``; its receipt, which must show success."""
        transaction = call.build_transaction({
            "from": account.address, "nonce": self.w3.eth.get_transaction_count(account.address),
            "chainId": self.chain_id})
        signed = account.sign_transaction(transaction)
        receipt = self.w3.eth.wait_for_transaction_receipt(
            self.w3.eth.send_raw_transaction(signed.raw_transaction))
        assert receipt["status"] == 1, receipt
        return receipt

    def deploy(self, name, *args):
        """Deploys ``name`` from the contract repository's build; its address."""
        artifact = _artifact(name)
        contract = self.w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"])
        return self.send(self.manager, contract.constructor(*args))["contractAddress"]

    def contract(self, name, address):
        """The deployed ``name`` at ``address``."""
        return self.w3.eth.contract(address=address, abi=_artifact(name)["abi"])

    def setup(self):  # pylint: disable=too-many-locals
        """The token, oracle, scoring, the competition accepting only subaccounts with one round
        of three assets open, and its registry behind its proxy."""
        units = 10**6
        token = self.contract("token", self.deploy("token"))
        oracle = self.contract("oracle", self.deploy("oracle"))
        scoring = self.deploy("scoring")
        competition = self.contract("competition", self.deploy("competition"))
        manager = self.manager
        self.send(manager, token.functions.initialize("YIEDL (test)", "YIEDL", 10**9 * units,
                                                      manager.address))
        self.send(manager, token.functions.approve(competition.address, 10_000 * units))
        self.send(manager, competition.functions.initialize(
            token.address, oracle.address, scoring, 100 * units, 259200, 10_000 * units))
        for role in ("ROLE_OPERATOR", "ROLE_MANAGER", "ROLE_TREASURER"):
            self.send(manager, competition.functions.grantRole(
                getattr(competition.functions, role)().call(), manager.address))
        self.send(manager, competition.functions.registerAssets(
            [s.ljust(8, b"\0") for s in (b"BTC", b"ETH", b"SOL")]))
        start = self.w3.eth.get_block("latest")["timestamp"] - 50
        for when in (start, start + 86400):
            self.send(manager, oracle.functions.setPrices([0, 1, 2], when, [4 * 10**12] * 3))
            self.send(manager, oracle.functions.lockPrices([0, 1, 2], when))
        self.send(manager, competition.functions.openChallenge(
            [0, 1, 2], 500 * units, start + 3600, start, start + 86400, start + 2 * 86400,
            ADMIN_PK))
        program = self.deploy("subaccount")
        beacon = self.deploy("beacon", program, manager.address)
        implementation = self.deploy("registry")
        initialize = self.w3.eth.contract(abi=_artifact("registry")["abi"]).encode_abi(
            "initialize", args=[competition.address, beacon, "0x" + "00" * 20])
        proxy = self.deploy("proxy", implementation, manager.address, initialize)
        self.send(manager, competition.functions.setSubaccountRegistry(proxy))
        self.token, self.competition = token, competition
        self.oracle, self.scoring = oracle.address, scoring
        self.registry = self.contract("registry", proxy)
        for owner in ("alice", "bob"):
            self.send(manager, token.functions.transfer(self.keys[owner].address, 5_000 * units))

    # ── The owner's side ──────────────────────────────────────────────────────────────────────

    def create_subaccount(self, owner):
        """A new subaccount of ``owner``, from its creation event."""
        receipt = self.send(self.keys[owner], self.registry.functions.createSubaccount())
        (event,) = self.registry.events.SubaccountCreated().process_receipt(receipt,
                                                                            errors=_DISCARD)
        return event.args.subaccount

    def fund(self, owner, subaccount, tokens):
        """Approves exactly ``tokens`` to the registry, then funds ``subaccount`` with them."""
        units = tokens * 10**6
        self.send(self.keys[owner], self.token.functions.approve(self.registry.address, units))
        self.send(self.keys[owner],
                  self.contract("subaccount", subaccount).functions.fund(units))

    def link(self, owner, text):
        """The owner's wallet sends ``linkDelegate`` for the link string ``text``."""
        self.send(self.keys[owner], owner_side.link_call(
            self.registry, self.keys[owner].address, text, self.chain_id))

    def api(self, name, **more):
        """The SDK with ``name``'s key."""
        more.setdefault("chain_id", self.chain_id)
        if "competition_address" not in more:
            more.setdefault("registry_address", self.registry.address)
        return YiedlAPI(self.url, more.pop("competition_address", self.competition.address),
                        signer=LocalKeySigner(self.keys[name].key), **more)


_DISCARD = __import__("web3.logs", fromlist=["DISCARD"]).DISCARD


@pytest.fixture(scope="module")
def local():
    """A fresh anvil with the contracts deployed."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    with subprocess.Popen(["anvil", "--port", str(port), "--silent"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
        url = f"http://127.0.0.1:{port}"
        for _ in range(50):
            try:
                if Web3(Web3.HTTPProvider(url)).is_connected():
                    break
            except Exception:  # pylint: disable=broad-exception-caught
                pass
            time.sleep(0.1)
        try:
            made = Local(url)
            multicall3.install(made.w3)  # anvil starts without it; HyperEVM has it
            made.setup()
            yield made
        finally:
            process.terminate()
            process.wait(timeout=10)


def test_link_status_and_submissions_against_the_contracts(local, monkeypatch, capsys):  # pylint: disable=too-many-statements
    """The participant's whole path on the real contracts: not linked; a link string pasted by
    the owner; the status by owner number; a submission and its withdrawal through a
    subaccount; another owner's key side by side; a stolen string caught by the record; a
    revocation; a scoring engine that changed."""
    w3 = local.w3
    first, second = local.create_subaccount("alice"), local.create_subaccount("alice")
    bobs = local.create_subaccount("bob")
    local.fund("alice", second, 500)
    local.fund("bob", bobs, 300)
    charlie = local.api("charlie", subaccount=2)
    assert charlie.status()["linked"] is False

    # The link: one string from the SDK, pasted by the owner. Nothing goes back into the SDK.
    text = charlie.make_link_string().text
    local.link("alice", text)
    status = charlie.status()
    assert (status["linked"], status["owner_number"], status["owner"]) == (
        True, 1, local.keys["alice"].address)
    assert [(s["number"], s["address"], s["free"], s["submitted"])
            for s in status["subaccounts"]] == [(1, first, 0, False), (2, second, 500, False)]
    assert f"wallet {local.keys['alice'].address}" in capsys.readouterr().err
    with pytest.raises(Exception):  # the string is used up: the registry refuses it again
        local.link("bob", text)

    # Submitting and withdrawing through subaccount 2, signed by the delegate key. Only the held
    # assets are sent, at most maxHeldAssets of them: 0 until the manager sets it.
    predictions = {"BTC": 0.1, "ETH": -0.1, "SOL": 0}
    with pytest.raises(ValueError, match="maxHeldAssets is 0"):
        charlie.upload_predictions(predictions=predictions, stake=200)
    local.send(local.manager, local.competition.functions.setMaxHeldAssets(1))
    with pytest.raises(ValueError, match="holds 2 assets .* at most 1"):
        charlie.upload_predictions(predictions=predictions, stake=200)
    # The contract draws the line where the SDK does: two held assets refused, one taken.
    round_num = charlie.get_current_round()
    public = charlie.competition.round(round_num).public_key
    for values, refused in (([E18 // 10, -E18 // 10, 0], True), ([E18 // 10, 0, 0], False)):
        sealed = seal(second, round_num, values, public, assets=3)
        data = "0x" + client.calldata(client.SUBMIT, round_num, sealed.submission_hash,
                                      sealed.sealed_key, sealed.encrypted_prediction,
                                      sealed.request_id, 200 * 10**6).hex()
        call = {"from": local.keys["charlie"].address, "to": second, "data": data}
        if refused:
            with pytest.raises(ContractCustomError) as reverted:
                w3.eth.call(call)
            assert reverted.value.data == "0x" + keccak(text="InvalidEncryptedPayloadLength()")[
                :4].hex()
        else:
            w3.eth.call(call)
    local.send(local.manager, local.competition.functions.setMaxHeldAssets(2))
    tx = charlie.upload_predictions(predictions=predictions, stake=200)
    sent = w3.eth.get_transaction(tx)
    assert (sent["from"], sent["to"], sent["value"]) == (local.keys["charlie"].address, second, 0)
    assert charlie.get_balance() == {"free": 300, "locked": 200}
    assert charlie.status()["subaccounts"][1]["submitted"] is True
    charlie.withdraw_submission()
    assert charlie.get_balance() == {"free": 500, "locked": 0}

    # Bob's key, side by side: it sees Bob's subaccount only, and Charlie never sees it.
    dave = local.api("dave")
    local.link("bob", dave.make_link_string().text)
    assert [s["address"] for s in dave.get_subaccounts()] == [bobs]
    assert bobs not in [s["address"] for s in charlie.get_subaccounts()]
    dave.upload_predictions(predictions=predictions, stake=100)

    # A string that went elsewhere: Charlie leaves Alice, and Bob uses a new string of his.
    charlie.remove_self_as_delegate()
    assert charlie.status()["linked"] is False
    local.send(local.keys["bob"], local.registry.functions.removeDelegate())
    local.link("bob", charlie.make_link_string().text)
    for action in (charlie.status, lambda: charlie.upload_predictions(predictions=predictions)):
        with pytest.raises(OwnerChanged, match="now linked to owner 2"):
            action()
    assert charlie.forget_owner() == (1, local.keys["alice"].address)
    assert [s["address"] for s in charlie.get_subaccounts()] == [bobs]

    # A revocation: the registry's nonce passes every statement signed, and a string made
    # before it no longer links.
    unused = charlie.make_link_string().text
    done = charlie.revoke_link_offers()
    assert done["nonce"] > done["highest_signed"] and len(done["transactions"]) == 1
    with pytest.raises(Exception):
        local.link("alice", unused)

    # Built in with its scoring engine and oracle but no upgrade record (this chain has no
    # Safe or proxies: test_upgrades_local_chain.py has them): the engine and the oracle
    # pass and the missing record stops the submission; another engine stops it first.
    def built_in(engine):
        deployment = deployments.Deployment(
            local.competition.address, local.registry.address, local.token.address, 6, engine,
            local.oracle)
        monkeypatch.setattr(deployments, "BUILT_IN", {local.chain_id: {
            "updown": deployment, "neutral": deployment}})
        return YiedlAPI(local.url, signer=LocalKeySigner(local.keys["charlie"].key),
                        chain_id=local.chain_id, competition_type="updown")

    with pytest.raises(UpgradeChanged, match="carries no upgrade record"):
        built_in(local.scoring).upload_predictions(predictions=predictions, stake=100)
    with pytest.raises(SigningRefused, match="scoring engine is now"):
        built_in(local.oracle).upload_predictions(predictions=predictions, stake=100)
    charlie.remove_self_as_delegate()
    with pytest.raises(NotLinked):
        charlie.upload_predictions(predictions=predictions)
    assert client.REVOKE_LINK_OFFERS[0] == "revokeLinkOffers()"


def test_neutral_refuses_exactly_what_its_engine_scores_zero(local):
    """The Neutral scoring engine itself, called on the lists the SDK builds: the prediction at
    its tolerance scores, one unit (1e-18) further is scored 0 by the engine and refused by the
    SDK. A prediction holding nothing scores 0 in both engines."""
    neutral = local.contract("neutral", local.deploy("neutral"))
    updown = local.contract("scoring", local.scoring)
    assert neutral.functions.zeroSumRelativeTolerance().call() == payload.NEUTRAL_TOLERANCE
    assert neutral.functions.precision().call() == payload.ENGINE_PRECISION
    symbols = ["BTC", "ETH", "SOL"]
    start, end = [4 * 10**12] * 3, [44 * 10**11, 36 * 10**11, 4 * 10**12]  # +10%, -10%, flat
    # A total of 0.5 allows a sum of 0.0005.
    at = {"BTC": Decimal("0.25025"), "ETH": Decimal("-0.24975")}
    over = {"BTC": Decimal("0.250250000000000001"), "ETH": Decimal("-0.24975")}

    def score(engine, values):
        return engine.functions.computeScore(values, start, end).call()

    assert score(neutral, payload.build(at, symbols, competition="neutral")) == 5 * 10**16
    over_values = payload.build(over, symbols)  # as UpDown builds it: not refused there
    assert score(neutral, over_values) == 0 and score(updown, over_values) > 0
    with pytest.raises(ValueError, match="do not cancel out"):
        payload.build(over, symbols, competition="neutral")
    for engine in (neutral, updown):
        assert score(engine, [0, 0, 0]) == 0
        assert score(engine, [0, MISSING, 0]) == 0


def test_the_delegate_creates_subaccounts_up_to_the_cap_and_moves_between_them(local):  # pylint: disable=too-many-locals
    """The registry's subaccount additions (contracts 656e6f6): Frank, Erin's delegate,
    creates her subaccounts up to the cap of 20 and is refused the 21st, by the SDK before
    sending and by the contract; moves free balance between two of hers, alone and in a list;
    and a move naming Gina's subaccount is refused by the SDK and by the contract, by name."""
    units = 10**6
    for owner in ("erin", "gina"):
        local.send(local.manager, local.token.functions.transfer(local.keys[owner].address,
                                                                  1_000 * units))
    erins_first = local.create_subaccount("erin")
    ginas = local.create_subaccount("gina")
    local.fund("erin", erins_first, 100)
    frank = local.api("frank")
    local.link("erin", frank.make_link_string().text)
    status = frank.status()
    assert (status["owner_number"], status["subaccounts_created"], status["max_subaccounts"]) == (
        frank.competition.owner_of_delegate(local.keys["frank"].address)[0], 1, 20)
    owner_number = status["owner_number"]

    # Up to the cap, each one Erin's, as if she had made it.
    made = [frank.create_subaccount() for _ in range(19)]
    assert [m["number"] for m in made] == list(range(2, 21))
    listed = local.registry.functions.getSubaccountsOfOwner(owner_number, 0, 100).call()[0]
    assert listed == [erins_first] + [m["address"] for m in made]
    assert {local.registry.functions.ownerOf(a).call() for a in listed} == {
        local.keys["erin"].address}
    assert (frank.get_subaccounts().created, frank.get_subaccounts().max_subaccounts) == (20, 20)
    sent_before = local.w3.eth.get_transaction_count(local.keys["frank"].address)
    with pytest.raises(SubaccountRefused, match="owner .* has 20 subaccounts .* the most the "
                                                "registry allows \\(20\\); nothing was sent"):
        frank.create_subaccount()
    assert local.w3.eth.get_transaction_count(local.keys["frank"].address) == sent_before
    with pytest.raises(ContractCustomError) as refused:
        local.registry.functions.createSubaccountFor(owner_number).call(
            {"from": local.keys["frank"].address})
    assert refused.value.data[:10] == "0x" + keccak(
        text="TooManySubaccounts(uint32,uint256)")[:4].hex()

    # Moves between two of Erin's subaccounts, by number: no subaccount needs choosing first.
    moved = frank.move(1, 2, 30)
    assert (moved["free"][1], moved["free"][2]) == (70, 30)
    moved = frank.move_many([(1, 3, "10.5"), (3, 2, "10.5")])
    assert (moved["free"][1], moved["free"][2], moved["free"][3]) == (Decimal("59.5"),
                                                                       Decimal("40.5"), 0)
    assert local.competition.functions.balances(listed[1]).call() == 40_500_000
    with pytest.raises(SubaccountRefused, match="has 59.5 free at that point"):
        frank.move(1, 2, 60)

    # Gina's subaccount: not Erin's, by the chain's own record, and the contract agrees.
    with pytest.raises(SubaccountRefused, match=f"{ginas} is not a subaccount of owner "
                                                f"{owner_number}"):
        frank.competition.move_balances([(erins_first, ginas, units)], owner_number)
    with pytest.raises(ContractCustomError) as refused:
        local.registry.functions.moveBalances([erins_first], [ginas], [units]).call(
            {"from": local.keys["frank"].address})
    assert refused.value.data[:10] == "0x" + keccak(
        text="NotSubaccountOfOwner(address,uint32)")[:4].hex()
    assert local.competition.functions.balances(ginas).call() == 0
