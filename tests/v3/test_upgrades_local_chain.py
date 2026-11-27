"""The upgrade checks against the real contracts on a local anvil chain: the competition and the
registry behind their transparent proxies, whose administrators are owned by the Safe, and the
subaccounts' beacon, owned by the Safe too, all from the contract repository's build, as
``test_contracts_local_chain.py`` reads it (``YIEDL_CONTRACTS_REPO``). An upgrade is one Safe
transaction and takes effect at once.

The Safe is a stand-in (``contracts/SafeStandIn.sol``): no Safe build is at hand, so the reads of
the Safe's owners, modules and guard are checked here against that stand-in only, not against the
Safe's own code. The stand-in has no threshold at all: a read of it would fail.
"""
# pylint: disable=redefined-outer-name,protected-access
import json
import socket
import subprocess
import time
from pathlib import Path

import pytest
from eth_account import Account
from web3 import Web3

import multicall3  # pylint: disable=import-error
from test_contracts_local_chain import ADMIN_PK, REPO, Local, _artifact  # pylint: disable=import-error
from yiedl.v3 import UpgradeChanged, upgrades

pytestmark = pytest.mark.skipif(not REPO, reason="set YIEDL_CONTRACTS_REPO to run")

ZERO = "0x" + "00" * 20
_MORE = {
    "proxy_admin": "contracts/v3-subaccounts/out/ProxyAdmin.sol/ProxyAdmin.json",
}


def _more(name):
    artifact = json.loads((Path(REPO) / _MORE[name]).read_text("utf-8"))
    return {"abi": artifact["abi"], "bytecode": artifact["bytecode"]["object"]}


def _safe_artifact():
    return json.loads((Path(__file__).parent / "vectors" / "safe-stand-in.json").read_text())


class Upgradeable(Local):  # pylint: disable=too-many-instance-attributes
    """The contracts deployed as on production: every upgrade right born owned by the Safe."""

    def deploy_with(self, artifact, *args):
        """Deploys ``artifact``; its address."""
        contract = self.w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"])
        return self.send(self.manager, contract.constructor(*args))["contractAddress"]

    def setup(self):  # pylint: disable=too-many-locals
        units, manager = 10**6, self.manager
        self.signers = [Account.create() for _ in range(2)]  # pylint: disable=no-value-for-parameter
        for account in self.signers:
            self.w3.provider.make_request("anvil_setBalance", [account.address, hex(10**20)])
        safe_artifact = _safe_artifact()
        self.safe = self.w3.eth.contract(
            address=self.deploy_with(safe_artifact, [a.address for a in self.signers]),
            abi=safe_artifact["abi"])
        safe = self.safe.address
        token = self.contract("token", self.deploy("token"))
        oracle = self.contract("oracle", self.deploy("oracle"))
        scoring = self.deploy("scoring")
        self.send(manager, token.functions.initialize("YIEDL (test)", "YIEDL", 10**9 * units,
                                                      manager.address))
        program = self.deploy("competition")
        abi = _artifact("competition")["abi"]
        data = self.w3.eth.contract(abi=abi).encode_abi("initialize", args=[
            token.address, oracle.address, scoring, 100 * units, 259200, 0])
        competition = self.contract("competition", self.deploy("proxy", program, safe, data))
        for role in ("ROLE_OPERATOR", "ROLE_MANAGER", "ROLE_TREASURER"):
            self.send(manager, competition.functions.grantRole(
                getattr(competition.functions, role)().call(), manager.address))
        self.send(manager, competition.functions.setMaxHeldAssets(20))
        self.send(manager, token.functions.approve(competition.address, 10_000 * units))
        self.send(manager, competition.functions.fundPool(10_000 * units))
        self.send(manager, competition.functions.registerAssets(
            [s.ljust(8, b"\0") for s in (b"BTC", b"ETH", b"SOL")]))
        start = self.w3.eth.get_block("latest")["timestamp"] - 50
        for when in (start, start + 86400):
            self.send(manager, oracle.functions.setPrices([0, 1, 2], when, [4 * 10**12] * 3))
            self.send(manager, oracle.functions.lockPrices([0, 1, 2], when))
        self.send(manager, competition.functions.openChallenge(
            [0, 1, 2], 500 * units, start + 3600, start, start + 86400, start + 2 * 86400,
            ADMIN_PK))
        subaccount_program = self.deploy("subaccount")
        beacon = self.deploy("beacon", subaccount_program, safe)
        registry_program = self.deploy("registry")
        data = self.w3.eth.contract(abi=_artifact("registry")["abi"]).encode_abi(
            "initialize", args=[competition.address, beacon, ZERO])
        registry = self.deploy("proxy", registry_program, safe, data)
        self.send(manager, competition.functions.setSubaccountRegistry(registry))
        self.token, self.competition = token, competition
        self.oracle, self.scoring = oracle.address, scoring
        self.registry = self.contract("registry", registry)
        for owner in ("alice", "bob"):
            self.send(manager, token.functions.transfer(self.keys[owner].address, 5_000 * units))
        self.programs = upgrades.Programs(
            competition.address, registry, self.slot(competition.address, upgrades.ADMIN_SLOT),
            self.slot(registry, upgrades.ADMIN_SLOT), program, registry_program, beacon,
            subaccount_program)

    def add_neutral(self):
        """A second competition's upgradeable parts (its proxy, its registry's proxy and its
        subaccounts' beacon, all three rights born owned by the Safe), so that the record
        carries all six rights."""
        safe, competition_abi = self.safe.address, _artifact("competition")["abi"]
        program = self.deploy("competition")
        data = self.w3.eth.contract(abi=competition_abi).encode_abi("initialize", args=[
            self.token.address, self.oracle, self.scoring, 100 * 10**6, 259200, 0])
        competition = self.deploy("proxy", program, safe, data)
        subaccount_program = self.deploy("subaccount")
        beacon = self.deploy("beacon", subaccount_program, safe)
        registry_program = self.deploy("registry")
        data = self.w3.eth.contract(abi=_artifact("registry")["abi"]).encode_abi(
            "initialize", args=[competition, beacon, ZERO])
        registry = self.deploy("proxy", registry_program, safe, data)
        self.neutral = upgrades.Programs(
            competition, registry, self.slot(competition, upgrades.ADMIN_SLOT),
            self.slot(registry, upgrades.ADMIN_SLOT), program, registry_program, beacon,
            subaccount_program)

    def slot(self, address, slot):
        """The address held in a storage slot."""
        return Web3.to_checksum_address(self.w3.eth.get_storage_at(address, slot)[-20:])

    def record(self, **changes):
        """The upgrade record of this chain as deployed, with ``changes``."""
        competitions = {"updown": self.programs}
        if getattr(self, "neutral", None):
            competitions["neutral"] = self.neutral
        fields = {"chain_id": self.chain_id, "safe": self.safe.address,
                  "safe_owners": tuple(a.address for a in self.signers), "safe_guard": ZERO,
                  "safe_module_guard": ZERO, "competitions": competitions}
        return upgrades.UpgradeState(**{**fields, **changes})

    def safe_does(self, to, data):
        """The Safe calls ``to`` with ``data``, as one of its transactions."""
        self.send(self.signers[0], self.safe.functions.exec(to, data))


@pytest.fixture()
def chain():
    """A fresh anvil with the upgradeable contracts deployed, per test: the first test changes
    the Safe."""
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
            made = Upgradeable(url)
            multicall3.install(made.w3)
            made.setup()
            yield made
        finally:
            process.terminate()
            process.wait(timeout=10)


def test_the_upgrade_checks_on_the_real_contracts(chain, capsys):  # pylint: disable=too-many-locals
    """A submission passes the reads of the real proxies, administrators and beacon owned by the
    Safe. An upgrade by the Safe takes effect at once and stops the next submission, naming the
    new program; a record that carries it lets submissions through again. The same for the
    subaccounts' program, and for the Safe's own settings. A withdrawal goes on throughout."""
    alices = chain.create_subaccount("alice")
    chain.fund("alice", alices, 1_000)
    predictions = {"BTC": 0.1, "ETH": -0.1, "SOL": 0}

    def charlie(record):
        return chain.api("charlie", upgrade_state=record)

    chain.link("alice", charlie(chain.record()).make_link_string().text)
    charlie(chain.record()).upload_predictions(predictions=predictions, stake=200)
    assert charlie(chain.record()).upgrades() == {"checked": True, "differences": []}

    # The Safe upgrades the competition's program: one transaction, effective at once.
    replacement = chain.deploy("competition")
    proxy_admin = chain.w3.eth.contract(address=chain.programs.competition_admin,
                                        abi=_more("proxy_admin")["abi"])
    assert proxy_admin.functions.owner().call() == chain.safe.address
    chain.safe_does(chain.programs.competition_admin, proxy_admin.encode_abi(
        "upgradeAndCall", args=[chain.competition.address, replacement, b""]))
    assert chain.slot(chain.competition.address, upgrades.IMPLEMENTATION_SLOT) == replacement
    with pytest.raises(UpgradeChanged, match=f"competition's program is now {replacement}"):
        charlie(chain.record()).upload_predictions(predictions=predictions, stake=200)
    charlie(chain.record()).withdraw_submission()
    assert f"program is now {replacement}" in capsys.readouterr().err
    programs = upgrades.Programs(**{**vars(chain.programs),
                                    "competition_implementation": replacement})
    chain.programs = programs
    charlie(chain.record()).upload_predictions(predictions=predictions, stake=200)

    # The Safe upgrades the subaccounts' program through the beacon.
    new_subaccount = chain.deploy("subaccount")
    beacon = chain.w3.eth.contract(address=programs.beacon,
                                   abi=_artifact("beacon")["abi"])
    assert beacon.functions.owner().call() == chain.safe.address
    chain.safe_does(programs.beacon, beacon.encode_abi("upgradeTo", args=[new_subaccount]))
    with pytest.raises(UpgradeChanged, match=f"subaccounts' program is now {new_subaccount}"):
        charlie(chain.record()).upload_predictions(predictions=predictions, stake=200)

    # The Safe hands the right to upgrade the registry to another address.
    chain.programs = upgrades.Programs(**{**vars(programs),
                                          "subaccount_implementation": new_subaccount})
    dave = chain.keys["dave"].address
    registry_admin = chain.w3.eth.contract(address=programs.registry_admin,
                                           abi=_more("proxy_admin")["abi"])
    chain.safe_does(programs.registry_admin,
                    registry_admin.encode_abi("transferOwnership", args=[dave]))
    with pytest.raises(UpgradeChanged, match=f"subaccount registry is held by {dave}, not the "
                                             f"Safe {chain.safe.address}"):
        charlie(chain.record()).upload_predictions(predictions=predictions, stake=200)
    chain.send(chain.keys["dave"],
               registry_admin.functions.transferOwnership(chain.safe.address))
    charlie(chain.record()).upload_predictions(predictions=predictions, stake=200)

    # The Safe's own settings, on the stand-in: a module, a guard, another owner.
    for function, argument, said in (
        ("enableModule", dave, "the Safe has modules enabled"),
        ("setGuard", dave, "the Safe's transaction guard is now"),
        ("addOwner", dave, "the Safe's owners are now"),
    ):
        chain.send(chain.signers[0], getattr(chain.safe.functions, function)(argument))
        with pytest.raises(UpgradeChanged, match=said):
            charlie(chain.record()).upload_predictions(predictions=predictions, stake=200)
    charlie(chain.record()).withdraw_submission()
    assert "Going on with the withdrawal" in capsys.readouterr().err


def test_a_built_in_competition_is_held_to_its_built_in_record(chain, monkeypatch):
    """Built in, with the record of this chain built in: a submission passes the reads of the
    real contracts; the same with a record that carries another list of the Safe's owners is a
    difference."""
    from yiedl.v3 import LocalKeySigner, YiedlAPI, deployments  # pylint: disable=import-outside-toplevel

    entry = deployments.Deployment(chain.competition.address, chain.registry.address,
                                   chain.token.address, 6, chain.scoring, chain.oracle)
    other = deployments.Deployment(*["0x" + f"{i:02x}" * 20 for i in (0xe1, 0xe2)],
                                   chain.token.address, 6, chain.scoring, chain.oracle)
    predictions = {"BTC": 0.1, "ETH": -0.1, "SOL": 0}
    bobs = chain.create_subaccount("bob")
    chain.fund("bob", bobs, 300)
    chain.link("bob", chain.api("dave", upgrade_state=chain.record()).make_link_string().text)
    monkeypatch.setattr(deployments, "BUILT_IN", {chain.chain_id: {
        "updown": entry, "neutral": other}})
    for record, ok in ((chain.record(), True),
                       (chain.record(safe_owners=(chain.signers[0].address,)), False)):
        monkeypatch.setattr(deployments, "UPGRADES", {chain.chain_id: record})
        api = YiedlAPI(chain.url, signer=LocalKeySigner(chain.keys["dave"].key),
                       chain_id=chain.chain_id, competition_type="updown")
        if ok:
            api.upload_predictions(predictions=predictions, stake=100)
        else:
            with pytest.raises(UpgradeChanged, match="the Safe's owners are now"):
                api.upload_predictions(predictions=predictions, stake=100)


def test_after_the_rights_are_given_up_nobody_may_hold_them(chain):  # pylint: disable=too-many-locals
    """The Safe gives up all six upgrade rights (``renounceOwnership`` on the four proxy
    administrators and the two beacons), one by one. With five given up, the record that says
    all six are is refused, naming the one the Safe still holds. With all six, it lets a
    submission through and the Safe's record is refused; the Safe's later owners, modules and
    guard change nothing."""
    chain.add_neutral()
    bobs = chain.create_subaccount("bob")
    chain.fund("bob", bobs, 300)
    predictions = {"BTC": 0.1, "ETH": -0.1, "SOL": 0}

    def submit(record):
        return chain.api("dave", upgrade_state=record).upload_predictions(
            predictions=predictions, stake=100)

    chain.link("bob", chain.api("dave", upgrade_state=chain.record()).make_link_string().text)
    old = chain.record()
    renounced = chain.record(safe=ZERO, safe_owners=())
    assert renounced.renounced and upgrades.problems(renounced) == []
    submit(old)
    with pytest.raises(UpgradeChanged, match=f"held by {chain.safe.address}, not nobody: the "
                                             "rights were given up"):
        submit(renounced)

    ownable = _more("proxy_admin")["abi"]
    rights = [p for programs in (chain.programs, chain.neutral) for p in (
        programs.competition_admin, programs.registry_admin, programs.beacon)]
    for right in rights:
        contract = chain.w3.eth.contract(address=right, abi=ownable)
        assert contract.functions.owner().call() == chain.safe.address
        chain.safe_does(right, contract.encode_abi("renounceOwnership"))
        if right == rights[-2]:  # five given up, the Neutral beacon still held by the Safe
            with pytest.raises(UpgradeChanged, match=(
                    f"the right to upgrade the Neutral subaccounts \\(their beacon\\) is held by "
                    f"{chain.safe.address}, not nobody")) as raised:
                submit(renounced)
            assert str(raised.value).count("is held by") == 1
    for right in rights:
        assert chain.w3.eth.contract(address=right, abi=ownable).functions.owner().call() == ZERO

    submit(renounced)
    with pytest.raises(UpgradeChanged, match=f"is held by {ZERO}, not the Safe "
                                             f"{chain.safe.address}"):
        submit(old)
    dave = chain.keys["dave"].address
    for function in ("addOwner", "enableModule", "setGuard"):
        chain.send(chain.signers[0], getattr(chain.safe.functions, function)(dave))
    submit(renounced)
    assert chain.api("dave", upgrade_state=renounced).upgrades() == {
        "checked": True, "differences": []}
