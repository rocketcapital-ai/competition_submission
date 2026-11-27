"""A scripted JSON-RPC on chain 999 for the v3 tests: the competition, its subaccount registry, the
subaccounts and the token, each answering at its own address, so that the real web3 stack encodes,
checks and signs as it would against a node. It records what is broadcast."""
# pylint: disable=protected-access
import time

import requests
import pytest
from eth_abi import decode, encode
from eth_account import Account
from eth_utils import function_abi_to_4byte_selector, keccak
from web3 import Web3

from yiedl.v3 import client, crypto, upgrades

# anvil's public test accounts 10 and 11: never real wallets
DELEGATE_KEY = "0xf214f2b2cd398c806f84e317254e0f0b801d0643303237d97a22a48e01628897"
STRANGER_KEY = "0x701b615bbdfb9de65240bc28bd21bbc0d996645a3dd57e7b12bc2bdf6f192c82"
DELEGATE = Account.from_key(DELEGATE_KEY).address  # pylint: disable=no-value-for-parameter
STRANGER = Account.from_key(STRANGER_KEY).address  # pylint: disable=no-value-for-parameter


def _address(byte: str) -> str:
    return Web3.to_checksum_address("0x" + byte * 20)


COMPETITION, REGISTRY, TOKEN = _address("33"), _address("3a"), _address("44")
OTHER_COMPETITION, OTHER_REGISTRY = _address("3e"), _address("3f")
OWNER, OTHER_OWNER = _address("0a"), _address("0b")
SUB1, SUB2, OTHER_OWNERS_SUB = _address("51"), _address("52"), _address("53")
FOREIGN_SUB = _address("5f")  # a subaccount of the other competition
WALLET = _address("77")  # a plain address, no contract
ENGINE, ORACLE = _address("e1"), _address("e2")  # the competition's scoring engine and oracle
ZERO = "0x" + "00" * 20
# The upgrade settings: the Safe that holds the upgrade rights, its owners, and the competition's
# upgradeable parts.
SAFE = _address("5a")
SAFE_OWNERS = (_address("0c"), _address("0d"))
COMPETITION_ADMIN, REGISTRY_ADMIN = _address("c1"), _address("c2")
COMPETITION_PROGRAM, REGISTRY_PROGRAM = _address("c3"), _address("c4")
BEACON, SUBACCOUNT_PROGRAM = _address("c5"), _address("c6")
NEW_PROGRAM, INTRUDER = _address("c7"), _address("c8")
ROUND = 7
SYMBOLS = ["BTC", "ETH"]
PUBLIC_KEY = (lambda p: bytes([2 + (p[-1] & 1)]) + p[:32])(  # a compressed public key
    Account.from_key(DELEGATE_KEY)._key_obj.public_key.to_bytes())  # pylint: disable=no-value-for-parameter


def _table(abi) -> dict:
    return {function_abi_to_4byte_selector(e).hex(): e for e in abi if e["type"] == "function"}


_ABIS = {
    "competition": _table(client.competition_abi()),
    "registry": _table(client.registry_abi()),
    "subaccount": _table(client.subaccount_abi()),
    "token": _table(client._ERC20_ABI),
    "oracle": _table(client.oracle_abi()),
}


class Reverted(Exception):
    """A call the scripted chain answers with a revert carrying ``data``, as a node does."""

    def __init__(self, data: bytes, message: str):
        super().__init__(message)
        self.data, self.message = data, message


def revert_with(reason: str) -> Reverted:
    """A ``require``/``revert`` with ``reason``: ``Error(string)``."""
    return Reverted(bytes.fromhex("08c379a0") + encode(["string"], [reason]),
                    f"execution reverted: {reason}")


def _type(entry):
    if entry["type"].startswith("tuple"):
        inner = ",".join(_type(c) for c in entry["components"])
        return f"({inner}){entry['type'][5:]}"
    return entry["type"]


def _default(output):  # pylint: disable=too-many-return-statements
    kind = output["type"]
    if kind == "tuple":
        return tuple(_default(c) for c in output["components"])
    if kind.endswith("[]"):
        return []
    if kind.startswith(("uint", "int")):
        return 0
    if kind == "address":
        return ZERO
    if kind == "bool":
        return True
    if kind.startswith("bytes"):
        return b"\0" * int(kind[5:] or 0)
    return "TKN"


class ScriptedRPC:  # pylint: disable=too-many-instance-attributes,too-few-public-methods
    """Answers JSON-RPC as told: chain, fees, gas, reverts, and the contracts' state. Records what
    is broadcast, and each contract call as (contract, function)."""

    def __init__(self, **settings):
        self.chain, self.base, self.tip, self.gas, self.nonce = 999, 10**8, 10**7, 120_000, 5
        self.reverts = self.receipt_error = self.send_lost = self.send_hash = None
        self.registry_named = REGISTRY  # what the competition names as its registry
        self.registry_competition = COMPETITION  # what the registry names as its competition
        self.owners = {OWNER: [SUB1, SUB2], OTHER_OWNER: [OTHER_OWNERS_SUB]}
        self.delegates = {OWNER: DELEGATE}
        self.free = {SUB1: 10 * 10**6, SUB2: 20 * 10**6}
        self.locked = {SUB2: 5 * 10**6}
        self.submitted = {(ROUND, SUB2)}  # (round, subaccount) with a submission
        self.time = int(time.time())  # the latest block's time
        self.link_nonces = {}  # (registry, key) -> the key's link-statement nonce there
        self.engine, self.oracle = ENGINE, ORACLE
        # A lying node: another owner for every key (number, wallet), another nonce, or another
        # digest than the registry's.
        self.owner_lie = self.nonce_lie = self.digest_lie = None
        self.hash_lie = None  # another commitment than the contract's
        self.max_held = 20  # the competition's maxHeldAssets
        self.symbols_lie = None  # other symbols than the round's assets
        self.listed = {}  # owner number -> the list the node gives instead of the real one
        # The upgrade settings as the chain holds them; tests change them to make a difference.
        self.slots = {
            (COMPETITION, upgrades.ADMIN_SLOT): COMPETITION_ADMIN,
            (COMPETITION, upgrades.IMPLEMENTATION_SLOT): COMPETITION_PROGRAM,
            (REGISTRY, upgrades.ADMIN_SLOT): REGISTRY_ADMIN,
            (REGISTRY, upgrades.IMPLEMENTATION_SLOT): REGISTRY_PROGRAM,
            (SAFE, upgrades.SAFE_GUARD_SLOT): ZERO,
            (SAFE, upgrades.SAFE_MODULE_GUARD_SLOT): ZERO,
        }
        self.right_owners = {COMPETITION_ADMIN: SAFE, REGISTRY_ADMIN: SAFE, BEACON: SAFE}
        self.beacon_program, self.registry_beacon = SUBACCOUNT_PROGRAM, BEACON
        self.modules = []
        self.safe_owners = list(SAFE_OWNERS)
        self.multicalls = 0  # how many eth_call went to Multicall3
        self.multicall_lie = None  # a function changing the answers inside a multicall
        self.before_multicall = None  # a function changing the chain just before a multicall
        self.targets = []  # where each eth_call (in a multicall too) and storage read went
        # The rounds, when a test sets them: id -> (phase number, price reference start, end);
        # unset, only ROUND exists, open, with no times.
        self.round_times = None
        self.info_lie = None  # a function changing getChallengeInfoBatch's answer
        # The oracle: timestamp -> one price per asset id (by index); a timestamp missing is
        # undecided. Locked timestamps; a function changing getPrices' answer; another revert.
        self.oracle_prices, self.oracle_locked = {}, set()
        self.prices_lie = self.oracle_revert = None
        self.oracle_raw = None  # the raw answer to getPrices instead, as hex
        self.undecided_in_words = False  # "Price undecided" in the message only, with no data
        # The registry's cap on subaccounts per owner; None: a program that predates it, whose
        # maxSubaccounts reverts with no data (as staging3's does).
        self.max_subaccounts = 20
        self.hype = {}  # address -> the chain's coin it holds, in wei; one whole coin if not set
        self.created = 0  # subaccounts created through createSubaccountFor
        self.__dict__.update(settings)
        self.raw, self.fetched, self.calls, self.arguments = [], [], [], []

    def owner_of(self, subaccount):
        """The owner whose list holds ``subaccount``, or the zero address."""
        return next((o for o, subs in self.owners.items() if subaccount in subs), ZERO)

    def owner_number(self, wallet):
        """The owner's number: its place in ``owners``, from 1; 0 if none."""
        return list(self.owners).index(wallet) + 1 if wallet in self.owners else 0

    def owner_of_delegate(self, key):
        """The number and wallet of the owner whose delegate ``key`` is; 0 and zero if none."""
        if self.owner_lie is not None:
            return list(self.owner_lie)
        wallet = next((o for o, d in self.delegates.items() if d == key), None)
        return [self.owner_number(wallet), wallet] if wallet else [0, ZERO]

    def digest(self, registry, args):
        """The registry's own ``delegateLinkDigest``, as the contract computes it."""
        if self.digest_lie is not None:
            return [self.digest_lie]
        return [client.typed_data_digest(client.delegate_link_typed_data(
            self.chain, registry, *args))]

    def _sent(self, raw):
        """What a broadcast transaction does to the registry: a revocation moves the sender's
        nonce on; a delegate's removal of itself unlinks it; a creation adds a subaccount to the
        owner's list; a move moves free balance."""
        _, _, sender, to, fields = decoded(raw)
        data = bytes(fields["data"])
        if to == REGISTRY and data[:4] == keccak(text=client.CREATE_SUBACCOUNT_FOR[0])[:4]:
            (number,) = decode(["uint32"], data[4:])
            self.created += 1
            new = _address(f"{0x60 + self.created:02x}")
            self.owners[list(self.owners)[number - 1]].append(new)
        if to == REGISTRY and data[:4] == keccak(text=client.MOVE_BALANCES[0])[:4]:
            sources, targets, amounts = decode(client.MOVE_BALANCES[1], data[4:])
            for source, target, amount in zip(sources, targets, amounts):
                source, target = Web3.to_checksum_address(source), Web3.to_checksum_address(target)
                self.free[source] = self.free.get(source, 0) - amount
                self.free[target] = self.free.get(target, 0) + amount
        if to in (REGISTRY, OTHER_REGISTRY):
            if data == keccak(text="revokeLinkOffers()")[:4]:
                self.link_nonces[to, sender] = self.link_nonces.get((to, sender), 0) + 1
            if data == keccak(text="removeSelfAsDelegate()")[:4]:
                self.delegates = {o: d for o, d in self.delegates.items() if d != sender}
                self.link_nonces[to, sender] = self.link_nonces.get((to, sender), 0) + 1

    def _kind(self, to):
        to = Web3.to_checksum_address(to)
        if to in (COMPETITION, OTHER_COMPETITION):
            return "competition"
        if to in (REGISTRY, OTHER_REGISTRY):
            return "registry"
        if to == TOKEN:
            return "token"
        if to == ORACLE:
            return "oracle"
        if self.owner_of(to) != ZERO or to == FOREIGN_SUB:
            return "subaccount"
        return None  # a plain address: an empty answer

    def _answer(self, kind, to, name, args):  # pylint: disable=too-many-return-statements,too-many-branches
        to = Web3.to_checksum_address(to)
        ours =[s for subs in self.owners.values() for s in subs]
        if kind == "competition":
            answers = {
                "token": lambda: [TOKEN],
                "subaccountRegistry": lambda: [self.registry_named if to == COMPETITION
                                               else OTHER_REGISTRY],
                "isSubaccount": lambda: [args[0] in ours],
                "balances": lambda: [self.free.get(args[0], 0)],
                "totalLocked": lambda: [self.locked.get(args[0], 0)],
                "getBalances": lambda: [[self.free.get(a, 0) for a in args[0]]],
                "getTotalLocked": lambda: [[self.locked.get(a, 0) for a in args[0]]],
                "stakeThreshold": lambda: [10**6],
                "scoringEngine": lambda: [self.engine],
                "priceOracle": lambda: [self.oracle],
                "getOpenChallenges": lambda: [[ROUND] if args[0] == 0 else [], 1],
                "getAssetSymbols": lambda: [[s.encode().ljust(8, b"\0")
                                             for s in self.symbols_lie or SYMBOLS]],
                "getAdminPublicKeys": lambda: [[PUBLIC_KEY]],
                "computeSubmissionHash": lambda: [self.hash_lie or crypto.submission_hash(*args)],
                "maxHeldAssets": lambda: [self.max_held],
                "getLatestChallengeId": lambda: [max(self.round_times or [0])],
            }
            if name == "getSubmissionInfoBatch":
                entry = _ABIS["competition"][self._selector("competition", name)]
                empty = _default({"type": "tuple",
                                  "components": entry["outputs"][0]["components"]})
                return [[(b"\x01" * 32, *empty[1:]) if (args[0], a) in self.submitted else empty
                         for a in args[1]]]
            if name == "getChallengeInfoBatch":
                return [self._infos(args[0])]
            if name in answers:
                return answers[name]()
        if kind == "registry":
            owner_of = self.owner_of
            answers = {
                "competition": lambda: [self.registry_competition if to == REGISTRY
                                        else OTHER_COMPETITION],
                "isSubaccount": lambda: [owner_of(args[0]) != ZERO],
                "ownerOf": lambda: [owner_of(args[0])],
                "delegateOf": lambda: [self.delegates.get(args[0], ZERO)],
                "canSubmit": lambda: [owner_of(args[0]) != ZERO and args[1] != ZERO and args[1] in (
                    owner_of(args[0]), self.delegates.get(owner_of(args[0])))],
                "getSubaccounts": lambda: [
                    self.owners.get(args[0], [])[args[1]:args[1] + args[2]],
                    min(args[1] + args[2], len(self.owners.get(args[0], []))),
                ],
                "subaccountCount": lambda: [len(self.owners.get(args[0], []))],
                "ownerIdOf": lambda: [self.owner_number(args[0])],
                "ownerOfDelegate": lambda: self.owner_of_delegate(args[0]),
                "getSubaccountsOfOwner": lambda: [
                    self._of_owner(args[0])[args[1]:args[1] + args[2]],
                    min(args[1] + args[2], len(self._of_owner(args[0]))),
                ],
                "getSubaccountRecord": lambda: [self.owner_number(owner_of(args[0])), 1],
                "nonces": lambda: [self.link_nonces.get((to, args[0]), 0) if self.nonce_lie is None
                                   else self.nonce_lie],
                "delegateLinkDigest": lambda: self.digest(to, args),
                "beacon": lambda: [self.registry_beacon],
                "maxSubaccounts": self._max_subaccounts,
            }
            if name in answers:
                return answers[name]()
        if kind == "subaccount":
            foreign = to == FOREIGN_SUB
            answers = {
                "registry": lambda: [OTHER_REGISTRY if foreign else REGISTRY],
                "competition": lambda: [OTHER_COMPETITION if foreign else COMPETITION],
                "owner": lambda: [self.owner_of(to)],
            }
            if name in answers:
                return answers[name]()
        if kind == "token":
            if name == "decimals":
                return [6]
        if kind == "oracle":
            return self._oracle(name, args)
        return None

    def _infos(self, ids):
        """getChallengeInfoBatch's answer for ``ids``."""
        entry = _ABIS["competition"][self._selector("competition", "getChallengeInfoBatch")]
        components = entry["outputs"][0]["components"]
        infos = []
        for round_id in ids:
            info = list(_default({"type": "tuple", "components": components}))
            if self.round_times is None:
                info[0], info[1] = ids[0], 1
                times = (0, 0)
            elif round_id in self.round_times:
                info[0], (info[1], *times) = round_id, self.round_times[round_id]
            else:
                infos.append(tuple(info))  # no such round: all zero
                continue
            info[2] = list(range(len(SYMBOLS)))
            info[4], info[5], info[6] = 2**40, *times  # a deadline far ahead
            infos.append(tuple(info))
        return self.info_lie(ids, infos) if self.info_lie else infos

    def _oracle(self, name, args):
        """The price oracle: decided prices by timestamp, or "Price undecided"."""
        if name == "arePricesLocked":
            return [args[1] in self.oracle_locked]
        if name == "getPrices":
            if self.oracle_revert is not None:
                raise self.oracle_revert
            if args[1] not in self.oracle_prices:
                if self.undecided_in_words:
                    raise Reverted(None, "execution reverted: Price undecided")
                raise revert_with("Price undecided")
            prices = [self.oracle_prices[args[1]][i] for i in args[0]]
            return [self.prices_lie(prices) if self.prices_lie else prices]
        return None

    def _max_subaccounts(self):
        if self.max_subaccounts is None:
            raise Reverted(None, "execution reverted")
        return [self.max_subaccounts]

    def _of_owner(self, number):
        """Owner ``number``'s subaccounts, as the node gives them."""
        if number in self.listed:
            return self.listed[number]
        wallets = list(self.owners)
        return self.owners[wallets[number - 1]] if 0 < number <= len(wallets) else []

    @staticmethod
    def _selector(kind, name):
        return next(s for s, e in _ABIS[kind].items() if e["name"] == name)

    _UPGRADE_FUNCTIONS = {
        "owner()": ([], ["address"]),
        "implementation()": ([], ["address"]),
        "nonce()": ([], ["uint256"]),
        "getModulesPaginated(address,uint256)": (["address", "uint256"], ["address[]", "address"]),
        "getOwners()": ([], ["address[]"]),
        "getThreshold()": ([], ["uint256"]),
        "getCurrentBlockTimestamp()": ([], ["uint256"]),
    }

    def _upgrade_call(self, to, data):  # pylint: disable=too-many-return-statements
        """The Safe, the proxy administrators, the beacon and Multicall3's own clock, by
        selector; ``None`` for anything else. The Safe also answers its nonce and its threshold,
        which the SDK must never read."""
        signature = next((s for s in self._UPGRADE_FUNCTIONS
                          if keccak(text=s)[:4].hex() == data[2:10]), None)
        parts = {SAFE, COMPETITION_ADMIN, REGISTRY_ADMIN, BEACON, INTRUDER,
                 client.MULTICALL3, *self.right_owners}
        if signature is None or to not in parts:
            return None
        inputs, outputs = self._UPGRADE_FUNCTIONS[signature]
        decode(inputs, bytes.fromhex(data[10:]))  # a call that does not decode fails here
        name = signature.split("(")[0]
        self.calls.append(("upgrade", name))
        values = None
        if to == client.MULTICALL3 and name == "getCurrentBlockTimestamp":
            values = [self.time]
        elif name == "owner" and to in self.right_owners:
            values = [self.right_owners[to]]
        elif name == "implementation" and to == BEACON:
            values = [self.beacon_program]
        elif to == SAFE and name == "nonce":
            values = [3]
        elif to == SAFE and name == "getModulesPaginated":
            values = [self.modules, "0x" + "00" * 19 + "01"]
        elif to == SAFE and name == "getOwners":
            values = [self.safe_owners]
        elif to == SAFE and name == "getThreshold":
            values = [1]
        if values is None:
            return "0x"  # no such function there: an empty answer, as from an account
        return "0x" + encode(outputs, values).hex()

    def _multicall(self, data):
        """Multicall3's ``aggregate3``: each call answered as on its own, in one answer."""
        self.multicalls += 1
        if self.before_multicall is not None:
            self.before_multicall()
        (calls,) = decode(["(address,bool,bytes)[]"], bytes.fromhex(data[10:]))
        results = []
        for target, allow_failure, inner in calls:
            try:
                answer = self._call([{"to": Web3.to_checksum_address(target),
                                      "data": "0x" + bytes(inner).hex()}, "latest"])
            except Reverted:
                if not allow_failure:
                    raise
                results.append((False, b""))  # as Multicall3 answers a failed read
                continue
            results.append((True, bytes.fromhex(answer[2:])))
        if self.multicall_lie is not None:
            results = self.multicall_lie(calls, results)
        return "0x" + encode(["(bool,bytes)[]"], [results]).hex()

    def _call(self, params):
        to, data = params[0]["to"], params[0]["data"]
        to = Web3.to_checksum_address(to)
        self.targets.append(to)
        if to == client.MULTICALL3 and data[2:10] == keccak(
                text="aggregate3((address,bool,bytes)[])")[:4].hex():
            return self._multicall(data)
        upgrade = self._upgrade_call(to, data)
        if upgrade is not None:
            return upgrade
        kind = self._kind(to)
        if kind is None:
            return "0x"
        if kind == "oracle" and self.oracle_raw is not None:
            return self.oracle_raw
        entry = _ABIS[kind][data[2:10]]
        args = decode([_type(i) for i in entry["inputs"]], bytes.fromhex(data[10:]))
        args = [Web3.to_checksum_address(a) if isinstance(a, str) and a.startswith("0x")
                and len(a) == 42 else a for a in args]
        args = [[Web3.to_checksum_address(x) if isinstance(x, str) and len(x) == 42 else x
                 for x in a] if isinstance(a, (list, tuple)) else a for a in args]
        self.calls.append((kind, entry["name"]))
        self.arguments.append((kind, entry["name"], tuple(args)))
        values = self._answer(kind, to, entry["name"], args)
        if values is None:
            values = [_default(o) for o in entry["outputs"]]
        return "0x" + encode([_type(o) for o in entry["outputs"]], values).hex()

    def __call__(self, _provider, method, params):  # pylint: disable=too-many-return-statements,too-many-branches
        def ok(result):
            return {"jsonrpc": "2.0", "id": 1, "result": result}

        if method == "eth_chainId":
            return ok(hex(self.chain))
        if method == "eth_maxPriorityFeePerGas":
            return ok(hex(self.tip))
        if method == "eth_getBlockByNumber":
            zero = "0x" + "00" * 32
            return ok({"number": "0x10", "hash": "0x" + "11" * 32, "parentHash": zero,
                       "timestamp": hex(self.time), "gasLimit": hex(30_000_000), "gasUsed": "0x0",
                       "transactions": [], "miner": "0x" + "00" * 20, "difficulty": "0x0",
                       "extraData": "0x", "logsBloom": "0x" + "00" * 256, "size": "0x1",
                       "nonce": "0x0000000000000000", "sha3Uncles": zero, "stateRoot": zero,
                       "receiptsRoot": zero, "transactionsRoot": zero, "uncles": [],
                       "mixHash": zero, "baseFeePerGas": hex(self.base)})
        if method == "eth_blockNumber":
            return ok("0x10")
        if method == "eth_estimateGas":
            return ok(hex(self.gas))
        if method == "eth_getTransactionCount":
            return ok(hex(self.nonce))
        if method == "eth_getBalance":
            return ok(hex(self.hype.get(Web3.to_checksum_address(params[0]), 10**18)))
        if method == "eth_getCode":
            return ok("0x" if self._kind(params[0]) is None else "0x60016000")
        if method == "eth_getStorageAt":
            self.calls.append(("storage", params[1]))
            self.targets.append(Web3.to_checksum_address(params[0]))
            word = {(a, int(s, 16)): v for (a, s), v in self.slots.items()}.get(
                (Web3.to_checksum_address(params[0]), int(params[1], 16)), ZERO)
            return ok("0x" + "00" * 12 + word[2:].lower())
        if method == "eth_call":
            if self.reverts:
                return {"jsonrpc": "2.0", "id": 1, "error": self.reverts}
            try:
                return ok(self._call(params))
            except Reverted as revert:  # as HyperEVM's node answers one
                error = {"code": 3, "message": revert.message}
                if revert.data is not None:  # some nodes give the reason in words only
                    error["data"] = "0x" + revert.data.hex()
                return {"jsonrpc": "2.0", "id": 1, "error": error}
        if method == "eth_sendRawTransaction":
            self.raw.append(params[0])
            self._sent(params[0])
            if self.send_lost:
                raise requests.exceptions.ReadTimeout("no answer")
            return ok(self.send_hash or "0x" + keccak(hexstr=params[0]).hex())
        if method == "eth_getTransactionReceipt":
            if self.receipt_error:
                return {"jsonrpc": "2.0", "id": 1, "error": self.receipt_error}
            return ok({"status": "0x1", "transactionHash": params[0], "blockNumber": "0x10",
                       "blockHash": "0x" + "11" * 32, "transactionIndex": "0x0",
                       "gasUsed": "0x1", "cumulativeGasUsed": "0x1", "logs": [],
                       "logsBloom": "0x" + "00" * 256, "from": "0x" + "00" * 20,
                       "to": "0x" + "00" * 20, "contractAddress": None,
                       "effectiveGasPrice": "0x1", "type": "0x2"})
        raise AssertionError(f"unexpected {method}")


@pytest.fixture(name="rpc")
def rpc_fixture(monkeypatch):
    """Installs a scripted RPC; tests change its settings."""
    scripted = ScriptedRPC()

    def make_request(provider, method, params):
        return scripted(provider, method, params)

    def no_fetch(_session, method, url, *_args, **_kwargs):
        scripted.fetched.append((method, url))
        raise AssertionError(f"fetched {url}")

    monkeypatch.setattr(Web3.HTTPProvider, "make_request", make_request)
    monkeypatch.setattr(requests.sessions.Session, "request", no_fetch)
    return scripted


def decoded(raw):
    """Type, chain, sender, recipient and fields of a broadcast transaction."""
    from eth_account.typed_transactions import TypedTransaction  # pylint: disable=import-outside-toplevel
    from hexbytes import HexBytes  # pylint: disable=import-outside-toplevel

    data = HexBytes(raw)
    signed = Account.recover_transaction(raw)  # pylint: disable=no-value-for-parameter
    fields = TypedTransaction.from_bytes(data).as_dict()
    return data[0], fields["chainId"], signed, Web3.to_checksum_address(fields["to"]), fields


# ── The upgrade record a test gives ───────────────────────────────────────────────────────────

def upgrade_state(**changes):
    """The record the scripted chain matches."""
    fields = {
        "chain_id": 999, "safe": SAFE, "safe_owners": SAFE_OWNERS, "safe_guard": ZERO,
        "safe_module_guard": ZERO,
        "competitions": {"updown": upgrades.Programs(
            COMPETITION, REGISTRY, COMPETITION_ADMIN, REGISTRY_ADMIN, COMPETITION_PROGRAM,
            REGISTRY_PROGRAM, BEACON, SUBACCOUNT_PROGRAM)},
    }
    fields.update(changes)
    return upgrades.UpgradeState(**fields)
