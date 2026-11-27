"""The v3 competition contracts from Python: what a delegate reads and sends.

A participant acts through a subaccount, a contract created by its owner in the competition's
subaccount registry, which is the staker. The owner's delegate key, the one this SDK holds, sends
a submission (or its withdrawal) to the subaccount, which passes it on to the competition. The
registry says which owner the key is linked to (``ownerOfDelegate``) and lists that owner's
subaccounts by the owner's number. Funds are moved by the owner on the website, never here.
Amounts are in the token's base units here; ``yiedl.v3.api`` works in whole tokens.
"""
# pylint: disable=too-many-lines
from __future__ import annotations

import base64
import json
import re
import sys
import time
from dataclasses import dataclass
from decimal import Decimal
from importlib import resources
from typing import Protocol
from urllib.parse import quote, unquote, urlsplit

from eth_abi import decode, encode
from eth_account import Account
from eth_account.messages import encode_typed_data
from eth_utils import is_checksum_address, keccak, to_bytes, to_checksum_address
import requests
from web3 import HTTPProvider, Web3
from web3.exceptions import ContractCustomError, ContractLogicError, Web3Exception

from yiedl.v3.crypto import SealCheckFailed, SealedSubmission, held_in, sealed_key_problem

# At most this many pages of 100 open rounds, or of 100 subaccounts, are read.
_MAX_PAGES = 100
# What the SDK puts in a transaction; anything else is refused before signing.
_ALLOWED_FIELDS = {
    "from", "to", "value", "data", "nonce", "chainId", "gas", "type",
    "gasPrice", "maxFeePerGas", "maxPriorityFeePerGas",
}
# The two subaccount functions a delegate calls, and their argument types. The call data of each
# is worked out here from these alone, and what is signed must be exactly that.
SUBMIT = ("submit(uint32,bytes32,bytes,bytes,bytes32,uint256)",
          ["uint32", "bytes32", "bytes", "bytes", "bytes32", "uint256"])
WITHDRAW_SUBMISSION = ("withdrawSubmission(uint32)", ["uint32"])
# The two registry functions a delegate key sends for itself, with no arguments.
REVOKE_LINK_OFFERS = ("revokeLinkOffers()", [])
REMOVE_SELF_AS_DELEGATE = ("removeSelfAsDelegate()", [])
# The two registry functions a delegate sends for its owner, added by the registry's program of
# the subaccount additions (contracts 656e6f6): a new subaccount, and free balance moved between
# the owner's subaccounts.
CREATE_SUBACCOUNT_FOR = ("createSubaccountFor(uint32)", ["uint32"])
MOVE_BALANCES = ("moveBalances(address[],address[],uint256[])",
                 ["address[]", "address[]", "uint256[]"])
# The registry's EIP-712 statement a delegate key signs to authorise a one-time link key, exactly
# as the registry defines it (``SubaccountRegistry.sol``, ``DELEGATE_LINK_TYPEHASH``).
REGISTRY_DOMAIN_NAME, REGISTRY_DOMAIN_VERSION = "Yiedl SubaccountRegistry", "1"
_DELEGATE_LINK_TYPES = {
    "EIP712Domain": [
        {"name": "name", "type": "string"},
        {"name": "version", "type": "string"},
        {"name": "chainId", "type": "uint256"},
        {"name": "verifyingContract", "type": "address"},
    ],
    "DelegateLink": [
        {"name": "delegate", "type": "address"},
        {"name": "linkKey", "type": "address"},
        {"name": "nonce", "type": "uint256"},
        {"name": "validUntil", "type": "uint256"},
    ],
}
# HyperEVM mainnet. A transaction is signed for this chain only, whatever the RPC says.
CHAIN_ID = 999
# The most one transaction may cost in fees, in whole coins of the chain, unless set otherwise.
MAX_FEE = Decimal("0.01")
# The gas limit sent is the node's estimate with room to spare: the larger of a quarter more and
# GAS_MARGIN_MIN more. HyperEVM's estimate leaves almost none (144,442 for a withdrawal needing
# 144,062, on staging4), and a call can cost more by the time it is mined than when estimated: a
# withdrawal takes its subaccount out of the round's list of stakers, which costs more once
# others have joined after it. On staging4, on 25 Nov 2026, a withdrawal sent at its estimate,
# 133,579, failed with others' submissions just before it, most likely so. Gas not used is not
# paid for; the fee limit holds the limit with its margin.
GAS_MARGIN_MIN = 50_000
# One of HyperEVM's small blocks: the margin never takes a transaction past it, which would
# leave it to the big blocks only (a transaction whose estimate is past it already keeps that).
SMALL_BLOCK_GAS = 3_000_000
PHASES = ["Created", "Open", "Closed", "Evaluating", "Slashing", "Rewarding", "Settled", "Aborted"]
#: The price oracle's mark for a price decided as unavailable: ``PRICE_UNAVAILABLE`` of
#: ``PythPriceOracle.sol`` (v3-subaccounts, line 33), ``type(int128).min``; staging3's oracle
#: answers the same.
PRICE_UNAVAILABLE = -(2**127)
# The oracle's revert for a price not decided yet: ``revert("Price undecided")``, byte for byte.
_PRICE_UNDECIDED = bytes.fromhex("08c379a0") + encode(["string"], ["Price undecided"])
# The most getChallengeInfoBatch calls one search for a day's rounds makes, and how many rounds
# each side of a guess it reads, besides the rounds that split the rest into _SPLIT even parts.
MAX_ROUND_SEARCH_READS = 8
_PROBE, _SPLIT = 4, 8
ZERO_ADDRESS = "0x" + "00" * 20

_ERC20_ABI = [
    {"type": "function", "name": name, "stateMutability": mutability,
     "inputs": [{"type": t, "name": f"a{i}"} for i, t in enumerate(inputs)],
     "outputs": [{"type": output, "name": ""}]}
    for name, mutability, inputs, output in [
        ("decimals", "view", [], "uint8"),
        ("symbol", "view", [], "string"),
        ("balanceOf", "view", ["address"], "uint256"),
    ]
]


def _abi(name: str) -> list:
    path = resources.files("yiedl").joinpath(f"json_interfaces/v3/{name}.json")
    return json.loads(path.read_text(encoding="utf-8"))


def competition_abi() -> list:
    """The interface of the daily competition contract, which takes stakes from subaccounts
    only."""
    return _abi("YiedlCompetition")


def registry_abi() -> list:
    """The interface of a competition's subaccount registry, as far as this SDK uses it."""
    return _abi("SubaccountRegistry")


def subaccount_abi() -> list:
    """The interface of a subaccount."""
    return _abi("Subaccount")


def oracle_abi() -> list:
    """The interface of the competition's price oracle (``IPriceOracle``), read only."""
    return _abi("PriceOracle")


def calldata(function: tuple[str, list[str]], *arguments) -> bytes:
    """The call data of ``function`` (one of ``SUBMIT``, ``WITHDRAW_SUBMISSION``,
    ``REVOKE_LINK_OFFERS``, ``REMOVE_SELF_AS_DELEGATE``) with ``arguments``: its selector and its
    arguments encoded, worked out from its signature alone."""
    signature, types = function
    return keccak(text=signature)[:4] + encode(types, list(arguments))


def delegate_link_typed_data(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    chain_id: int, registry: str, delegate: str, link_key: str, nonce: int, valid_until: int,
) -> dict:
    """The EIP-712 typed data of a ``DelegateLink``, built here from the values given, never from
    anything a node returned: the delegate key authorises ``link_key`` to name its owner in
    ``registry`` on chain ``chain_id``, at ``nonce``, until ``valid_until``."""
    for value in (chain_id, nonce, valid_until):
        if not plain_int(value) or not 0 <= value < 2**256:
            raise ValueError(f"{value!r} is not a whole number for a link statement")
    return {
        "types": _DELEGATE_LINK_TYPES,
        "primaryType": "DelegateLink",
        "domain": {
            "name": REGISTRY_DOMAIN_NAME,
            "version": REGISTRY_DOMAIN_VERSION,
            "chainId": chain_id,
            "verifyingContract": to_checksum_address(registry),
        },
        "message": {
            "delegate": to_checksum_address(delegate),
            "linkKey": to_checksum_address(link_key),
            "nonce": nonce,
            "validUntil": valid_until,
        },
    }


def typed_data_digest(typed_data: dict) -> bytes:
    """The 32-byte EIP-712 digest of ``typed_data``, worked out here: only to compare with the
    registry's own, never to sign."""
    signable = encode_typed_data(full_message=typed_data)
    return keccak(b"\x19" + signable.version + signable.header + signable.body)


def typed_data_signer(typed_data: dict, signature: bytes) -> str:
    """The address whose key made ``signature`` over ``typed_data``."""
    return to_checksum_address(Account.recover_message(  # pylint: disable=no-value-for-parameter
        encode_typed_data(full_message=typed_data), signature=bytes(signature)))


# Multicall3, at the same address on every chain where it is deployed, HyperEVM included. Reads
# that must come from one block go through it in one ``eth_call``: the official HyperEVM node
# answers ``eth_call`` at its latest block whatever block number is asked, so separate calls
# naming one block would not share it there.
MULTICALL3 = "0xcA11bde05977b3631167028862bE2a173976CA11"
_AGGREGATE3 = keccak(text="aggregate3((address,bool,bytes)[])")[:4]


def _abi_type(entry: dict) -> str:
    """The canonical type of one ABI input or output, tuples written out."""
    if entry["type"].startswith("tuple"):
        inner = ",".join(_abi_type(c) for c in entry["components"])
        return f"({inner}){entry['type'][5:]}"
    return entry["type"]


@dataclass(frozen=True)
class Read:
    """One read for ``one_block``: the call data sent to ``to`` and the types of its answer.
    ``may_fail`` lets this read alone fail (its answer is then ``None``)."""

    to: str
    data: bytes
    outputs: tuple[str, ...]
    may_fail: bool = False

    @classmethod
    def of(cls, call, may_fail: bool = False) -> "Read":
        """A read made from a web3 contract call (``contract.functions.f(...)``)."""
        return cls(to_checksum_address(call.address),
                   to_bytes(hexstr=call._encode_transaction_data()),  # pylint: disable=protected-access
                   tuple(_abi_type(o) for o in call.abi["outputs"]), may_fail)

    @classmethod
    def text(cls, to: str, signature: str, inputs: list[str], arguments: list,
             outputs: tuple[str, ...], *, may_fail: bool = False) -> "Read":
        """A read of the function ``signature`` (``name(types)``), with ``arguments``."""
        return cls(to_checksum_address(to), keccak(text=signature)[:4] + encode(inputs, arguments),
                   outputs, may_fail)


def one_block(w3: Web3, reads: list[Read]) -> list:
    """The answers to ``reads``, all from one block: one ``eth_call`` to Multicall3's
    ``aggregate3``. An answer with one value is that value, with several a tuple; ``None`` for a
    read that may fail and did. Any other failure, or an answer that does not fit, raises."""
    data = _AGGREGATE3 + encode(["(address,bool,bytes)[]"],
                                [[(r.to, r.may_fail, r.data) for r in reads]])
    raw = bytes(w3.eth.call({"to": MULTICALL3, "data": "0x" + data.hex()}))
    try:
        (results,) = decode(["(bool,bytes)[]"], raw)
    except Exception:  # pylint: disable=broad-exception-caught
        raise RuntimeError(
            f"the RPC gave no usable answer from Multicall3 at {MULTICALL3}: it is not on this "
            "chain, or the RPC garbled the answer"
        ) from None
    if len(results) != len(reads):
        raise RuntimeError("the RPC answered another number of reads than asked")
    answers = []
    for (success, answer), read in zip(results, reads):
        if not success:
            if not read.may_fail:
                raise RuntimeError(f"a read of {read.to} failed")
            answers.append(None)
            continue
        try:
            values = decode(list(read.outputs), bytes(answer))
        except Exception:  # pylint: disable=broad-exception-caught
            if read.may_fail:
                answers.append(None)
                continue
            raise RuntimeError(f"the RPC gave an answer from {read.to} that does not fit") from None
        answers.append(values[0] if len(values) == 1 else tuple(values))
    return answers


class RPCUnavailable(ConnectionError):
    """The RPC did not answer. Names the request and HTTP status only, never the RPC's address,
    which can hold an API key or password."""

    rate_limited = False  # True when the status was 429: worth waiting and asking again


class QuietHTTPProvider(HTTPProvider):
    """web3's HTTP provider, except that a transport failure (HTTP status error, refused or
    dropped connection, timeout) comes out as ``RPCUnavailable``, raised afresh with nothing
    chained: the original's text holds the RPC URL. An interrupt while web3 waits to retry is
    raised afresh too, for the same reason. Follows no redirects.

    An answer whose text repeats the address, its credentials or its longer path and query
    pieces has them replaced by ``[...]`` in the error message, and is refused as
    ``RPCUnavailable`` when they are anywhere else. Keys sent in headers (``request_kwargs``)
    are not looked for, and batch requests are not checked; the SDK uses neither."""

    def __init__(self, endpoint_uri: str, **kwargs):
        request_kwargs = {**kwargs.pop("request_kwargs", {}), "allow_redirects": False}
        super().__init__(endpoint_uri, request_kwargs=request_kwargs, **kwargs)
        # An RPC answer must never make the SDK fetch a URL it names (EIP-3668).
        self.global_ccip_read_enabled = False
        self._echoes = _secret_parts(endpoint_uri)

    def __str__(self) -> str:
        return "QuietHTTPProvider (address not shown)"

    __repr__ = __str__

    def make_request(self, method, params):
        """One request. Two answers are worth asking again, a few times each, after a wait: an
        RPC that says it is rate-limiting (HyperEVM's public one allows about 100 requests a
        minute), and a node that is a block behind and says so ("invalid block height", which
        that endpoint gives now and then even to a request for the latest block). A send is
        never repeated here: what follows a send is decided where it was sent."""
        send = method == "eth_sendRawTransaction"
        waits = {"limited": list(RATE_LIMIT_WAITS), "behind": list(NODE_BEHIND_WAITS)}
        while True:
            answer, unavailable = None, None
            try:
                answer = self._once(method, params)
                kind = _ask_again(answer)
            except RPCUnavailable as error:
                unavailable, kind = error, "limited" if error.rate_limited else None
            if send or kind is None or not waits[kind]:
                if unavailable is not None:
                    raise unavailable  # our own, made afresh: it holds no address
                return answer
            time.sleep(waits[kind].pop(0))

    def _once(self, method, params):
        failure, status = None, None
        try:
            answer = super().make_request(method, params)
            if not (isinstance(answer, dict) and answer.get("jsonrpc") == "2.0" and (
                "result" in answer or "error" in answer
            )):
                # Any other JSON (a gateway's own message can echo the URL) is not shown.
                failure = "not a JSON-RPC answer"
            else:
                # Even a well-formed answer can repeat the address (a keyed gateway's error).
                answer = _scrub(answer, self._echoes)
                if answer is not None:
                    return answer
                failure = "the answer repeats the RPC address"
        except requests.RequestException as error:
            status = getattr(getattr(error, "response", None), "status_code", None)
            failure = type(error).__name__ + (f" {status}" if status else "")
        except Web3Exception:  # pylint: disable=try-except-raise
            raise  # web3's own errors carry the node's words, never the address
        except ValueError as error:
            # An answer that is not JSON (an HTML error or redirect page can echo the URL), or a
            # URL that cannot be encoded or parsed: its text can hold the address.
            failure = type(error).__name__
        except KeyboardInterrupt:
            failure = KeyboardInterrupt
        if failure is KeyboardInterrupt:
            raise KeyboardInterrupt
        unavailable = RPCUnavailable(f"the RPC did not answer {method}: {failure}")
        unavailable.rate_limited = status == 429
        raise unavailable


# Seconds to wait before asking a rate-limiting RPC again: a minute in all, the usual window.
RATE_LIMIT_WAITS = (2, 4, 8, 16, 30)


# Seconds to wait before asking again when the node that answered was a block behind.
NODE_BEHIND_WAITS = (0.5, 1, 2, 4)


def _ask_again(answer) -> str | None:
    """Why a JSON-RPC answer is worth asking again: ``"limited"`` (too many requests),
    ``"behind"`` (the node does not have the block yet), or ``None`` (it is not)."""
    error = answer.get("error") if isinstance(answer, dict) else None
    if not isinstance(error, dict):
        return None
    message = str(error.get("message")).lower()
    if error.get("code") in (-32005, 429) or "rate limit" in message:
        return "limited"
    return "behind" if "invalid block height" in message else None


def _secret_parts(url) -> tuple[str, ...]:
    """The pieces of an RPC address that can hold a credential, longest first: the whole address,
    its user and password (and the Basic header made of them), and its longer path pieces and
    query values, each as written, decoded and encoded. Short path and query pieces such as
    ``v1`` or ``evm`` are left out, so ordinary answers are not mistaken for echoes."""
    text = str(url)
    parts, pieces, credentials = {text}, [], []
    try:
        split = urlsplit(text)
        user, password = split.username or "", split.password or ""
        credentials = [user, password]
        if user or password:
            pair = f"{unquote(user)}:{unquote(password)}"
            credentials += [pair, base64.b64encode(pair.encode()).decode()]
        pieces = [split.path, split.query, *split.path.split("/")]
        for field in split.query.split("&"):
            pieces += [field, field.partition("=")[2]]
    except ValueError:
        pass
    for piece, least in [(p, 8) for p in pieces] + [(c, 4) for c in credentials]:
        for form in (piece, unquote(piece), unquote(piece.replace("+", " ")),
                     quote(unquote(piece), safe="")):
            if len(form) >= least:
                parts.add(form)
    return tuple(sorted(parts, key=len, reverse=True))


def _strings(value):
    """The text in an answer, each with whether it is a key: not its numbers or other values."""
    if isinstance(value, str):
        yield value, False
    elif isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str):
                yield key, True
            yield from _strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _strings(item)


_HEX = re.compile(r"(0x)?[0-9a-fA-F]*")


def _echoes(value, parts: tuple[str, ...]) -> bool:
    """Whether text in ``value`` repeats any of ``parts``, ignoring case. Short pieces are not
    looked for in keys (a user ``root`` and ``stateRoot``), nor, when made of hex digits only,
    inside hex values (``1234`` or ``beef`` would turn up there by chance)."""
    for text, is_key in _strings(value):
        hex_text, lowered = _HEX.fullmatch(text) is not None, text.lower()
        for part in parts:
            if (is_key and len(part) < 8) or (
                hex_text and len(part) < 16 and _HEX.fullmatch(part)
            ):
                continue
            if part.lower() in lowered:
                return True
    return False


def _scrub(answer: dict, parts: tuple[str, ...]) -> dict | None:
    """``answer`` with any repeat of ``parts`` in its error message replaced, or ``None`` when a
    repeat is anywhere else (a result or an error's data, which must not be changed)."""
    error = answer.get("error")
    if _echoes({k: v for k, v in answer.items() if k != "error"}, parts):
        return None
    if isinstance(error, dict) and isinstance(error.get("message"), str):
        if _echoes({k: v for k, v in error.items() if k != "message"}, parts):
            return None
        message = _redacted(error["message"], parts)
        if _echoes(_unprefixed(message), parts):
            return None
        return {**answer, "error": {**error, "message": message}}
    if isinstance(error, str):
        error = _redacted(error, parts)
        return None if _echoes(_unprefixed(error), parts) else {**answer, "error": error}
    return None if error is not None and _echoes(error, parts) else answer


_REVERTED = "execution reverted"


def _redacted(text: str, parts: tuple[str, ...]) -> str:
    """``text`` with ``parts`` replaced; a leading "execution reverted", which web3 reads to
    tell a contract's refusal, is kept as it is."""
    kept = text[:len(_REVERTED)] if text.lower().startswith(_REVERTED) else ""
    text = text[len(kept):]
    for part in parts:
        text = re.sub(re.escape(part), "[...]", text, flags=re.IGNORECASE)
    return kept + text


def _unprefixed(text: str) -> str:
    """``text`` without a leading "execution reverted", which is never a secret."""
    return text[len(_REVERTED):] if text.lower().startswith(_REVERTED) else text


class SigningRefused(RuntimeError):
    """The SDK refused to sign: another chain, recipient or fields than it meant, or fees past
    the limit. Nothing was signed or sent."""


class NotEnoughGas(SigningRefused):
    """The key holds less of the chain's coin than the node asks of it for this transaction (its
    gas limit times its top price). Nothing was signed or sent."""


class TransactionFailed(RuntimeError):
    """A transaction was mined and failed (reverted)."""


class NotConfirmed(RuntimeError):
    """A transaction was sent but its receipt did not come in time: it may still be mined."""


class SubaccountRefused(RuntimeError):
    """The subaccount given cannot be used here: it is not a subaccount of this competition, or
    this key may not submit for it. Nothing was signed or sent."""


class LinkRefused(RuntimeError):
    """The SDK refused to make a link string: the chain, the registry, the node's time or the
    registry's own digest is not what the SDK worked out itself. Nothing was signed."""


class NotLinked(RuntimeError):
    """This key is not linked to an owner in this competition: make a link string and paste it
    on the website's Daily page. Nothing was signed."""


class OwnerChanged(RuntimeError):
    """The registry links this key to another owner than the one this SDK recorded for it.
    Nothing is signed until the record is cleared on purpose (``forget_owner``)."""


class UpgradeChanged(SigningRefused):
    """The upgrade settings read on chain (who holds the upgrade rights, the programs, the Safe
    that holds them, its owners, modules and guards; once the rights are given up, that nobody
    holds them, and the programs) differ from what this SDK carries. Nothing
    was signed; the message names each difference. Only a release of the SDK that carries the
    new values goes on."""


class ContractRefused(Exception):
    """The contract refused a call. ``error`` is the contract's own name for the reason."""

    def __init__(self, action: str, error: str):
        super().__init__(f"{action}: refused by the contract: {error}")
        self.action = action
        self.error = error


class Signer(Protocol):  # pylint: disable=too-few-public-methods
    """Whatever signs transactions for one address: a local key, or a hardware or remote one."""

    address: str

    def sign_transaction(self, transaction: dict) -> bytes:
        """The signed raw transaction."""


class LocalKeySigner:
    """A private key held by this process, normally read from the environment. It is never shown:
    its repr is the address, and it cannot be pickled or copied. ``keystore_path`` is the file it
    was unlocked from (``yiedl.v3.keystore.load``), ``None`` for a key given directly."""

    __slots__ = ("_account", "address", "keystore_path")

    def __init__(self, private_key: str | bytes):
        if isinstance(private_key, str):
            private_key = private_key.strip()
        failure = None
        try:
            account = Account.from_key(private_key)  # pylint: disable=no-value-for-parameter
        except BaseException as error:  # pylint: disable=broad-exception-caught
            failure = type(error)
        del private_key  # not left in this frame for a traceback that shows local variables
        if failure is not None:
            # Raised afresh, outside the handler: the library's frames, which hold the key, are
            # not kept, even on Ctrl-C inside the library call.
            raise _fresh(failure, "not a valid private key (64 hex digits, with or without 0x)")
        self._account = account
        self.address = account.address
        self.keystore_path = None

    def sign_delegate_link(  # pylint: disable=too-many-arguments
        self, chain_id: int, registry: str, link_key: str, nonce: int, valid_until: int,
    ) -> bytes:
        """This key's 65-byte signature (r, s, v) of the ``DelegateLink`` typed data that
        authorises ``link_key`` in ``registry`` on chain ``chain_id``, built here from these
        values with this key's own address as the delegate. It signs nothing else: no digest,
        message or typed data from elsewhere. A failure is raised afresh, without the signing
        library's frames, which hold the key."""
        typed_data = delegate_link_typed_data(chain_id, registry, self.address, link_key, nonce,
                                              valid_until)
        try:
            return bytes(self._account.sign_typed_data(full_message=typed_data).signature)
        except BaseException as error:  # pylint: disable=broad-exception-caught
            kind = type(error)
            failure = f"{kind.__name__}: {error}"[:300] if issubclass(kind, Exception) else ""
        raise _fresh(kind, f"the link statement could not be signed: {failure}")

    def sign_transaction(self, transaction: dict) -> bytes:
        """The signed raw transaction. A failure is raised afresh, without the signing library's
        frames, which hold the key."""
        try:
            return self._account.sign_transaction(transaction).raw_transaction
        except BaseException as error:  # pylint: disable=broad-exception-caught
            kind = type(error)
            failure = f"{kind.__name__}: {error}"[:300] if issubclass(kind, Exception) else ""
        raise _fresh(kind, f"the transaction could not be signed: {failure}")

    def _secret(self) -> bytes:
        """The 32-byte private key, for ``yiedl.v3.keystore`` only, to lock it in a file."""
        return bytes(self._account.key)

    def __repr__(self) -> str:
        return f"LocalKeySigner({getattr(self, 'address', 'no key')})"

    def __reduce__(self):
        raise TypeError("a LocalKeySigner holds a private key: it cannot be pickled or copied")


def _fresh(kind: type, message: str) -> BaseException:
    """A new exception to raise after a failure while a key was in use: an interrupt, an exit
    or running out of memory stays what it was; anything else becomes a ``ValueError`` with
    ``message``. Never the original, whose traceback holds the frames that had the key."""
    if issubclass(kind, (KeyboardInterrupt, SystemExit, MemoryError)):
        return kind()
    return ValueError(message)


def plain_int(value) -> bool:
    """Whether ``value`` is exactly an int: not a bool, not a subclass that could print or
    compare as something else."""
    return type(value) is int  # pylint: disable=unidiomatic-typecheck


def with_margin(estimate):
    """The gas limit to send for the node's ``estimate``: the larger of a quarter more and
    ``GAS_MARGIN_MIN`` more, but not past a small block unless the estimate is already. Anything
    that is not a positive plain int is given back as it is, for the checks before signing to
    refuse."""
    if not plain_int(estimate) or estimate <= 0:
        return estimate
    return min(max(estimate * 5 // 4, estimate + GAS_MARGIN_MIN), max(estimate, SMALL_BLOCK_GAS))


#: What the website says too, so that both tools speak alike.
NOT_CHECKSUMMED = ("Use only checksummed addresses. This one's capital letters do not match its "
                   "checksum, so it probably has a typo. Copy it again from your wallet or the "
                   "explorer.")
NO_CAPITALS = ("Use only checksummed addresses: paste it with its capital letters, as your wallet "
               "or the explorer shows it. Without them a typo cannot be caught.")


def typed_address(text) -> str:
    """``text`` as an address someone typed or pasted to send coin to: refused
    (``ValueError``) unless it is checksummed, its capital letters matching its checksum, so
    that a typo is caught. ``to_checksum_address`` would only rewrite the case."""
    if not isinstance(text, str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", text):
        raise ValueError(f"{text!r} is not an address (0x and 40 hex digits)")
    if is_checksum_address(text):
        return text
    body = text[2:]
    raise ValueError(NO_CAPITALS if body in (body.lower(), body.upper()) else NOT_CHECKSUMMED)


def max_fee_per_gas(base_fee: int, tip: int) -> int:
    """The top price per gas a transaction the SDK sends carries: the tip plus twice the latest
    base fee (web3's rule, which builds the transaction). The node asks the sender to hold the
    gas limit times this price before taking the transaction, whatever it will really pay."""
    return tip + 2 * base_fee


def held_for(transaction: dict) -> int:
    """What the node asks the sender of ``transaction`` to hold, in wei: its gas limit times its
    top price, plus its value."""
    price = transaction.get("maxFeePerGas", transaction.get("gasPrice"))
    return transaction["gas"] * price + transaction.get("value", 0)


@dataclass(frozen=True)
class Round:  # pylint: disable=too-many-instance-attributes
    """One challenge, as the contract describes it. Times are Unix seconds."""

    id: int
    phase: str
    asset_ids: list[int]
    symbols: list[str]
    public_key: bytes
    submission_deadline: int
    price_reference_start: int
    price_reference_end: int
    evaluation_deadline: int
    submitters: int

    @property
    def is_open(self) -> bool:
        """Whether the contract's phase is Open. Submissions also need the deadline not passed."""
        return self.phase == "Open"


@dataclass(frozen=True)
class SubmissionInfo:  # pylint: disable=too-many-instance-attributes
    """A staker's submission to one challenge, as the contract holds it."""

    submission_hash: bytes
    request_id: bytes
    stake: int
    locked_stake: int
    score: int
    settlement: int
    evaluated: bool
    settled: bool

    @property
    def exists(self) -> bool:
        """False if the staker never submitted to the challenge, or withdrew."""
        return bytes(self.submission_hash) != bytes(32)


class Competition:  # pylint: disable=too-many-public-methods,too-many-instance-attributes
    """The v3 competition contract at ``address``, its subaccount registry and its subaccounts,
    read through ``w3`` and, to send, signed by ``signer``. ``registry_address``, when given,
    is the registry the competition must name; ``scoring_engine_address`` and
    ``oracle_address``, when given, the scoring engine and price oracle it must use when a
    submission or its withdrawal is signed. With a ``w3`` of your own, give it a
    ``QuietHTTPProvider``, as ``YiedlAPI`` does: no redirects, and no RPC address in errors.

    A read that takes ``block`` asks the node for that block, but the official HyperEVM node
    ignores it and answers at its latest block: reads that must agree are made together in one
    call through Multicall3 (``one_block``), never by naming one block."""

    def __init__(  # pylint: disable=too-many-arguments
        self,
        w3: Web3,
        address: str,
        signer: Signer | None = None,
        *,
        chain_id: int = CHAIN_ID,
        max_fee: Decimal = MAX_FEE,
        token_address: str | None = None,
        registry_address: str | None = None,
        scoring_engine_address: str | None = None,
        oracle_address: str | None = None,
        upgrade_guard=None,
    ):
        self.w3 = w3
        # What holds the chain to the upgrade record before a submission
        # (``yiedl.v3.upgrades.Guard``), or ``None`` when there is no record.
        self.upgrade_guard = upgrade_guard
        self._unchecked_said = False
        if hasattr(w3.provider, "global_ccip_read_enabled"):
            # An RPC answer must never make the SDK fetch a URL it names (EIP-3668).
            w3.provider.global_ccip_read_enabled = False
        self.address = to_checksum_address(address)
        self.signer = signer
        if isinstance(chain_id, bool) or not isinstance(chain_id, int) or chain_id <= 0:
            raise ValueError(f"{chain_id!r} is not a chain id")
        self.chain_id = chain_id
        max_fee = Decimal(str(max_fee))
        if not max_fee.is_finite() or max_fee <= 0:
            raise ValueError(f"{max_fee} is not a valid fee limit")
        self.max_fee_wei = int(max_fee * 10**18)
        self._chain_checked = False
        self._token_address = to_checksum_address(token_address) if token_address else None
        self._registry_address = (
            to_checksum_address(registry_address) if registry_address else None
        )
        self._engines = {
            name: to_checksum_address(address) if address else None
            for name, address in (("scoring engine", scoring_engine_address),
                                  ("price oracle", oracle_address))
        }
        self.contract = w3.eth.contract(address=self.address, abi=competition_abi())
        # A refusal by the registry or the competition comes back through the subaccount.
        self._errors = {}
        for entry in competition_abi() + registry_abi() + subaccount_abi():
            if entry["type"] == "error":
                signature = f"{entry['name']}({','.join(i['type'] for i in entry['inputs'])})"
                self._errors[keccak(text=signature)[:4].hex()] = entry["name"]
        self._token = None
        self._registry = None

    # ── Reading ────────────────────────────────────────────────────────────────────────────────

    @property
    def token(self):
        """The token staked in this competition, as a web3 contract."""
        if self._token is None:
            address = to_checksum_address(self.contract.functions.token().call())
            if self._token_address and address != self._token_address:
                raise RuntimeError(
                    f"the RPC says the competition's token is {address}, not "
                    f"{self._token_address}, the token this SDK expects; nothing was done"
                )
            self._token = self.w3.eth.contract(address=address, abi=_ERC20_ABI)
        return self._token

    def latest_round_id(self) -> int:
        """The id of the newest challenge; 0 before the first."""
        return self.contract.functions.getLatestChallengeId().call()

    def open_round_ids(self, block="latest") -> list[int]:
        """The ids of the challenges in the Open phase at ``block`` (a node may ignore it),
        ascending."""
        ids, start = [], 0
        for _ in range(_MAX_PAGES):
            page, following = self.contract.functions.getOpenChallenges(start, 100).call(
                block_identifier=block)
            ids.extend(page)
            if not page or following <= start:  # done, or an answer that would never end
                return sorted(ids)
            start = following
        raise RuntimeError(f"more than {_MAX_PAGES} pages of open rounds: not believable")

    def round(self, round_id: int) -> Round:
        """Challenge ``round_id``. Raises ``ValueError`` if there is no such challenge, and
        ``RuntimeError`` if the RPC gives a list of symbols that is not one per asset, with no
        symbol twice: a prediction built on it would be invalidated."""
        functions = self.contract.functions
        info = functions.getChallengeInfoBatch([round_id]).call()[0]
        (_, phase, asset_ids, _, deadline, start, end, evaluation_deadline, submitters, *_) = info
        if phase == 0:
            raise ValueError(f"round {round_id} does not exist")
        symbols = [bytes(s).rstrip(b"\x00").decode()
                   for s in functions.getAssetSymbols(asset_ids).call()]
        if len(symbols) != len(asset_ids) or len(set(symbols)) != len(symbols):
            raise RuntimeError(
                f"the RPC gives {len(symbols)} symbols ({len(set(symbols))} different) for round "
                f"{round_id}'s {len(asset_ids)} assets: a prediction built on them would be "
                "invalidated, so nothing is sealed or sent"
            )
        public_key = functions.getAdminPublicKeys([round_id]).call()[0]
        return Round(
            id=round_id,
            phase=PHASES[phase],
            asset_ids=list(asset_ids),
            symbols=symbols,
            public_key=bytes(public_key),
            submission_deadline=deadline,
            price_reference_start=start,
            price_reference_end=end,
            evaluation_deadline=evaluation_deadline,
            submitters=submitters,
        )

    def round_starts(self, round_ids: list[int]) -> dict[int, tuple[str, int]]:
        """The phase and price reference start of each of ``round_ids`` (that exist), in one
        call; ``RuntimeError`` if the answer is not one entry per id asked, in order, of a round
        that exists."""
        infos = self.contract.functions.getChallengeInfoBatch(list(round_ids)).call()
        if len(infos) != len(round_ids):
            raise RuntimeError(f"the RPC gives {len(infos)} rounds for the {len(round_ids)} asked")
        starts = {}
        for asked, info in zip(round_ids, infos):
            if info[0] != asked or not plain_int(info[1]) or not 0 < info[1] < len(PHASES):
                raise RuntimeError(f"the RPC's answer for round {asked} is not that round's")
            starts[asked] = (PHASES[info[1]], info[5])
        return starts

    def rounds_starting(self, begin: int, end: int) -> list[int]:
        """The ids of the rounds whose price reference start is from ``begin`` to before ``end``
        (Unix seconds), ascending.

        Rounds are numbered in order, and the operator opens each one at least one cycle after
        the newest one's start, so their starts rise with their numbers (the operator's rule:
        the contract does not enforce it). The search reads the first and the latest round,
        guesses where ``begin`` and ``end`` fall from the starts it knows, and reads a few rounds
        around each guess and seven that split the rest evenly, until it holds the last round before
        each and the first round from each: those four are read, the rounds between are known
        by the order. Every start read is held to that order; one that breaks it, or a search
        needing more than ``MAX_ROUND_SEARCH_READS`` reads, raises ``RuntimeError`` rather than
        guess. An aborted round counts: it keeps its start."""
        latest = self.latest_round_id()
        if not plain_int(latest) or latest < 0:
            raise RuntimeError(f"the RPC gives {latest!r} as the latest round")
        if latest == 0 or end <= begin:
            return []
        known: dict[int, int] = {}
        reads = [0]

        def read(ids) -> None:
            wanted = sorted({i for i in ids if 1 <= i <= latest and i not in known})
            if not wanted:
                return
            reads[0] += 1
            if reads[0] > MAX_ROUND_SEARCH_READS:
                raise RuntimeError(f"no answer after {MAX_ROUND_SEARCH_READS} reads of rounds; "
                                   "nothing is guessed")
            known.update((i, start) for i, (_, start) in self.round_starts(wanted).items())
            ordered = sorted(known)
            for before, after in zip(ordered, ordered[1:]):
                if not known[before] < known[after]:
                    raise RuntimeError(
                        f"round {after} starts at {known[after]}, not after round {before}'s start "
                        f"({known[before]}): the rounds are not in the order of their starts, so "
                        "a day's rounds cannot be found in a few reads; nothing is guessed")

        def first_from(moment: int) -> int:
            """The first round starting at ``moment`` or after; ``latest + 1`` if none."""
            below = [i for i, at in known.items() if at < moment]
            above = [i for i, at in known.items() if at >= moment]
            if not below:
                return 1
            if not above:
                return latest + 1
            low, high = max(below), min(above)  # the closest pair known around ``moment``
            while high - low > 1:
                guess = low + (moment - known[low]) * (high - low) // (known[high] - known[low])
                guess = min(max(guess, low + 1), high - 1)
                # Around the guess, and evenly across the rest: a change of cadence (several
                # rounds a day, then one) misleads the guess, never the even points.
                evenly = (low + (high - low) * k // _SPLIT for k in range(1, _SPLIT))
                read([*range(guess - _PROBE, guess + _PROBE + 1), *evenly])
                low = max(i for i, at in known.items() if i <= high and at < moment)
                high = min(i for i, at in known.items() if i >= low and at >= moment)
            return high

        read([1, latest])
        return list(range(first_from(begin), first_from(end)))

    def oracle(self):
        """The competition's price oracle, as a web3 contract: the one the competition names,
        which must be the one the SDK carries for it, if it carries one (``RuntimeError``
        otherwise)."""
        found = to_checksum_address(self.contract.functions.priceOracle().call())
        expected = self._engines["price oracle"]
        if expected is not None and found != expected:
            raise RuntimeError(f"the competition's price oracle is now {found}, not {expected}, "
                               "the one this SDK carries; no price was read")
        return self.w3.eth.contract(address=found, abi=oracle_abi())

    @staticmethod
    def prices(oracle, asset_ids: list[int], timestamp: int) -> list[int] | None:
        """The prices ``oracle`` holds for ``asset_ids`` at ``timestamp``, as it gives them
        (``PRICE_UNAVAILABLE`` for one decided as unavailable); ``None`` when one of them is not
        decided yet, which the oracle says by reverting with "Price undecided". Any other revert,
        or an answer that is not one int128 per asset, raises."""
        try:
            values = oracle.functions.getPrices(list(asset_ids), timestamp).call()
        except ContractLogicError as error:
            data = error.data if isinstance(error.data, str) else ""
            if data.startswith("0x") and len(data) > 2:
                if bytes.fromhex(data[2:]) == _PRICE_UNDECIDED:
                    return None
            elif error.message == "execution reverted: Price undecided":
                return None  # a node that gives the reason in words only (web3: "no data")
            raise
        if len(values) != len(asset_ids) or not all(
                plain_int(v) and -(2**127) <= v < 2**127 for v in values):
            raise RuntimeError(f"the oracle's answer is not one price per asset: {len(values)} "
                               f"for {len(asset_ids)}")
        return list(values)

    @staticmethod
    def prices_locked(oracle, asset_ids: list[int], timestamp: int) -> bool:
        """Whether ``oracle``'s prices for ``asset_ids`` at ``timestamp`` are all locked: final,
        as the contract needs them to evaluate a round."""
        locked = oracle.functions.arePricesLocked(list(asset_ids), timestamp).call()
        if not isinstance(locked, bool):
            raise RuntimeError("the oracle's answer to arePricesLocked is not a yes or no")
        return locked

    def max_held_assets(self) -> int:
        """The most held assets (values that are not zero) a prediction may list; 0 refuses every
        submission."""
        return self.contract.functions.maxHeldAssets().call()

    def stake_threshold(self) -> int:
        """The smallest stake a submission may carry."""
        return self.contract.functions.stakeThreshold().call()

    def free_balance(self, staker: str) -> int:
        """Tokens ``staker`` has in the competition that are not staked on a challenge."""
        return self.contract.functions.balances(to_checksum_address(staker)).call()

    def locked_balance(self, staker: str) -> int:
        """Tokens ``staker`` has staked on challenges that are not settled yet."""
        return self.contract.functions.totalLocked(to_checksum_address(staker)).call()

    # ── Subaccounts ────────────────────────────────────────────────────────────────────────────

    @property
    def registry(self):
        """This competition's subaccount registry, as a web3 contract: the one the competition
        names, which must be the one this SDK expects (when it expects one) and must name this
        competition back."""
        if self._registry is None:
            named = to_checksum_address(self.contract.functions.subaccountRegistry().call())
            if named == ZERO_ADDRESS:
                raise RuntimeError(
                    f"the competition {self.address} has no subaccount registry yet, so it takes "
                    "no submissions; nothing was done"
                )
            if self._registry_address and named != self._registry_address:
                raise RuntimeError(
                    f"the RPC says the competition's subaccount registry is {named}, not "
                    f"{self._registry_address}, the registry this SDK expects; nothing was done"
                )
            registry = self.w3.eth.contract(address=named, abi=registry_abi())
            if to_checksum_address(registry.functions.competition().call()) != self.address:
                raise RuntimeError(
                    f"the registry {named} does not name the competition {self.address} as its "
                    "own; nothing was done"
                )
            self._registry = registry
        return self._registry

    def subaccount_contract(self, subaccount: str):
        """The subaccount at ``subaccount``, as a web3 contract. Not checked: see
        ``check_subaccount``."""
        return self.w3.eth.contract(address=to_checksum_address(subaccount), abi=subaccount_abi())

    def check_subaccount(
        self, subaccount: str, requester: str | None = None, owner_number: int | None = None
    ) -> str:
        """``subaccount``, checksummed, once the chain shows that it is a subaccount of this
        competition's registry, that it names this competition and that registry, if
        ``owner_number`` is given that it belongs to that owner, and if ``requester`` is given
        that ``requester`` may submit for it (``canSubmit``). Otherwise ``SubaccountRefused``, in
        plain words."""
        try:
            subaccount = to_checksum_address(str(subaccount).strip())
        except (TypeError, ValueError):
            raise SubaccountRefused(
                f"{subaccount!r} is not an address: choose the subaccount by its number "
                "(get_subaccounts lists them); nothing was signed"
            ) from None
        registry = self.registry
        if not registry.functions.isSubaccount(subaccount).call():
            raise SubaccountRefused(self._not_a_subaccount_here(subaccount))
        contract = self.subaccount_contract(subaccount)
        if (to_checksum_address(contract.functions.registry().call()) != registry.address
                or to_checksum_address(contract.functions.competition().call()) != self.address):
            raise SubaccountRefused(
                f"{subaccount} does not name this competition ({self.address}) and its "
                "registry as its own; nothing was signed"
            )
        if owner_number is not None:
            found = registry.functions.getSubaccountRecord(subaccount).call()[0]
            if found != owner_number:
                raise SubaccountRefused(
                    f"{subaccount} is not a subaccount of owner {owner_number}; nothing was "
                    "signed"
                )
        if requester is not None:
            requester = to_checksum_address(requester)
            if not registry.functions.canSubmit(subaccount, requester).call():
                raise SubaccountRefused(
                    f"this key ({requester}) may not submit for the subaccount {subaccount}: it "
                    "is not linked to its owner. Make a link string (python -m yiedl.v3.link "
                    "make) and paste it on the website's Daily page; nothing was signed"
                )
        return subaccount

    def check_engine_and_oracle(self, action: str) -> None:
        """Refuses, naming which, when the competition's scoring engine or price oracle is not
        the one this SDK carries for it. Nothing is checked for a competition that is not built
        in (staging, tests), which carries none."""
        functions = self.contract.functions
        for name, expected, read in (
            ("scoring engine", self._engines["scoring engine"], functions.scoringEngine),
            ("price oracle", self._engines["price oracle"], functions.priceOracle),
        ):
            if expected is None:
                continue
            found = to_checksum_address(read().call())
            if found != expected:
                raise SigningRefused(
                    f"{action}: the competition's {name} is now {found}, not {expected}, the one "
                    "this SDK carries; nothing was signed. Do not submit until Yiedl explains "
                    "the change"
                )

    def check_upgrades(self, action: str, stop: bool = True) -> None:
        """The upgrade checks (``yiedl.v3.upgrades``): before a submission (``stop``), any
        difference from the carried record refuses (``UpgradeChanged``). Before a withdrawal
        (``stop=False``) the same reads are made and anything found is printed, but nothing
        stops, not even a failed read. Without a record (a competition that is not built in,
        given none) a line says once that the checks were not made."""
        if self.upgrade_guard is None:
            if not self._unchecked_said:
                print(f"The upgrade checks were not made: the competition {self.address} is not "
                      "built into this SDK and no upgrade record was given (upgrade_state), so "
                      "nobody checked who can upgrade it or what programs it runs.",
                      file=sys.stderr, flush=True)
                self._unchecked_said = True
            return
        self.upgrade_guard.before(self.w3, action, stop)

    @property
    def upgrade_state(self):
        """The upgrade record this object holds the chain to, or ``None``."""
        return None if self.upgrade_guard is None else self.upgrade_guard.state

    def _not_a_subaccount_here(self, address: str) -> str:
        """Why ``address`` is refused: another competition's subaccount, or none at all."""
        try:
            other = to_checksum_address(
                self.subaccount_contract(address).functions.competition().call())
        except (Web3Exception, ValueError, TypeError):
            other = None  # not a subaccount at all: a wallet, or another contract
        if other is not None and other not in (self.address, ZERO_ADDRESS):
            return (
                f"{address} is a subaccount of another competition ({other}), not of this one "
                f"({self.address}): check the competition type (updown or neutral); nothing was "
                "signed"
            )
        return (
            f"{address} is not a subaccount of this competition ({self.address}): choose the "
            "subaccount by its number (get_subaccounts lists them); nothing was signed"
        )

    def owner_of_delegate(self, key: str, block="latest") -> tuple[int, str]:
        """The number and wallet of the owner ``key`` is linked to as its delegate (``block``: see
        the class);
        0 and the zero address if none. The registry allows one owner per key."""
        owner_number, wallet = self.registry.functions.ownerOfDelegate(
            to_checksum_address(key)).call(block_identifier=block)
        if not plain_int(owner_number) or not 0 <= owner_number < 2**32:
            raise RuntimeError(f"the RPC gave an impossible owner number: {owner_number!r}")
        if (owner_number == 0) != (to_checksum_address(wallet) == ZERO_ADDRESS):
            raise RuntimeError("the RPC gave an owner number and wallet that do not go together")
        return owner_number, to_checksum_address(wallet)

    def subaccounts_of_owner(self, owner_number: int, block="latest") -> list[str]:
        """The subaccounts of owner ``owner_number`` (``block``: see the class), in the
        registry's order (the order they were created), by the owner's number: never by a
        wallet."""
        found, start = [], 0
        for _ in range(_MAX_PAGES):
            page, following = self.registry.functions.getSubaccountsOfOwner(
                owner_number, start, 100).call(block_identifier=block)
            found.extend(to_checksum_address(a) for a in page)
            # Done (a short page is the last), or an answer that would never end.
            if len(page) < 100 or following <= start:
                if len(set(found)) != len(found):
                    raise RuntimeError("the RPC listed one subaccount twice: not believable")
                return found
            start = following
        raise RuntimeError(f"more than {_MAX_PAGES} pages of subaccounts: not believable")

    def can_submit(self, subaccount: str, key: str, block="latest") -> bool:
        """Whether the registry lets ``key`` submit for ``subaccount`` at ``block`` (a node may
        ignore it)."""
        return self.registry.functions.canSubmit(
            to_checksum_address(subaccount), to_checksum_address(key)).call(
                block_identifier=block) is True

    def delegate_nonce(self, key: str, block="latest") -> int:
        """The nonce the next link statement of ``key`` must carry in the registry."""
        nonce = self.registry.functions.nonces(to_checksum_address(key)).call(
            block_identifier=block)
        if not plain_int(nonce) or not 0 <= nonce < 2**256:
            raise RuntimeError(f"the RPC gave an impossible nonce: {nonce!r}")
        return nonce

    def delegate_link_digest(  # pylint: disable=too-many-arguments
        self, key: str, link_key: str, nonce: int, valid_until: int, block="latest"
    ) -> bytes:
        """The registry's own digest of a ``DelegateLink``, for comparison only: never signed."""
        return bytes(self.registry.functions.delegateLinkDigest(
            to_checksum_address(key), to_checksum_address(link_key), nonce, valid_until,
        ).call(block_identifier=block))

    def submission(self, round_id: int, staker: str) -> SubmissionInfo:
        """What the contract holds for ``staker`` in challenge ``round_id``."""
        staker = to_checksum_address(staker)
        return SubmissionInfo(*self.contract.functions.getSubmissionInfo(round_id, staker).call())

    def compute_submission_hash(
        self, staker: str, round_id: int, request_id: bytes, prediction: list[int]
    ) -> bytes:
        """The contract's own computation of the commitment, for checking ours against."""
        call = self.contract.functions.computeSubmissionHash(
            to_checksum_address(staker), round_id, request_id, prediction
        )
        return bytes(call.call())

    # ── Sending ────────────────────────────────────────────────────────────────────────────────

    def _submit_parts(self, round_id: int, sealed: SealedSubmission, stake: int):
        """The subaccount's ``submit`` arguments, once the sealed key has the shape the operator can
        open (``SealCheckFailed`` otherwise) and the encrypted prediction is in the compact format,
        lists no more held assets than the round has, and no more than the competition's
        ``maxHeldAssets`` (``ValueError`` otherwise)."""
        problem = sealed_key_problem(sealed.sealed_key)
        if problem:
            raise SealCheckFailed(0, problem)
        held = held_in(len(sealed.encrypted_prediction))
        if held is None:
            raise ValueError("the encrypted prediction is not in the compact format (18 bytes per "
                             "held asset, plus 28); nothing was sent")
        info = self.contract.functions.getChallengeInfoBatch([round_id]).call()[0]
        if held > len(info[2]):
            raise ValueError(f"this prediction lists {held} held assets, more than round "
                             f"{round_id}'s {len(info[2])} assets; nothing was sent")
        cap = self.max_held_assets()
        if cap == 0:
            raise ValueError("the competition accepts no submission yet: its manager has not set "
                             "the most held assets a prediction may list (maxHeldAssets is 0); "
                             "nothing was sent")
        if held > cap:
            raise ValueError(f"this prediction holds {held} assets (values that are not zero); the "
                             f"competition accepts at most {cap} (maxHeldAssets); nothing was sent")
        return (round_id, sealed.submission_hash, sealed.sealed_key, sealed.encrypted_prediction,
                sealed.request_id, stake)

    def submit(  # pylint: disable=too-many-arguments
        self, round_id: int, subaccount: str, sealed: SealedSubmission, stake: int, *,
        owner_number: int | None = None,
    ) -> str:
        """Sends a sealed submission for ``subaccount``, staking ``stake`` from its free balance.
        Only the shape of what is sealed is checked here (``_submit_parts``: the sealed key, a
        compact length, no more entries than the round's assets, the cap). What the encrypted
        prediction holds cannot be read without its key, and the full list behind the commitment
        is not given here, so none of this is checked: whether that list has the round's number
        of assets, whether the commitment is its hash, bytes of the old format, a repeated
        position or one outside the list. Such a submission is sent, and invalidated after the
        deadline. ``seal``, given the round's number of assets, and
        ``YiedlAPI.upload_predictions`` check all of it before anything gets here.
        The transaction goes to the subaccount, which submits to the competition as the staker;
        the signer must be the owner's delegate. Before signing, the subaccount is checked on
        chain (``check_subaccount``, with ``owner_number`` if given), so are the competition's
        scoring engine and oracle (``check_engine_and_oracle``) and the upgrade settings
        (``check_upgrades``), and the transaction must go to
        the subaccount, with no value, carrying exactly the ``submit`` call data worked out
        here."""
        subaccount = self.check_subaccount(subaccount, self._sender("submit"), owner_number)
        self.check_engine_and_oracle("submit")
        self.check_upgrades("submit")
        arguments = self._submit_parts(round_id, sealed, stake)
        call = self.subaccount_contract(subaccount).functions.submit(*arguments)
        return self._send("submit", call, subaccount, calldata(SUBMIT, *arguments))

    def submit_calldata(self, round_id: int, sealed: SealedSubmission, stake: int) -> str:
        """The data of the transaction ``submit`` would send to the subaccount, without sending
        it. As for ``submit``, only the shape of what is sealed is checked here: not the length
        of the full list behind the commitment, nor what the encrypted prediction holds."""
        return "0x" + calldata(SUBMIT, *self._submit_parts(round_id, sealed, stake)).hex()

    def withdraw_submission(
        self, round_id: int, subaccount: str, *, owner_number: int | None = None
    ) -> str:
        """Takes back ``subaccount``'s submission to an open challenge, through the subaccount,
        checked and pinned as ``submit`` is, except that the upgrade checks never stop it: what
        they find is printed and the withdrawal goes on."""
        subaccount = self.check_subaccount(subaccount, self._sender("withdrawSubmission"),
                                           owner_number)
        self.check_engine_and_oracle("withdrawSubmission")
        self.check_upgrades("withdrawSubmission", stop=False)
        call = self.subaccount_contract(subaccount).functions.withdrawSubmission(round_id)
        return self._send("withdrawSubmission", call, subaccount,
                          calldata(WITHDRAW_SUBMISSION, round_id))

    def revoke_link_offers(self) -> str:
        """Cancels, in this competition's registry, every link statement this key signed and
        that was not used, by moving the key's nonce on. Sent by the key itself, to the registry,
        with no value and exactly the ``revokeLinkOffers()`` call data."""
        registry = self.registry
        return self._send("revokeLinkOffers", registry.functions.revokeLinkOffers(),
                          registry.address, calldata(REVOKE_LINK_OFFERS))

    def remove_self_as_delegate(self) -> str:
        """Unlinks this key from its owner in this competition's registry (and moves its nonce
        on). Sent by the key itself, to the registry, with no value and exactly the
        ``removeSelfAsDelegate()`` call data."""
        registry = self.registry
        return self._send("removeSelfAsDelegate", registry.functions.removeSelfAsDelegate(),
                          registry.address, calldata(REMOVE_SELF_AS_DELEGATE))

    def create_subaccount_for(self, owner_number: int) -> str:
        """Creates a subaccount for owner ``owner_number`` (the registry's
        ``createSubaccountFor``), sent by its delegate, this key, to the registry, with no value
        and exactly that call data, after the checks made before a submission
        (``check_engine_and_oracle``, ``check_upgrades``). The registry
        refuses another owner's number and an owner at its cap. The caller gives the owner's
        number from the SDK's note, never one a node returned."""
        if not plain_int(owner_number) or not 0 < owner_number < 2**32:
            raise ValueError(f"{owner_number!r} is not an owner's number")
        self._sender("createSubaccountFor")
        self.check_engine_and_oracle("createSubaccountFor")
        self.check_upgrades("createSubaccountFor")
        registry = self.registry
        return self._send("createSubaccountFor", registry.functions.createSubaccountFor(
            owner_number), registry.address, calldata(CREATE_SUBACCOUNT_FOR, owner_number))

    def move_balances(self, moves: list[tuple[str, str, int]], owner_number: int) -> str:
        """Moves free balance between subaccounts of owner ``owner_number`` in one transaction
        (the registry's ``moveBalances``): for each ``(source, target, units)``, in order. Before
        signing, every subaccount named is checked on chain to be this competition's and that
        owner's, with this key allowed for it (``check_subaccount``), a source is never its own
        target and every amount is above zero; then the checks made before a submission
        (``check_engine_and_oracle``, ``check_upgrades``). Sent
        by this key to the registry, with no value and exactly that call data. The registry
        refuses a balance too small, which the caller checks first."""
        sender = self._sender("moveBalances")
        if not moves:
            raise ValueError("no move given")
        checked = {}
        sources, targets, amounts = [], [], []
        for source, target, units in moves:
            for subaccount in (source, target):
                if subaccount not in checked:
                    checked[subaccount] = self.check_subaccount(subaccount, sender, owner_number)
            if checked[source] == checked[target]:
                raise ValueError(f"a move from {checked[source]} to itself; nothing was signed")
            if not plain_int(units) or not 0 < units < 2**256:
                raise ValueError(f"{units!r} is not an amount to move; nothing was signed")
            sources.append(checked[source])
            targets.append(checked[target])
            amounts.append(units)
        self.check_engine_and_oracle("moveBalances")
        self.check_upgrades("moveBalances")
        registry = self.registry
        return self._send("moveBalances",
                          registry.functions.moveBalances(sources, targets, amounts),
                          registry.address, calldata(MOVE_BALANCES, sources, targets, amounts))

    def release_aborted_stakes(self, round_id: int, stakers: list[str]) -> str:
        """Returns to each of ``stakers`` the stake it still has locked on an aborted challenge,
        into its own free balance. Anyone may send it, straight to the competition. A staker
        whose stake there was released already (or settled before the abort) is skipped; one
        that never submitted to the challenge refuses the whole call (``NoLockedStake``)."""
        stakers = [to_checksum_address(staker) for staker in stakers]
        call = self.contract.functions.releaseAbortedChallengeStakes(round_id, stakers)
        return self._send("releaseAbortedChallengeStakes", call)

    # ── The key's own coin ────────────────────────────────────────────────────────────────────

    #: The gas a plain transfer of the chain's coin to a wallet with no code takes.
    COIN_TRANSFER_GAS = 21_000

    def coin_quote(self) -> tuple[int, int]:
        """This key's balance of the chain's own coin and the top price per gas a transfer of it
        would carry now (``max_fee_per_gas``), both in wei."""
        sender = self._sender("send")
        eth = self.w3.eth
        base = eth.get_block("latest").get("baseFeePerGas")
        if not plain_int(base) or base <= 0:
            raise RuntimeError("the chain gave no base fee to price a transfer with; nothing was "
                               "sent")
        return eth.get_balance(sender), max_fee_per_gas(base, max(eth.max_priority_fee, 0))

    def send_coin(self, to: str, value: int, top_price: int) -> str:
        """Sends ``value`` wei of the chain's own coin from this key to ``to``, at ``top_price``
        per gas at most (``coin_quote``): the one transaction of the SDK that carries coin, for
        ``python -m yiedl.v3.keystore send-hype``. ``to`` must be a wallet with no code (a
        contract is refused before anything is signed), and the transaction goes through the
        same checks as every other: the chain, the recipient, exactly this value and no call
        data, the fee limit and the gas held."""
        sender = self._sender("send")
        to = typed_address(to)
        if not plain_int(value) or value <= 0:
            raise ValueError(f"{value!r} is not an amount to send; nothing was sent")
        if to in (sender, "0x" + "00" * 20):
            raise ValueError(f"not to {to}: the key itself or the zero address; nothing was sent")
        if self.w3.eth.get_code(to):
            raise ValueError(f"{to} is a contract, not a wallet: the SDK sends coin only to a "
                             "plain wallet; nothing was sent")
        transaction = {
            "from": sender, "to": to, "value": value, "gas": self.COIN_TRANSFER_GAS,
            "maxFeePerGas": top_price, "maxPriorityFeePerGas": min(
                max(self.w3.eth.max_priority_fee, 0), top_price),
            "nonce": self.w3.eth.get_transaction_count(sender), "chainId": self.chain_id,
            "type": 2,
        }
        return self._broadcast("send", to, transaction, {"value": value, "data": b""})

    def _sender(self, action: str) -> str:
        if self.signer is None:
            raise RuntimeError(
                f"{action} needs a key: make the delegate's with python -m yiedl.v3.keystore "
                "new, or pass a signer"
            )
        return to_checksum_address(self.signer.address)

    def _send(self, action: str, call, to: str | None = None, data: bytes | None = None) -> str:
        """Signs and sends ``call``. ``to`` and ``data``, when given, are what the transaction
        must go to and carry, worked out apart from ``call``; without them, the call's own."""
        sender = self._sender(action)
        meant_to = to_checksum_address(to or call.address)
        built = call._encode_transaction_data()  # pylint: disable=protected-access
        meant_data = built if data is None else "0x" + bytes(data).hex()
        if to_checksum_address(call.address) != meant_to or to_bytes(hexstr=built) != to_bytes(
                hexstr=meant_data):
            raise SigningRefused(f"{action}: not the call the SDK meant; nothing was signed")
        try:
            call.call({"from": sender})  # a refused call is reported before anything is sent
            transaction = call.build_transaction({
                "from": sender,
                "nonce": self.w3.eth.get_transaction_count(sender),
                "chainId": self.chain_id,
            })
        except ContractCustomError as error:
            selector = str(error.data)[2:10]
            raise ContractRefused(action, self._errors.get(selector, str(error.data))) from error
        except ContractLogicError as error:
            raise ContractRefused(action, str(error)) from error
        transaction = {**transaction, "gas": with_margin(transaction.get("gas"))}
        return self._broadcast(action, meant_to, transaction, {"value": 0, "data": meant_data})

    def _broadcast(self, action: str, to: str, transaction: dict, expected: dict) -> str:
        """Signs and sends ``transaction`` to ``to`` once it carries exactly the ``expected``
        value and call data, which the SDK worked out itself."""
        self._check_before_signing(action, transaction, to, expected)
        self._check_gas_held(action, transaction)
        raw = self.signer.sign_transaction(transaction)
        shown = "0x" + keccak(raw).hex()  # the hash, from the signed bytes, not from the RPC
        unconfirmed = (
            f"{action}: sent as {shown} but not confirmed; check it on chain before sending "
            "again, or it may be sent twice"
        )
        # From here on the transaction may be on its way: every outcome other than a successful
        # receipt names its hash. Even a node's error answer (retries resend the same bytes, so
        # "already known" or "nonce too low" can follow a send that went through) is reported as
        # not confirmed, never as "nothing was sent".
        status, detail = None, None
        try:
            self.w3.eth.send_raw_transaction(raw)
            # Polled once a second: a public RPC's rate limit must not cut the wait short.
            receipt = self.w3.eth.wait_for_transaction_receipt(keccak(raw), poll_latency=1)
            status = receipt.get("status") if hasattr(receipt, "get") else None
        except Exception as error:  # pylint: disable=broad-exception-caught
            # The node's own words (web3's errors) help; a transport error's text can carry the
            # RPC address with its credentials, so only its kind is shown, and the error itself
            # is not chained (raised below, outside this handler).
            detail = type(error).__name__
            if isinstance(error, (Web3Exception, RPCUnavailable)):
                detail = f"{detail}: {error}"[:300]
        except BaseException as error:  # Ctrl-C while waiting: keep the hash in view
            error.add_note(unconfirmed)
            raise
        if detail is not None:
            raise NotConfirmed(f"{unconfirmed} ({detail})")
        if status is None:
            raise NotConfirmed(f"{unconfirmed} (the receipt had no status)")
        if status != 1:
            raise TransactionFailed(f"{action}: transaction {shown} was mined but failed")
        return shown

    def _check_before_signing(
        self, action: str, transaction: dict, to: str, expected: dict
    ) -> None:
        """Refuses what an RPC provider could have bent: another chain, another recipient than
        ``to``, another value or call data than ``expected``, fields beyond the ones the SDK
        sends, odd or missing fee fields, or fees past the limit. The fee checked is the most
        the transaction can cost (gas limit times top price)."""
        self._check_shape(action, transaction, to)
        self._check_payload(action, transaction, expected)
        self._check_fees(action, transaction)

    @staticmethod
    def _check_payload(action: str, transaction: dict, expected: dict) -> None:
        refused = f"{action}: not the value or call data the SDK meant; nothing was signed"
        value = transaction.get("value", 0)
        if not plain_int(value) or value != expected["value"]:
            raise SigningRefused(refused)
        if not all(isinstance(d, (str, bytes, bytearray))
                   for d in (transaction.get("data", b""), expected["data"])):
            raise SigningRefused(refused)
        try:
            data = to_bytes(hexstr=transaction["data"]) if isinstance(
                transaction.get("data"), str) else bytes(transaction.get("data", b""))
            meant = to_bytes(hexstr=expected["data"]) if isinstance(
                expected["data"], str) else bytes(expected["data"])
        except (TypeError, ValueError):
            raise SigningRefused(refused) from None
        if data != meant:
            raise SigningRefused(refused)

    def _check_shape(self, action: str, transaction: dict, to: str) -> None:
        refused = f"{action}: unexpected transaction fields; nothing was signed"
        dynamic = "maxFeePerGas" in transaction
        if set(transaction) - _ALLOWED_FIELDS or dynamic == ("gasPrice" in transaction):
            raise SigningRefused(refused)  # only the SDK's fields, and exactly one pricing kind
        if transaction.get("type", 2 if dynamic else 0) != (2 if dynamic else 0):
            raise SigningRefused(refused)
        if transaction.get("to") != to:
            raise SigningRefused(f"{action}: not to {to}; nothing was signed")
        if not plain_int(transaction.get("nonce")) or transaction["nonce"] < 0:
            raise SigningRefused(refused)
        if not self._chain_checked:
            if self.w3.eth.chain_id != self.chain_id:
                raise SigningRefused(
                    f"{action}: the RPC is on chain {self.w3.eth.chain_id}, not {self.chain_id}; "
                    "nothing was signed. Check YIEDL_RPC_URL and YIEDL_CHAIN_ID."
                )
            self._chain_checked = True
        if not plain_int(transaction.get("chainId")) or transaction["chainId"] != self.chain_id:
            raise SigningRefused(f"{action}: not for chain {self.chain_id}; nothing was signed")

    def _check_gas_held(self, action: str, transaction: dict) -> None:
        """Refuses, before signing, a transaction the node would turn away for want of gas: the
        key must hold its gas limit times its top price. Its fields are fixed from here on, so
        a base fee that rises after this check does not change what the node asks; it can only
        leave the transaction waiting (reported as not confirmed)."""
        sender = to_checksum_address(self.signer.address)
        need, have = held_for(transaction), self.w3.eth.get_balance(sender)
        if have < need:
            price = transaction.get("maxFeePerGas", transaction.get("gasPrice"))
            raise NotEnoughGas(
                f"{action}: not enough HYPE for gas on {sender}: the node asks it to hold "
                f"{Decimal(need) / 10**18} (gas limit {transaction['gas']:,} at up to "
                f"{Decimal(price) / 10**9} gwei), it has {Decimal(have) / 10**18}; nothing was "
                "sent. Send that address more HYPE, or try again when the chain's fee is lower."
            )

    def _check_fees(self, action: str, transaction: dict) -> None:
        refused = f"{action}: unexpected fee fields; nothing was signed"
        if "gasPrice" in transaction:
            price, tip = transaction["gasPrice"], 0
        else:
            if "maxPriorityFeePerGas" not in transaction:
                raise SigningRefused(refused)
            price, tip = transaction["maxFeePerGas"], transaction["maxPriorityFeePerGas"]
        gas, value = transaction.get("gas"), transaction.get("value", 0)
        if not all(plain_int(n) for n in (gas, price, tip, value)):
            raise SigningRefused(refused)
        if gas <= 0 or price < 0 or tip < 0 or tip > price or value < 0:
            raise SigningRefused(refused)
        if gas * price > self.max_fee_wei:
            raise SigningRefused(
                f"{action}: it could cost up to {Decimal(gas * price) / 10**18} "
                f"in fees, above the limit of {Decimal(self.max_fee_wei) / 10**18} "
                "(YIEDL_MAX_FEE); nothing was signed"
            )
