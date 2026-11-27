"""The v3 competition for a participant, in a few calls.

    from yiedl.v3 import CompetitionType, YiedlAPI
    api = YiedlAPI(delegate="my-delegate", subaccount=1, competition_type=CompetitionType.UPDOWN)
                                                # the key made with python -m yiedl.v3.keystore
                                                # new my-delegate; the owner's subaccount 1
    api.upload_predictions("predictions.csv")   # each day: seal and submit

A participant's stake is held by a subaccount, a contract its owner creates and funds on the
website's Daily page. This SDK holds the owner's delegate key: once the key is linked to the owner
with a link string (``python -m yiedl.v3.link make``, pasted on the website's Daily page), the SDK
finds the owner and its subaccounts on chain, submits, and takes submissions back, through a
subaccount. It never takes tokens out of a subaccount: deposits and withdrawals are the owner's.
With the registry's program of the subaccount additions (production runs it), the key can also
create the owner's subaccounts and move free balance between them (``create_subaccount``,
``move``); the tokens stay the owner's. Names follow ``numerapi`` where the two competitions share
an idea: a round is a challenge.
"""
# pylint: disable=too-many-lines
from __future__ import annotations

import calendar
import os
import re
import sys
import time
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation, localcontext

from web3 import Web3
from web3.exceptions import BadResponseFormat, Web3RPCError

from yiedl.v3 import client, payload
from yiedl.v3.client import (
    CHAIN_ID,
    MAX_FEE,
    PRICE_UNAVAILABLE,
    Competition,
    LocalKeySigner,
    NotLinked,
    QuietHTTPProvider,
    Read,
    Round,
    RPCUnavailable,
    Signer,
    SubaccountRefused,
    SubmissionInfo,
    max_fee_per_gas,
    one_block,
    plain_int,
    with_margin,
)
from yiedl.v3.link import DEFAULT_LINK_VALIDITY, MAX_CLOCK_DRIFT, LinkString, make_link_string
from yiedl.v3.pin import PinNote, note_path
from yiedl.v3.crypto import (
    MISSING,
    OpenError,
    SealCheckFailed,
    SealedSubmission,
    is_key_pair,
    open_sealed,
    seal,
)
from yiedl.v3 import deployments, upgrades as upgrade_rules

_PAGE = 1_000  # blocks per log query; HyperEVM providers refuse more
# Gas for one submission through a subaccount, rounded up from the 263,920 a first submission of
# 20 assets to a round used on the local chain (a resubmission used 130,889; on staging4 one of 2
# or 3 assets used about 263,000 of a 341,500 limit), and how few of them left is "low". The gas
# shown counts each at this with the margin the SDK sends (375,000).
SUBMISSION_GAS = 300_000
LOW_GAS_SUBMISSIONS = 20
# HyperEVM's public RPC: the default. It is rate-limited; YIEDL_RPC_URL names another.
PUBLIC_RPC_URL = "https://rpc.hyperliquid.xyz/evm"
_NO_ROUND = "no round is open for submissions right now"
# The most revocations one ``revoke_link_offers`` sends to bring the nonce above every statement
# this SDK signed.
MAX_REVOCATIONS = 3
# The most moves of free balance in one moveBalances transaction: 19 into empty subaccounts take
# 98% of one of HyperEVM's small blocks (3,000,000 gas).
MAX_MOVES_PER_TRANSACTION = 15
# How many times the owner and its subaccounts are read again when the chain moved between the
# reads that learn their arguments and the one call that reads them all from one block.
ONE_BLOCK_TRIES = 3
_HOW_TO_LINK = ("make a link string with python -m yiedl.v3.link make and paste it on the "
                "website's Daily page")
_NEEDS_KEY = "needs the delegate's key: make one with python -m yiedl.v3.keystore new"


def find_signer(signer: Signer | None = None, delegate: int | str | None = None
                ) -> Signer | None:
    """The key to use: ``signer`` if given; else the SDK's ``delegate`` key by number or name
    (``yiedl.v3.keystore``), if given; else the one the environment names
    (``signer_from_environment``); else delegate 1, if the SDK's folder holds any key. A key of
    the SDK's folder is unlocked with its saved password (``~/.yiedl/delegates/N.password``)
    when it has one, else asks for its password (``keystore.load_delegate``);
    ``YIEDL_KEYSTORE`` always asks. ``None`` if there is no key at all: the object can still
    read."""
    if signer is not None and delegate is not None:
        raise ValueError("give a signer or a delegate, not both")
    if signer is not None:
        return signer
    # Imported here, so that ``python -m yiedl.v3.keystore`` runs it as the main module.
    from yiedl.v3 import keystore  # pylint: disable=import-outside-toplevel

    if delegate is not None:
        return keystore.load_delegate(delegate)  # a number or name, never a path
    from_environment = signer_from_environment()
    if from_environment is not None or not keystore.delegates():
        return from_environment
    return keystore.load_delegate(1)


def signer_from_environment() -> Signer | None:
    """The key the environment names: ``YIEDL_PRIVATE_KEY``, or the keystore file at
    ``YIEDL_KEYSTORE``, whose password is asked for, hidden; ``None`` if neither is set."""
    if os.environ.get("YIEDL_PRIVATE_KEY"):
        if os.environ.get("YIEDL_KEYSTORE"):
            raise ValueError("set YIEDL_PRIVATE_KEY or YIEDL_KEYSTORE, not both")
        return LocalKeySigner(os.environ["YIEDL_PRIVATE_KEY"])
    if os.environ.get("YIEDL_KEYSTORE"):
        # Imported here, so that ``python -m yiedl.v3.keystore`` runs it as the main module.
        from yiedl.v3 import keystore  # pylint: disable=import-outside-toplevel

        return keystore.load(os.environ["YIEDL_KEYSTORE"])  # asks for its password
    return None


class YiedlAPI:  # pylint: disable=too-many-instance-attributes,too-many-public-methods
    """A participant's view of one v3 competition, through one subaccount.

    A participant gives the delegate's key and, if the owner has more than one subaccount, which
    one to submit for, and which competition it is for, always:
    ``YiedlAPI(competition_type=CompetitionType.UPDOWN)`` or ``CompetitionType.NEUTRAL`` (the
    texts ``"updown"`` and ``"neutral"`` are the same); left out, it is refused, unless a
    competition address is given. Their addresses, their subaccount
    registries, the token and its decimals, their scoring engines and their oracle are built in
    (``yiedl.v3.deployments``), and the RPC provider is held to them.

    The key is linked to its owner once, with a link string (``make_link_string``, or
    ``python -m yiedl.v3.link make``) pasted on the website's Daily page. From then on the
    registry says which owner the key belongs to (``status``), and the SDK lists that owner's
    subaccounts by the owner's number, never anyone else's. The first owner found is recorded in
    a note beside the key file (``yiedl.v3.pin``); if the chain ever names another owner for the
    key, everything stops (``OwnerChanged``) until ``forget_owner`` clears the note on purpose.

    - ``subaccount`` or ``YIEDL_SUBACCOUNT``: the number of the subaccount to submit for, as
      ``status`` and ``get_subaccounts`` number them, from 1 in the registry's order. Left out,
      an owner with one subaccount uses it, and one with several is refused with the list.
      ``for_subaccount(n)`` gives this object for another number.
    - ``pin_file`` or ``YIEDL_PIN_FILE``: where the note is kept, for a key given without a
      keystore file whose home folder does not last (``yiedl.v3.pin``).

    Before a submission or its withdrawal is signed, the SDK reads again which owner the key is
    linked to and holds it to the note, takes the subaccount's address from that owner's list in
    the registry, checks on chain that it is a subaccount of this competition and that the key
    may submit for it (``SubaccountRefused`` otherwise), and checks that the competition's
    scoring engine and price oracle are the built-in ones (``SigningRefused`` otherwise).
    Before a submission it also checks the upgrade settings (``yiedl.v3.upgrades``): who can
    upgrade the contracts, what program each runs, and the Safe that holds the upgrade rights
    (once the rights are given up: that nobody holds them), against what is built in
    (``UpgradeChanged`` on any difference). A withdrawal of a
    submission makes the same reads, prints what they find and goes on.

    The key (``find_signer``), the first of:

    - ``signer``: a key already unlocked (``keystore.load``), so that several objects ask for
      the password once;
    - ``delegate``: a key of the SDK's folder by number or name, made with
      ``python -m yiedl.v3.keystore new [NAME]`` (see ``yiedl.v3.keystore``);
    - for tests and servers, ``YIEDL_KEYSTORE`` (the path of a password-locked key file) or
      ``YIEDL_PRIVATE_KEY`` (the bare key; never write a key into code or a notebook), not
      both;
    - delegate 1, when the SDK's folder holds a key.

    A key of the SDK's folder is unlocked with its saved password, beside it in
    ``~/.yiedl/delegates`` (``python -m yiedl.v3.keystore new NAME --save-password``), saying so
    in one line; a saved
    password that does not unlock it is an error, never a prompt. With no such file, a key from
    a file asks for its password, hidden, each time an object is made without a ``signer``, so
    that needs a terminal.

    The key pays the gas of what it sends, so its address needs some of the chain's own coin.

    Optional, each an argument or a variable of the environment:

    - ``YIEDL_RPC_URL``: another JSON-RPC endpoint than HyperEVM's public one
      (``PUBLIC_RPC_URL``), which is rate-limited.
    - ``YIEDL_MAX_FEE``: the most one transaction may cost in fees, in whole coins of the chain;
      0.01 if not given. One that could cost more is refused before it is signed.
    - ``YIEDL_MAX_STAKE``: the most one submission may stake, in whole tokens.

    For testing against a competition that is not built in: ``competition_address``
    (``YIEDL_COMPETITION_ADDRESS``), ``chain_id`` (``YIEDL_CHAIN_ID``), ``registry_address``
    (``YIEDL_REGISTRY_ADDRESS``), and ``token_address`` and ``token_decimals``
    (``YIEDL_TOKEN_ADDRESS``, ``YIEDL_TOKEN_DECIMALS``), which then stand in for the built-in
    ones. Without them such a competition's registry is the one it names, its token and
    decimals are whatever the RPC says, its scoring engine and oracle are not checked, a stake
    cap is refused, and no link string is made for it. Its upgrade record is given with
    ``upgrade_state`` (``yiedl.v3.upgrades.parse_upgrade_state`` reads the website's form);
    without one, a line says the upgrade checks were not made.

    The RPC provider sees which addresses this object reads and sends for, and it answers every
    read: rounds, the encryption key, balances, the stake threshold, the owner and subaccount
    checks. The SDK checks the chain, recipient, call data, value and fees of what it signs: a
    submission goes only to the checked subaccount, with no value. For a built-in competition it
    takes the registry, the token, its decimals, the scoring engine and the oracle from what is
    built in; it cannot check what the RPC reads back. The SDK's errors never show the RPC
    address; web3's and urllib3's own debug logging does, so keep it off when the address holds
    a key.

    Without a key the object can still read.
    """

    def __init__(
        self,
        rpc_url: str | None = None,
        competition_address: str | None = None,
        *,
        signer: Signer | None = None,
        delegate: int | str | None = None,
        subaccount: int | str | None = None,
        competition_type: str | None = None,
        chain_id: int | None = None,
        max_fee=None,
        registry_address: str | None = None,
        token_address: str | None = None,
        token_decimals: int | None = None,
        max_stake=None,
        pin_file: str | None = None,
        upgrade_state: upgrade_rules.UpgradeState | None = None,
    ):  # pylint: disable=too-many-arguments,too-many-locals
        rpc_url = rpc_url or os.environ.get("YIEDL_RPC_URL") or PUBLIC_RPC_URL
        if chain_id is None:
            chain_id = _setting_int("YIEDL_CHAIN_ID", CHAIN_ID)
        competition_address, competition_type, known = deployments.resolve(
            chain_id, competition_type, competition_address, os.environ)
        if known is not None:
            deployments.announce()  # once per process, while the table is a staging one
        signer = find_signer(signer, delegate)
        if max_fee is None:
            max_fee = os.environ.get("YIEDL_MAX_FEE") or MAX_FEE
        registry_address = registry_address or os.environ.get("YIEDL_REGISTRY_ADDRESS") or None
        token_address = token_address or os.environ.get("YIEDL_TOKEN_ADDRESS") or None
        if token_decimals is None:
            token_decimals = _setting_int("YIEDL_TOKEN_DECIMALS", None)
        registry_address, token_address, token_decimals, scoring_engine, oracle = deployments.pins(
            known, registry_address, token_address, token_decimals)
        if token_decimals is not None and (
            not plain_int(token_decimals) or not 0 <= token_decimals <= 36
        ):
            raise ValueError(f"{token_decimals!r} is not a number of token decimals")
        if max_stake is None:
            max_stake = os.environ.get("YIEDL_MAX_STAKE") or None
        if max_stake is not None and token_decimals is None:
            raise ValueError(
                "a stake cap needs the token's decimals fixed, and this competition is not one "
                "built into the SDK: give token_decimals with it"
            )
        upgrade_state = deployments.upgrade_state(
            chain_id, competition_address, known, upgrade_state)
        pin_file = pin_file or os.environ.get("YIEDL_PIN_FILE") or None
        self._note = PinNote(note_path(signer, pin_file), signer.address) if signer else None
        # No redirects, no off-chain reads, and no RPC address in any error (QuietHTTPProvider).
        w3 = Web3(QuietHTTPProvider(rpc_url))
        self.competition = Competition(
            w3, competition_address, signer, chain_id=chain_id,
            max_fee=_setting_decimal("YIEDL_MAX_FEE", max_fee), token_address=token_address,
            registry_address=registry_address, scoring_engine_address=scoring_engine,
            oracle_address=oracle, upgrade_guard=self._upgrade_guard(known, upgrade_state),
        )
        self._token_decimals_pinned = token_decimals
        self._max_stake = None if max_stake is None else _setting_decimal("YIEDL_MAX_STAKE",
                                                                          max_stake)
        self.competition_type = competition_type
        # What status() shows: the table's network for a built-in competition.
        self.network = deployments.NETWORK if known is not None else "not built in"
        if subaccount is None:
            subaccount = os.environ.get("YIEDL_SUBACCOUNT") or None
        self._choice = _subaccount_choice(subaccount)
        self._address: str | None = None  # the chosen subaccount, once read from the registry
        self.number: int | None = None  # its number in the owner's list, once read
        self._decimals: int | None = None
        self._settings = {
            "rpc_url": rpc_url, "competition_address": self.competition.address,
            "signer": signer, "competition_type": competition_type,
            "chain_id": chain_id, "max_fee": max_fee, "registry_address": registry_address,
            "token_address": token_address, "token_decimals": token_decimals,
            "max_stake": max_stake, "pin_file": pin_file,
            "upgrade_state": None if known else upgrade_state,
        }

    @property
    def sender(self) -> str | None:
        """The address that signs and sends this object's transactions: the delegate's key (or
        the owner's). ``None`` without a key."""
        signer = self.competition.signer
        return Web3.to_checksum_address(signer.address) if signer else None

    # ── Rounds ─────────────────────────────────────────────────────────────────────────────────

    def get_open_rounds(self) -> list[Round]:
        """The challenges taking submissions now, oldest first. Usually one."""
        return [self.competition.round(i) for i in self.competition.open_round_ids()]

    def get_current_round(self) -> int | None:
        """The newest challenge taking submissions, or ``None`` between windows."""
        ids = self.competition.open_round_ids()
        return ids[-1] if ids else None

    def check_round_open(self) -> bool:
        """Whether a challenge is taking submissions now."""
        return self.get_current_round() is not None

    def round_details(self, round_num: int) -> Round:
        """A challenge: its assets in order, its times, its phase."""
        return self.competition.round(round_num)

    def rounds_for_day(self, day) -> list[int]:
        """The rounds whose price reference start falls on ``day``, a UTC day (a ``date``, a
        ``datetime`` or ``"YYYY-MM-DD"``; a ``datetime`` without a time zone is read as UTC),
        oldest first; an empty list if none does (a day skipped). An aborted round is listed:
        it keeps its start. Found in a few reads (``Competition.rounds_starting``)."""
        begin = _day_start(day)
        return self.competition.rounds_starting(begin, begin + 86_400)

    def round_for_day(self, day) -> int:
        """The round whose price reference start falls on ``day`` (as in ``rounds_for_day``).
        Never a guess: if no round starts that day it raises ``ValueError`` saying so, and if
        more than one does (a test deployment opens several a day) it raises ``ValueError``
        naming them; ``rounds_for_day`` lists them."""
        rounds = self.rounds_for_day(day)
        when = datetime.fromtimestamp(_day_start(day), timezone.utc).date().isoformat()
        if not rounds:
            raise ValueError(f"no round's price reference start falls on {when} (UTC)")
        if len(rounds) > 1:
            raise ValueError(
                f"{len(rounds)} rounds start on {when} (UTC): rounds {rounds[0]} to {rounds[-1]}; "
                "rounds_for_day lists them, and round_prices(round_num=...) takes one")
        return rounds[0]

    def round_prices(self, round_num: int | None = None, day=None) -> dict:
        """The start and end price of each asset of a round, as the competition's price oracle
        recorded them: at the round's price reference start and end, read with the oracle's
        ``getPrices``, the prices the contract scores with. The round is ``round_num``, or the one
        starting on ``day`` (``round_for_day``), or, with neither, the newest open round, else
        the latest round. Not both.

        The oracle is the one the competition names, and must be the one built in for a
        built-in competition (``RuntimeError`` otherwise). Returns ``round``, ``phase``, the
        ``price_reference_start`` and ``price_reference_end`` (Unix seconds), the ``oracle``,
        and ``prices``: for each symbol, in the round's order, ``{"start": ..., "end": ...}`` as
        ``Decimal`` in the asset's price units, or ``None`` for a price the oracle holds as
        unavailable. Until the end prices are recorded (the oracle reverts with "Price
        undecided"), ``end_recorded`` is False and every end price is ``None``. Recorded end
        prices can still be changed by the operator until they are locked: ``end_final`` says
        whether they are. ``message`` says, in words, when either is not so."""
        if round_num is not None and day is not None:
            raise ValueError("give round_num or day, not both")
        if day is not None:
            round_num = self.round_for_day(day)
        elif round_num is None:
            round_num = self.get_current_round() or self.competition.latest_round_id()
            if not round_num:
                raise ValueError("there is no round yet")
        details = self.competition.round(round_num)
        oracle = self.competition.oracle()
        start = self.competition.prices(oracle, details.asset_ids, details.price_reference_start)
        if start is None:
            raise RuntimeError(
                f"the oracle {oracle.address} has no start prices for round {round_num}, which the "
                "contract requires before a round opens: the RPC or the oracle is not what it "
                "should be")
        end = self.competition.prices(oracle, details.asset_ids, details.price_reference_end)
        final = end is not None and self.competition.prices_locked(
            oracle, details.asset_ids, details.price_reference_end)
        result = {
            "round": round_num,
            "phase": details.phase,
            "price_reference_start": details.price_reference_start,
            "price_reference_end": details.price_reference_end,
            "oracle": oracle.address,
            "end_recorded": end is not None,
            "end_final": final,
            "prices": {
                symbol: {"start": _price(start[i]), "end": None if end is None else _price(end[i])}
                for i, symbol in enumerate(details.symbols)
            },
        }
        ends_at = datetime.fromtimestamp(details.price_reference_end, timezone.utc)
        if end is None:
            result["message"] = (f"the end prices of round {round_num} are not recorded yet: its "
                                 f"price reference end is {ends_at:%Y-%m-%d %H:%M} UTC")
        elif not final:
            result["message"] = (f"the end prices of round {round_num} are recorded but not "
                                 "locked yet: they may still change")
        return result

    # ── Account ────────────────────────────────────────────────────────────────────────────────

    def get_account(self) -> dict:
        """The chosen subaccount of the owner this key is linked to, checked on chain to be one of
        this competition's, and what is set around it: its ``number``, the ``owner_number`` and
        ``owner`` (the owner's wallet), whether this object's key (``sender``) ``can_submit`` for
        it, its ``free`` and ``locked`` balances in whole tokens, and the ``token``'s symbol. The
        owner and its list come from one block; the other values are read one by one after it,
        so they may come from a later block (``status`` reads them all from one).

        ``gas`` is the balance, in whole coins of the chain, of the key that pays for what this
        object sends (``gas_address``, the ``sender``). ``gas_covers`` is about how many
        submissions it could send one after another at the chain's price now, each counted as
        the node counts it before taking it: the gas limit the SDK sends for one (375,000, with
        its margin) times the top price it sets, the tip plus twice the base fee (``None`` if
        the chain gives no base fee). It pays less than that, so it goes further; but at 0 the
        node turns a submission away, which the SDK says before sending. ``gas_low`` is whether
        that is fewer than 20, or there is no gas at all: time to send that address more."""
        owner_number, owner, _, address = self._resolve()
        subaccount = self.competition.check_subaccount(address, owner_number=owner_number)
        sender = self.sender
        return {
            "subaccount": subaccount,
            "number": self.number,
            "owner_number": owner_number,
            "owner": owner,
            "sender": sender,
            "can_submit": self.competition.can_submit(subaccount, sender),
            "free": self._whole(self.competition.free_balance(subaccount)),
            "locked": self._whole(self.competition.locked_balance(subaccount)),
            "token": self.competition.token.functions.symbol().call(),
            **self._gas_of(sender),
        }

    def _gas_of(self, payer: str | None) -> dict:
        """``payer``'s gas and how many submissions it covers, for ``get_account``."""
        if payer is None:
            return {"gas": None, "gas_address": None, "gas_covers": None, "gas_low": None}
        eth = self.competition.w3.eth
        gas = eth.get_balance(payer)
        base = eth.get_block("latest").get("baseFeePerGas")
        covers = None  # a chain that gives no base fee gives no price to count with
        if base and base > 0:
            top_price = max_fee_per_gas(base, max(eth.max_priority_fee, 0))
            covers = gas // (with_margin(SUBMISSION_GAS) * top_price)
        return {
            "gas": Decimal(gas) / 10**18,
            "gas_address": payer,
            "gas_covers": covers,
            "gas_low": gas == 0 or (covers is not None and covers < LOW_GAS_SUBMISSIONS),
        }

    def get_balance(self) -> dict:
        """The subaccount's tokens in the competition: ``free`` can be staked (the owner can also
        withdraw it on the website); ``locked`` is staked on challenges still running."""
        subaccount = self._need_subaccount()
        return {
            "free": self._whole(self.competition.free_balance(subaccount)),
            "locked": self._whole(self.competition.locked_balance(subaccount)),
        }

    def stake_threshold(self) -> Decimal:
        """The smallest stake a submission may carry."""
        return self._whole(self.competition.stake_threshold())

    # ── A round the operator did not finish ────────────────────────────────────────────────────

    def release_stake(self, round_num: int) -> str:
        """Returns the stake the subaccount still has locked on an aborted round to its free
        balance, whole.

        Any key may send it, for any subaccount: it goes straight to the competition and moves
        the stake only to that subaccount's own free balance. The subaccount is checked to be
        one of this competition's first. A subaccount with a submission there but nothing
        locked (its stake was released already, by anyone, or settled before the abort) is
        refused here, before anything is sent: the competition would accept the call and do
        nothing with it. A round that is not aborted is refused by the competition
        (``NotAbortedPhase``), and so is a subaccount that never submitted to it
        (``NoLockedStake``); nothing is sent then either. Aborting a round is for the
        subaccount's owner, through the subaccount, once the round's evaluation deadline has
        passed and only while it is not fully evaluated: the SDK does not do it. It makes no
        upgrade check."""
        owner_number, _, _, address = self._resolve()
        subaccount = self.competition.check_subaccount(address, owner_number=owner_number)
        held = self.competition.submission(round_num, subaccount)
        if held.exists and held.locked_stake == 0:
            raise RuntimeError(
                f"the subaccount {subaccount} has nothing locked in round {round_num}: its stake "
                "was released already or settled; nothing was sent")
        return self.competition.release_aborted_stakes(round_num, [subaccount])

    # ── Submitting ─────────────────────────────────────────────────────────────────────────────

    def upload_predictions(
        self,
        file_path: str | None = None,
        *,
        df=None,
        predictions: dict | None = None,
        round_num: int | None = None,
        stake=None,
        dry_run: bool = False,
    ):
        """Seals the predictions and submits them to a round, for the subaccount.

        Give one of ``file_path`` (a CSV with ``symbol`` and ``prediction`` columns), ``df`` (the
        same as a DataFrame) or ``predictions`` (values by symbol). ``round_num`` defaults to the
        current round.

        The stake comes from the subaccount's free balance. Submitting again to the same round
        replaces the earlier submission, stake included: the round's stake becomes ``stake``, and
        any difference moves to or from the free balance. Left out, ``stake`` is what the earlier
        submission to this round staked, or for a first submission the smallest stake allowed.
        Both are as the RPC reports them, like the round's key and its list of assets:
        ``max_stake`` caps the stake whatever the RPC says.

        The prediction is sealed for the subaccount's address, which is the staker. The
        transaction goes to the subaccount, signed by this object's key, after the owner the key
        is linked to is read again and held to the SDK's note, and the subaccount, the scoring
        engine, the oracle and the upgrade settings are checked on chain (``OwnerChanged``,
        ``SubaccountRefused``, ``SigningRefused``, ``UpgradeChanged`` otherwise).

        Before that, the sealed submission is checked as the operator will open it after the
        deadline, as far as can be done without the round's private key: the sealed key's shape,
        the prediction decrypting with its own key, and the commitment, ours and the contract's
        ``computeSubmissionHash``, matching it (``SealCheckFailed``, with the operator's reason,
        otherwise). Whether the sealed key opens with the round's key can only be known after the
        deadline (``verify_round``).

        Only the held assets (the values that are not zero) are written and sent. The competition
        accepts at most ``maxHeldAssets`` of them, a cap its manager sets: a prediction holding
        more is refused before sending (``ValueError``), and so is every submission while the cap
        is 0.

        Returns the transaction hash. With ``dry_run`` nothing is sent: the result is what would
        be, as a dict with the ``sealed`` submission, the transaction's ``to`` (the subaccount)
        and ``calldata``, its ``sender``, the ``subaccount``, the ``round`` and the ``stake``.
        """
        if sum(x is not None for x in (file_path, df, predictions)) != 1:
            raise ValueError("give exactly one of file_path, df or predictions")
        if file_path is not None:
            import pandas  # pylint: disable=import-outside-toplevel

            df = pandas.read_csv(file_path)
        if df is not None:
            predictions = payload.from_frame(df)
        if round_num is None:
            round_num = self.get_current_round()
            if round_num is None:
                raise RuntimeError(_NO_ROUND)
        details = self.competition.round(round_num)
        if not details.is_open:
            raise RuntimeError(f"round {round_num} is {details.phase.lower()}, not open")
        values = payload.build(predictions, details.symbols, competition=self.competition_type)
        if len(values) != len(details.asset_ids):  # round() refuses this; held here as well
            raise RuntimeError(f"round {round_num} has {len(details.asset_ids)} assets, not "
                               f"{len(values)}; nothing was sent")
        owner_number, _, _, subaccount = self._resolve()
        sealed = seal(subaccount, round_num, values, details.public_key,
                      assets=len(details.asset_ids))
        if sealed.submission_hash != self.competition.compute_submission_hash(
            subaccount, round_num, sealed.request_id, values
        ):
            raise SealCheckFailed(
                2, "the contract, as the RPC reports it, computes another commitment for this "
                "prediction, and the contract recomputes it at evaluation"
            )
        if stake is not None:
            units = self._units(stake)
        else:
            earlier = self.competition.submission(round_num, subaccount).locked_stake
            units = earlier or self.competition.stake_threshold()
        if self._max_stake is not None and units > _base_units(
            self._max_stake, self._token_decimals(), "stake"
        ):
            raise ValueError(
                f"a stake of {self._whole(units)} is above your max_stake ({self._max_stake}); "
                "nothing was sent"
            )
        if dry_run:
            subaccount = self.competition.check_subaccount(subaccount, self.sender, owner_number)
            self.competition.check_engine_and_oracle("submit")
            self.competition.check_upgrades("submit")
            return {
                "round": round_num,
                "subaccount": subaccount,
                "sender": self.sender,
                "stake": self._whole(units),
                "sealed": sealed,
                "to": subaccount,
                "calldata": self.competition.submit_calldata(round_num, sealed, units),
            }
        return self.competition.submit(round_num, subaccount, sealed, units,
                                       owner_number=owner_number)

    def withdraw_submission(self, round_num: int | None = None) -> str:
        """Takes back the subaccount's submission to an open round, through the subaccount, checked
        as for a submission, except that the upgrade checks never stop it (what they find is
        printed); its stake becomes free again."""
        round_num = self.get_current_round() if round_num is None else round_num
        if round_num is None:
            raise RuntimeError(_NO_ROUND)
        owner_number, _, _, subaccount = self._resolve()
        return self.competition.withdraw_submission(round_num, subaccount,
                                                    owner_number=owner_number)

    def submission_status(self, round_num: int | None = None) -> dict | None:
        """The subaccount's submission to a round, or ``None`` if there is none."""
        round_num = self.get_current_round() if round_num is None else round_num
        if round_num is None:
            return None
        info = self.competition.submission(round_num, self._need_subaccount())
        return self._describe(round_num, info) if info.exists else None

    def round_model_performances(self, last: int = 10) -> list[dict]:
        """The subaccount's submissions among the ``last`` most recent rounds, newest first."""
        staker, latest, out = self._need_subaccount(), self.competition.latest_round_id(), []
        for round_num in range(latest, max(latest - last, 0), -1):
            info = self.competition.submission(round_num, staker)
            if info.exists:
                out.append(self._describe(round_num, info))
        return out

    def verify_round(  # pylint: disable=too-many-locals
        self, round_num: int, max_pages: int = 100
    ) -> dict:
        """After a round's key is published: opens the subaccount's submission with it, as anyone
        can for any submission, and checks that what opens matches the commitment the contract
        holds. ``predictions`` in the result are the values that were sealed: compare them with
        what you meant to send, which the SDK keeps no record of.

        The result also says:

        - ``published_key_is_the_rounds``: whether the key the operator published is the private
          half of the round's public key, as the RPC gives that now. ``None`` if that public key
          is not a usable key.
        - ``invalidated``: whether the operator invalidated the submission: score 0, and the
          stake comes back whole when the round settles. ``True`` comes with
          ``invalidation_reason``. ``False`` is only said on evidence: a score that is not 0, the
          contract's own record of scoring it, or a round that was aborted first. ``None`` means
          it cannot be told, and ``invalidated_unknown`` says why: the submission is not
          evaluated yet, so it may still be invalidated; or neither record was found within
          ``max_pages`` (give more); or the RPC shows neither in any block up to its latest (it
          is behind, or has dropped old logs: more pages will not help); or it refused the search.
        - ``note``, when something does not fit: a submission that opens here and was
          invalidated all the same; an invalidation for another reason than this check finds;
          or a published key that is not the round's, when the submission opens with it or was
          invalidated. If the sealed key does not open and the published key is not the
          round's, ``reason`` says so. These are to raise with the operator.

        It does not fetch prices or work the score out again: ``score`` is what the contract
        holds. Everything is read from the one RPC.

        The submission is searched for backwards from the round's submission deadline, and the key
        forwards from the end of its price window, at most ``max_pages`` pages of 1,000 blocks
        each. Only when the score is exactly 0, the record of how it was evaluated is searched
        for as well: forwards from the key, two queries a page, and, failing that, an
        invalidation back to the deadline, each at most ``max_pages`` pages again.
        """
        staker = self._need_subaccount()
        events = self.competition.contract.events
        details = self.competition.round(round_num)
        if details.phase in ("Open", "Closed"):
            raise RuntimeError(f"round {round_num}'s key is not published yet")
        held = self.competition.submission(round_num, staker)
        if not held.exists:
            raise RuntimeError(f"no submission from {staker} to round {round_num}")
        latest = self.competition.w3.eth.block_number
        deadline_block = self._block_at(details.submission_deadline, latest)
        sent = self._find_log(
            events.Submission,
            {"challengeId": round_num, "staker": staker},
            (deadline_block, 0),
            max_pages,
        )
        if sent is None or bytes(sent["args"]["submissionHash"]) != bytes(held.submission_hash):
            raise RuntimeError(f"the submission from {staker} to round {round_num} was not found")
        revealed = self._find_log(
            events.AdminPrivateKeyRevealed,
            {"challengeId": round_num},
            (self._block_at(details.price_reference_end, latest), latest),
            max_pages,
        )
        if revealed is None:
            raise RuntimeError(f"round {round_num}'s published key was not found")
        args = sent["args"]
        sealed = SealedSubmission(
            submission_hash=bytes(args["submissionHash"]),
            sealed_key=bytes(args["encryptedSymmetricKey"]),
            encrypted_prediction=bytes(args["encryptedPayload"]),
            request_id=bytes(args["requestId"]),
        )
        key = bytes(revealed["args"]["adminPrivateKey"])
        try:
            key_is_the_rounds = is_key_pair(key, details.public_key)
        except ValueError:
            key_is_the_rounds = None  # the round's public key, as read, is not a usable key
        try:
            values = open_sealed(key, staker, round_num, sealed, len(details.asset_ids))
            failure = None
        except OpenError as error:
            values, failure = None, error
        try:
            verdict = self._invalidation(
                details, staker, held, (deadline_block, revealed["blockNumber"], latest), max_pages
            )
        except (Web3RPCError, BadResponseFormat, RPCUnavailable):
            # An RPC that refuses or garbles the search: what was opened is still worth returning.
            verdict = {"invalidated": None, "invalidated_unknown": "the RPC refused the search"}
        checks = {"published_key_is_the_rounds": key_is_the_rounds, **verdict}
        notes = self._verify_notes(values is not None, str(failure), checks)
        if notes:
            checks["note"] = "; ".join(notes)
        if values is None:
            reason = str(failure)
            if key_is_the_rounds is False and failure.reason == 0:
                reason = ("the sealed key does not open with the published key, and that key is "
                          "not the private half of the round's public key as the RPC gives it. "
                          "If that public key is right, the operator published the wrong key, "
                          "and nothing sealed to the round's public key opens with it")
            return {"round": round_num, "opens": False, "reason": reason, **checks}
        return {
            "opens": True,
            "predictions": {
                symbol: (None if value == MISSING else Decimal(value) / payload.SCALE)
                for symbol, value in zip(details.symbols, values)
            },
            **self._describe(round_num, held),
            **checks,
        }

    @staticmethod
    def _verify_notes(opens: bool, failure: str, checks: dict) -> list[str]:
        """What does not fit between what ``verify_round`` opened, the published key and the
        operator's invalidation; ``failure`` is why it did not open, when it did not."""
        wrong_key = checks["published_key_is_the_rounds"] is False
        notes = []
        if wrong_key and opens:
            notes.append("the submission opens with the published key, but that key is not the "
                         "private half of the round's public key as the RPC gives it now")
        if checks["invalidated"]:
            if opens:
                notes.append("the operator invalidated this submission, although it opens with "
                             "the published key and matches its commitment")
            elif failure != checks["invalidation_reason"]:
                notes.append("the operator's reason for invalidating is not the one this check "
                             "finds")
            if wrong_key:
                notes.append("it was invalidated, and the published key is not the round's")
        return notes

    @staticmethod
    def _invalidated_for(log) -> dict:
        """The verdict a ``SubmissionInvalidated`` log gives, with the operator's reason in words.
        """
        reason = log["args"]["reason"]
        return {"invalidated": True,
                "invalidation_reason": OpenError.REASONS.get(reason, f"reason {reason}")}

    def _invalidation(  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-return-statements
        self, details: Round, staker: str, held: SubmissionInfo, blocks: tuple[int, int, int],
        max_pages: int,
    ) -> dict:
        """Whether the operator invalidated the submission. ``blocks`` are the deadline's, the
        published key's and the latest.

        The contract keeps no flag. An invalidation sets the score to exactly 0 and marks the
        submission evaluated, so a score that is not 0 was not one. A submission not yet
        evaluated can still be invalidated until its round leaves the evaluating phase, which it
        can only do unevaluated by being aborted. For an evaluated score of exactly 0 the contract
        has emitted exactly one of two events: ``ParticipantScored`` (scored in the ordinary way,
        only possible once the key is published) or ``SubmissionInvalidated`` (possible from the
        deadline on). So "not invalidated" is only said on seeing the first, never on not finding
        the second: a provider that is behind or has dropped old logs would otherwise turn into
        a wrong "no"."""
        if not held.evaluated:
            if details.phase == "Aborted":
                return {"invalidated": False}
            return {"invalidated": None, "invalidated_unknown": "not evaluated yet"}
        if held.score != 0:
            return {"invalidated": False}
        deadline_block, key_block, latest = blocks
        events = self.competition.contract.events
        filters = {"challengeId": details.id, "staker": staker}

        edge = key_block
        for _ in range(max_pages):
            far = min(edge + _PAGE - 1, latest)
            found = events.SubmissionInvalidated().get_logs(
                from_block=edge, to_block=far, argument_filters=filters
            )
            if found:
                return self._invalidated_for(found[-1])
            if events.ParticipantScored().get_logs(
                from_block=edge, to_block=far, argument_filters=filters
            ):
                return {"invalidated": False}
            if far >= latest:
                break
            edge = far + 1
        # Not found from the key on. An invalidation may also precede the key: back to the first
        # block the round could be closed in, which is the first at the deadline's own second.
        first = self._first_block_at(details.submission_deadline, deadline_block)
        if key_block > first:
            found = self._find_log(
                events.SubmissionInvalidated, filters, (key_block - 1, first), max_pages
            )
            if found is not None:
                return self._invalidated_for(found)
        if latest - key_block >= max_pages * _PAGE or key_block - first > max_pages * _PAGE:
            return {"invalidated": None,
                    "invalidated_unknown": "no record of it found within max_pages"}
        return {"invalidated": None,
                "invalidated_unknown": "the RPC shows no record of it between the deadline and "
                                       "the latest block"}

    # ── Helpers ────────────────────────────────────────────────────────────────────────────────

    def _first_block_at(self, timestamp: int, block: int) -> int:
        """The earliest block sharing ``timestamp`` with those just before ``block``: ``block``
        itself unless earlier ones are at ``timestamp`` or later."""
        eth = self.competition.w3.eth
        while block > 0 and eth.get_block(block - 1)["timestamp"] >= timestamp:
            block -= 1
        return block

    def _block_at(self, timestamp: int, latest: int) -> int:
        """The last block at or before ``timestamp`` (block 0 if there is none).

        Steps back from ``latest`` in doubling strides, then halves the last stride, so it reads
        only blocks no further back than twice the distance to the answer: many providers refuse
        blocks older than their recent history, which a search from block 0 would ask for."""
        eth = self.competition.w3.eth

        def at_or_before(number: int) -> bool:
            return eth.get_block(number)["timestamp"] <= timestamp

        low, high, stride = 0, latest, 1
        while high > 0:
            probe = max(high - stride, 0)
            if at_or_before(probe):
                low = probe
                break
            high, stride = probe - 1, stride * 2
        while low < high:
            middle = (low + high + 1) // 2
            if at_or_before(middle):
                low = middle
            else:
                high = middle - 1
        return low

    @staticmethod
    def _find_log(event, filters: dict, span: tuple[int, int], max_pages: int):
        """The first matching log met walking from block ``span[0]`` towards block ``span[1]``; of
        several in one page, the latest."""
        edge, towards = span
        step = 1 if towards >= edge else -1
        for _ in range(max_pages):
            if step == 1:
                far = min(edge + _PAGE - 1, towards)
            else:
                far = max(edge - _PAGE + 1, towards)
            logs = event().get_logs(
                from_block=min(edge, far), to_block=max(edge, far), argument_filters=filters
            )
            if logs:
                return logs[-1]
            if far == towards:
                break
            edge = far + step
        return None

    def _describe(self, round_num: int, info: SubmissionInfo) -> dict:
        return {
            "round": round_num,
            "stake": self._whole(info.stake),
            "evaluated": info.evaluated,
            "settled": info.settled,
            "score": Decimal(info.score) / payload.SCALE if info.evaluated else None,
            "settlement": self._whole(info.settlement) if info.evaluated else None,
        }

    # ── The owner this key is linked to ───────────────────────────────────────────────────────

    def pin_note(self) -> PinNote:
        """The SDK's note for this key (``yiedl.v3.pin``): the owner it recorded, and the link
        statements it signed."""
        if self._note is None:
            raise RuntimeError(f"this {_NEEDS_KEY}")
        return self._note

    def _registry_address(self) -> str:
        """The registry the note is kept for: the one the SDK holds, or else the one the
        competition names, checked both ways."""
        # pylint: disable-next=protected-access
        return self.competition._registry_address or self.competition.registry.address

    def _hold(self, owner_number: int, wallet: str) -> None:
        """Holds the owner the registry names to the note: recorded the first time, and
        ``OwnerChanged`` if it ever differs."""
        self.pin_note().check(self.competition.chain_id, self._registry_address(), owner_number,
                              wallet)

    def _one_block(self, listing: bool) -> dict:  # pylint: disable=too-many-locals
        """The owner this key is linked to and that owner's subaccounts, from one block, held to
        the note; with ``listing``, also which of them the key may submit for, their balances,
        the open rounds and which subaccounts submitted to the newest.

        The official HyperEVM node answers every read at its latest block, whatever block is
        asked, so reads that must agree are made in one ``eth_call`` through Multicall3. Their
        arguments depend on one another (the owner's number, then its list), so they are first
        read one by one to learn them, then all read again in that one call, whose answers alone
        are used; if the chain moved in between, it is read again."""
        self.pin_note()  # needs the key
        competition, key = self.competition, self.sender
        functions = competition.contract.functions
        for _ in range(ONE_BLOCK_TRIES):
            owner_number, wallet = competition.owner_of_delegate(key)
            # Held to the note at once: nothing of another owner is read.
            self._hold(owner_number, wallet)
            if owner_number == 0:  # one read: one block
                return {"owner_number": 0, "owner": wallet}
            found = competition.subaccounts_of_owner(owner_number)
            open_ids = competition.open_round_ids() if listing else []
            registry = competition.registry.functions
            starts = list(range(0, len(found) + 1, 100))
            reads = [Read.of(registry.ownerOfDelegate(key)),
                     *[Read.of(registry.getSubaccountsOfOwner(owner_number, s, 100))
                       for s in starts]]
            round_num = open_ids[-1] if open_ids else None
            if listing:
                reads += [Read.of(functions.getOpenChallenges(0, 100)),
                          *[Read.of(registry.canSubmit(a, key)) for a in found]]
                if found:
                    reads += [Read.of(functions.getBalances(found)),
                              Read.of(functions.getTotalLocked(found))]
                    if round_num is not None:
                        reads.append(Read.of(functions.getSubmissionInfoBatch(round_num, found)))
            # The cap, last: a registry whose program predates it (staging3's) fails this read.
            reads.append(Read.of(registry.maxSubaccounts(), may_fail=True))
            answers = one_block(competition.w3, reads)
            answers, cap = answers[:-1], answers[-1]
            (number_now, wallet_now), pages = answers[0], answers[1:1 + len(starts)]
            listed = [Web3.to_checksum_address(a) for page, _ in pages for a in page]
            same = (number_now, Web3.to_checksum_address(wallet_now)) == (owner_number, wallet)
            same = same and listed == found and len(pages[-1][0]) < 100
            if listing:
                rest = answers[1 + len(starts):]
                same = same and sorted(rest[0][0]) == open_ids
            if not same:
                continue  # the chain moved between the reads: read again
            self._hold(owner_number, wallet)
            snapshot = {"owner_number": owner_number, "owner": wallet, "subaccounts": found,
                        "max_subaccounts": cap}
            if listing:
                snapshot["round"] = round_num
                snapshot["listing"] = self._listed(found, rest[1:], round_num)
                snapshot["free"] = list(rest[1 + len(found)]) if found else []
            return snapshot
        raise RuntimeError("the chain changed every time the owner and its subaccounts were "
                           "read; try again")

    def _listed(self, found: list[str], answers: list, round_num) -> list[dict]:
        """The subaccounts the key may submit for, numbered by their place in the owner's list,
        with balances and submissions, from ``answers`` of one block."""
        allowed, rest = answers[:len(found)], answers[len(found):]
        if not found:
            return []
        free, locked = rest[0], rest[1]
        submitted = [None] * len(found)
        if round_num is not None:
            submitted = [bytes(info[0]) != bytes(32) for info in rest[2]]
        if not len(free) == len(locked) == len(submitted) == len(found):
            raise RuntimeError("the RPC gave answers for other subaccounts than asked")
        return [
            {"number": i, "name": f"Subaccount {i}", "address": address,
             "free": self._whole(f), "locked": self._whole(lk), "submitted": s}
            for i, (address, ok, f, lk, s) in enumerate(
                zip(found, allowed, free, locked, submitted), 1) if ok is True
        ]

    def _resolve(self) -> tuple[int, str, int, str]:
        """The owner's number and wallet, read again now and held to the note, and the chosen
        subaccount's number and address from that owner's list in the registry, both from one
        block. ``NotLinked`` when the key is not linked; ``SubaccountRefused`` when the choice
        does not fit the list."""
        snapshot = self._one_block(listing=False)
        owner_number, wallet = snapshot["owner_number"], snapshot["owner"]
        if owner_number == 0:
            raise NotLinked(f"this key ({self.sender}) is not linked to an owner in the "
                            f"{self.competition_type} competition: {_HOW_TO_LINK}")
        found = snapshot["subaccounts"]
        where = f"the {self.competition_type} competition"
        if not found:
            raise SubaccountRefused(
                f"owner {owner_number} has no subaccount in {where}: the owner creates them on "
                "the website's Daily page"
            )
        number = self._choice
        if number is None:
            if len(found) > 1:
                listing = ", ".join(f"{i} = {a}" for i, a in enumerate(found, 1))
                raise SubaccountRefused(
                    f"owner {owner_number} has {len(found)} subaccounts in {where}: choose one by "
                    f"its number, subaccount=1 to {len(found)} (or YIEDL_SUBACCOUNT): {listing}"
                )
            number = 1
        if number > len(found):
            raise SubaccountRefused(
                f"there is no subaccount {number}: owner {owner_number} has {len(found)} in "
                f"{where}"
            )
        self._address, self.number = found[number - 1], number
        return owner_number, wallet, number, self._address

    def _need_subaccount(self) -> str:
        """The chosen subaccount's address, taken from the registry's own list of the linked
        owner's subaccounts, for reading; everything that signs reads it again."""
        if self._address is None:
            self._resolve()
        return self._address

    @property
    def subaccount(self) -> str:
        """The address of the chosen subaccount, the staker, from the registry's list of the
        linked owner's subaccounts."""
        return self._need_subaccount()

    def get_subaccounts(self) -> list[dict]:
        """The subaccounts of the owner this key is linked to, in this competition, in the
        registry's order, numbered from 1, all from one block (one call through Multicall3),
        keeping only those the key may submit for: each with its ``number``, ``name``
        ("Subaccount 1", ...), ``address``, ``free`` and ``locked`` balances in whole tokens, and
        ``submitted``: whether it has a submission in the newest open round (``None`` when no
        round is open). A number is what ``subaccount=`` (or ``YIEDL_SUBACCOUNT``) and
        ``for_subaccount`` choose by. ``NotLinked`` when the key is not linked.

        The list also carries ``created``, how many subaccounts the owner has in this
        competition, and ``max_subaccounts``, the registry's cap on them (``None`` for a registry
        whose program predates the cap, as staging3's does)."""
        snapshot = self._one_block(listing=True)
        if snapshot["owner_number"] == 0:
            raise NotLinked(f"this key ({self.sender}) is not linked to an owner in the "
                            f"{self.competition_type} competition: {_HOW_TO_LINK}")
        return Subaccounts(snapshot["listing"], created=len(snapshot["subaccounts"]),
                           max_subaccounts=snapshot["max_subaccounts"])

    # ── For the owner: new subaccounts, and free balance moved between them ───────────────────

    def create_subaccount(self) -> dict:
        """Creates a subaccount for the owner this key is linked to, in this competition, sent by
        this key to the registry (``createSubaccountFor``), so the key needs the chain's coin for
        gas. It belongs to the owner exactly as one the owner creates on the website. Returns its
        ``number`` (the last, in the owner's list), its ``address`` and the ``transaction``.

        The owner's number is the one in the SDK's note, after the registry's answer is held to
        it (``OwnerChanged`` otherwise). Refused before anything is sent: a key that is not linked
        (``NotLinked``), an owner already at the registry's cap (``SubaccountRefused``, with the
        count), and a registry whose program does not have this function yet (staging3's).

        Once the owner has more than one subaccount, an object made without ``subaccount=``
        refuses to submit until one is chosen."""
        snapshot = self._linked_snapshot(listing=False)
        owner_number = self._pinned_owner(snapshot)
        found, cap = snapshot["subaccounts"], snapshot["max_subaccounts"]
        where = f"the {self.competition_type} competition"
        if cap is None:
            raise SubaccountRefused(
                f"the registry of {where} cannot create a subaccount for its owner from this key "
                "yet (its program predates createSubaccountFor): the owner creates them on the "
                "website's Daily page; nothing was sent")
        if len(found) >= cap:
            raise SubaccountRefused(
                f"owner {owner_number} has {len(found)} subaccounts in {where}, the most the "
                f"registry allows ({cap}); nothing was sent")
        transaction = self.competition.create_subaccount_for(owner_number)
        for wait in (*client.NODE_BEHIND_WAITS, None):  # a node may answer from before it
            after = self._linked_snapshot(listing=False)
            now = after["subaccounts"]
            if self._pinned_owner(after) == owner_number and now[:-1] == found and len(
                    now) == len(found) + 1:
                return {"number": len(now), "address": now[-1], "transaction": transaction}
            if wait is not None:
                time.sleep(wait)
        return {"number": None, "address": None, "transaction": transaction,
                "message": "the subaccount was created, but the node's list of the owner's "
                           "subaccounts did not grow by exactly one yet: get_subaccounts() "
                           "shows it"}

    def move(self, from_subaccount: int, to_subaccount: int, amount) -> dict:
        """Moves ``amount`` tokens (whole tokens, as stakes are given) of free balance from the
        owner's subaccount number ``from_subaccount`` to number ``to_subaccount``, both numbered
        as ``get_subaccounts`` numbers them, in one transaction; ``move_many`` takes several.
        Locked stakes never move; the tokens stay the owner's.

        A move changes what each model can stake: the free balance a subaccount stakes from.
        ``max_stake`` does not apply to moves."""
        return self.move_many([(from_subaccount, to_subaccount, amount)])

    def move_many(self, moves: list) -> dict:
        """Several moves of free balance between the owner's subaccounts, each
        ``(from_subaccount, to_subaccount, amount)`` as in ``move``, made in order by this key
        through the registry (``moveBalances``), so the key needs the chain's coin for gas: in
        transactions of at most ``MAX_MOVES_PER_TRANSACTION`` (15) moves each, since 19 moves
        into empty subaccounts take 98% of one of HyperEVM's small blocks. How many transactions
        there will be is printed (on stderr) before the first is sent. Within one transaction,
        one move refused refuses its whole transaction; a transaction that fails after others
        went through says which were sent.

        Refused before anything is sent: a key that is not linked (``NotLinked``), a number that
        is not one of the owner's subaccounts, a move from a subaccount to itself, an amount that
        is not above zero, and an amount above the source's free balance at that point of the
        list (``SubaccountRefused``). The owner and its subaccounts are read from one block and
        held to the SDK's note, as for a submission, and each subaccount is checked on chain to
        be that owner's. Returns the ``transactions`` sent, in order, and each subaccount's
        ``free`` balance after, by number, as read afterwards.

        A move changes what each model can stake: the free balance a subaccount stakes from.
        ``max_stake`` does not apply to moves."""
        if not moves:
            raise ValueError("no move given")
        snapshot = self._linked_snapshot(listing=True)
        owner_number = self._pinned_owner(snapshot)
        found, free = snapshot["subaccounts"], list(snapshot["free"])
        where = f"the {self.competition_type} competition"
        if snapshot["max_subaccounts"] is None:
            raise SubaccountRefused(
                f"the registry of {where} cannot move balances from this key yet (its program "
                "predates moveBalances); nothing was sent")
        planned = []
        for entry in moves:
            if not isinstance(entry, (tuple, list)) or len(entry) != 3:
                raise ValueError(f"{entry!r} is not a move (from_subaccount, to_subaccount, "
                                 "amount)")
            source, target = (self._owners_number(n, found, owner_number) for n in entry[:2])
            if source == target:
                raise ValueError(f"a move from subaccount {source} to itself; nothing was sent")
            units = self._units(entry[2], positive=True)
            if units > free[source - 1]:
                raise SubaccountRefused(
                    f"subaccount {source} has {self._whole(free[source - 1])} free at that point, "
                    f"less than the {self._whole(units)} to move from it; nothing was sent")
            free[source - 1] -= units
            free[target - 1] += units
            planned.append((found[source - 1], found[target - 1], units))
        parts = [planned[i:i + MAX_MOVES_PER_TRANSACTION]
                 for i in range(0, len(planned), MAX_MOVES_PER_TRANSACTION)]
        print(f"{len(planned)} move{'s' * (len(planned) > 1)}: {len(parts)} transaction"
              f"{'s' * (len(parts) > 1)} of at most {MAX_MOVES_PER_TRANSACTION} moves",
              file=sys.stderr, flush=True)
        sent = []
        for part in parts:
            try:
                sent.append(self.competition.move_balances(part, owner_number))
            except BaseException as error:
                if sent:
                    error.add_note(f"{len(sent)} of the {len(parts)} transactions were sent "
                                   f"before this one: {', '.join(sent)}")
                raise
        for wait in (*client.NODE_BEHIND_WAITS, None):  # a node may answer from before it
            after = [self.competition.free_balance(address) for address in found]
            if after == free or wait is None:
                break
            time.sleep(wait)
        moved = {"transactions": sent,
                 "free": {i: self._whole(units) for i, units in enumerate(after, 1)}}
        if after != free:
            moved["message"] = ("the free balances read after the move are not the ones it "
                                "makes: the node may be behind, or a stake changed them since")
        return moved

    def _linked_snapshot(self, listing: bool) -> dict:
        """``_one_block``, refusing a key that is not linked (``NotLinked``)."""
        snapshot = self._one_block(listing=listing)
        if snapshot["owner_number"] == 0:
            raise NotLinked(f"this key ({self.sender}) is not linked to an owner in the "
                            f"{self.competition_type} competition: {_HOW_TO_LINK}")
        return snapshot

    def _pinned_owner(self, snapshot: dict) -> int:
        """The owner's number from the SDK's note, once the snapshot's was held to it."""
        pinned = self.pin_note().pinned(self.competition.chain_id, self._registry_address())
        if pinned is None or pinned[0] != snapshot["owner_number"]:
            raise RuntimeError("the SDK's note of the owner does not hold the owner just read; "
                               "nothing was sent")
        return pinned[0]

    def _owners_number(self, number, found: list, owner_number: int) -> int:
        """``number`` as one of the owner's subaccounts' numbers, or refused."""
        choice = _subaccount_choice(number)
        if choice is None or choice > len(found):
            raise SubaccountRefused(
                f"there is no subaccount {number}: owner {owner_number} has {len(found)} in the "
                f"{self.competition_type} competition; nothing was sent")
        return choice

    def status(self) -> dict:
        """Whether this key is linked to an owner in this competition, and if so that owner and
        its subaccounts: cheap enough to call again and again while waiting for the link.

        ``key`` is this object's key's address, the one the website shows next to the link.
        ``linked`` is whether the registry links the key to an owner (``ownerOfDelegate``).
        When it is not, ``message`` says what to do, and nothing more is read unless a link string
        made here for this competition may still be valid (``link_offers_open``). When it is, all
        from one block (one call through Multicall3): ``owner_number`` (the owner's number, which
        a move to another wallet does not change), ``owner`` (its wallet now), ``round`` (the
        newest open round, or ``None``) and ``subaccounts``, as ``get_subaccounts`` gives them,
        with ``subaccounts_created`` (how many the owner has) and ``max_subaccounts`` (the
        registry's cap; ``None`` for a registry whose program predates it).
        The first owner found is recorded in the SDK's note, with a line naming its wallet;
        another owner later raises ``OwnerChanged``. ``link_offers_open``, when present, says
        that a link string made here for this competition may still be usable, and how to cancel
        it. ``network`` is the deployment this object talks to: ``"production"``, ``"staging"``
        (a test deployment built into a development version, with a test token) or ``"not built
        in"`` (a competition given by its address). The status makes no upgrade check:
        ``upgrades()`` does."""
        key = self.sender
        if key is None:
            raise RuntimeError(f"status {_NEEDS_KEY}")
        snapshot = self._one_block(listing=True)
        if snapshot["owner_number"] == 0:
            status = {"key": key, "linked": False,
                      "message": f"this key ({key}) is not linked to an owner in the "
                                 f"{self.competition_type} competition yet: {_HOW_TO_LINK}"}
        else:
            status = {"key": key, "linked": True, "owner_number": snapshot["owner_number"],
                      "owner": snapshot["owner"], "round": snapshot["round"],
                      "subaccounts": snapshot["listing"],
                      "subaccounts_created": len(snapshot["subaccounts"]),
                      "max_subaccounts": snapshot["max_subaccounts"]}
        status["network"] = self.network
        offers = self._open_offers()
        if offers:
            status["link_offers_open"] = offers
        return status

    def _open_offers(self) -> str | None:
        """Whether a link string this SDK made for this competition may still be used: one at a
        nonce the registry has not reached, not expired at the latest block. Nothing is read
        when the note holds no string that could still be valid by this computer's clock."""
        signed = self.pin_note().signed(self.competition.chain_id, self._registry_address())
        if signed is None or signed[1] < time.time() - MAX_CLOCK_DRIFT:
            return None
        highest, valid_until = signed
        if self.competition.w3.eth.get_block("latest")["timestamp"] > valid_until:
            return None
        if self.competition.delegate_nonce(self.sender) > highest:
            return None
        return (f"a link string made for the {self.competition_type} competition is not used "
                "there yet and has not expired: if the key is linked in the other competition "
                "only, or the string went anywhere else, cancel it with revoke_link_offers() "
                f"(python -m yiedl.v3.link revoke --competition {self.competition_type})")

    # ── The link ──────────────────────────────────────────────────────────────────────────────

    def make_link_string(self, valid_seconds: int = DEFAULT_LINK_VALIDITY) -> LinkString:
        """The link string for this key in this competition (``yiedl.v3.link``): paste
        ``.text`` on the website's Daily page. It is a secret until used or expired."""
        return make_link_string(self, valid_seconds=valid_seconds)

    def revoke_link_offers(self) -> dict:
        """Cancels every link string of this key for this competition that was not used: sent by
        the key to the registry, so the key needs the chain's coin for gas. Then checks that the
        registry's nonce for the key is above the highest this SDK ever signed, and revokes
        again if it is not, at most ``MAX_REVOCATIONS`` times in all. Returns the
        ``transactions`` sent, the ``nonce`` now and the ``highest_signed`` (``None`` if this
        SDK signed none here)."""
        signed = self.pin_note().signed(self.competition.chain_id, self._registry_address())
        highest = None if signed is None else signed[0]
        sent = []
        while True:
            sent.append(self.competition.revoke_link_offers())
            nonce = self.competition.delegate_nonce(self.sender)
            if highest is None or nonce > highest:
                return {"transactions": sent, "nonce": nonce, "highest_signed": highest}
            if len(sent) >= MAX_REVOCATIONS:
                raise RuntimeError(
                    f"after {len(sent)} revocations ({', '.join(sent)}) the registry's nonce for "
                    f"this key is {nonce}, still not above {highest}, the highest this SDK signed "
                    "a link statement at: run revoke again, or stop using this key"
                )

    def remove_self_as_delegate(self) -> str:
        """Unlinks this key from its owner in this competition: sent by the key to the registry,
        so the key needs the chain's coin for gas. Works whichever owner the key is linked to,
        recorded or not. The SDK's note keeps the recorded owner: linking the key again to
        another owner needs ``forget_owner`` too."""
        return self.competition.remove_self_as_delegate()

    def forget_owner(self) -> tuple[int, str] | None:
        """Clears the owner the SDK recorded for this key in this competition, and returns it
        (``None`` if none): only after linking the key again to another owner on purpose."""
        self._address = self.number = None
        return self.pin_note().forget(self.competition.chain_id, self._registry_address())

    # ── The upgrade checks ────────────────────────────────────────────────────────────────────

    def _upgrade_guard(self, known, state):
        """What holds the chain to the upgrade record before a submission: the record's guard;
        for a built-in competition this version carries no record for, a stop; for another
        competition given none, nothing (a line says the checks were not made)."""
        if state is not None:
            return upgrade_rules.Guard(state)
        if known is not None:
            return upgrade_rules.Missing(
                "this version of the SDK carries no upgrade record for this built-in "
                "competition, so it cannot check who can upgrade it: install a release that "
                "carries one")
        return None

    def upgrades(self) -> dict:
        """What the upgrade checks find now (``yiedl.v3.upgrades``), without stopping anything:
        ``checked`` (``False``, with ``message``, when there is no record to check against: a
        competition that is not built in, given none, or a built-in one this version carries no
        record for) and ``differences``, each in words."""
        state = self.competition.upgrade_state
        missing = getattr(self.competition.upgrade_guard, "why", None)
        if missing:
            return {"checked": False, "message": missing}
        if state is None:
            return {"checked": False,
                    "message": f"the upgrade checks are not made: the competition "
                               f"{self.competition.address} is not built into this SDK and no "
                               "upgrade record was given (upgrade_state)"}
        return {"checked": True,
                "differences": upgrade_rules.check(self.competition.w3, state)}

    def for_subaccount(self, number: int) -> "YiedlAPI":
        """This API for the owner's subaccount ``number`` (from 1, as ``get_subaccounts``
        numbers them), with the same key and settings."""
        return YiedlAPI(**{**self._settings, "subaccount": number})

    def _token_decimals(self) -> int:
        if self._decimals is None:
            decimals = self.competition.token.functions.decimals().call()
            pinned = self._token_decimals_pinned
            if pinned is not None and decimals != pinned:
                raise RuntimeError(
                    f"the RPC says the token has {decimals} decimals, not the {pinned} this "
                    "SDK expects; nothing was done"
                )
            if not plain_int(decimals) or not 0 <= decimals <= 36:
                raise RuntimeError(f"the RPC gave an impossible number of decimals: {decimals!r}")
            self._decimals = decimals
        return self._decimals

    def _units(self, amount, positive: bool = False) -> int:
        return _base_units(amount, self._token_decimals(), "token", positive)

    def _whole(self, units: int) -> Decimal:
        return Decimal(units) / Decimal(10) ** self._token_decimals()


def _base_units(amount, decimals: int, what: str, positive: bool = False) -> int:
    """``amount`` whole units as base units, exactly. It is a plain number: an int, a float, a
    Decimal or a string of digits with at most one point; finite, not negative, below 2^256, and
    above zero if ``positive``. Digits past ``decimals`` are refused, never rounded."""
    refused = ValueError(f"{amount!r} is not a valid {what} amount")
    if isinstance(amount, bool):
        raise refused
    if isinstance(amount, int):
        if int(amount) < 0:
            raise refused
        whole, fraction = str(int(amount)), ""
    else:
        if isinstance(amount, float):
            text = repr(float(amount))
        elif isinstance(amount, Decimal):
            number = Decimal(amount)  # a plain Decimal, whatever subclass came in
            if not number.is_finite():
                raise refused
            text = format(number, "f")
        elif isinstance(amount, str):
            text = str.__str__(amount).strip()
        else:
            raise refused
        if text.count(".") > 1 or not text.replace(".", "") or \
                any(c not in "0123456789." for c in text):
            raise refused
        whole, _, fraction = text.partition(".")
    fraction = fraction.rstrip("0")
    if len(fraction) > decimals:
        raise refused
    units = int(whole or "0") * 10**decimals + int((fraction or "0").ljust(decimals, "0"))
    if units >= 2**256 or (positive and units == 0):
        raise refused
    return units


class Subaccounts(list):
    """``get_subaccounts``'s list, which also carries ``created``, how many subaccounts the owner
    has, and ``max_subaccounts``, the registry's cap (``None`` when its program predates it)."""

    def __init__(self, entries, *, created: int, max_subaccounts: int | None):
        super().__init__(entries)
        self.created, self.max_subaccounts = created, max_subaccounts


def _price(value: int) -> Decimal | None:
    """An oracle price, an int128 with 18 decimals, as a ``Decimal``, exactly; ``None`` for
    ``PRICE_UNAVAILABLE``."""
    if value == PRICE_UNAVAILABLE:
        return None
    with localcontext() as context:
        context.prec = 100  # the default 28 digits would round a large price
        return Decimal(value) / payload.SCALE


def _day_start(day) -> int:
    """The first second (Unix) of the UTC day ``day``: a ``date``, a ``datetime`` (converted to
    UTC; one without a time zone is read as UTC) or ``"YYYY-MM-DD"``."""
    if isinstance(day, datetime):
        day = (day if day.tzinfo is None else day.astimezone(timezone.utc)).date()
    elif isinstance(day, str):
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", day):
            raise ValueError(f"{day!r} is not a day written YYYY-MM-DD")
        day = date.fromisoformat(day)
    elif not isinstance(day, date):
        raise TypeError("a day is a date, a datetime or a text YYYY-MM-DD")
    return calendar.timegm(day.timetuple())


def _setting_int(name: str, default):
    """An integer setting from the environment, or ``default``."""
    text = os.environ.get(name, "").strip()
    if not text:
        return default
    if not text.isascii() or not text.isdigit():
        raise ValueError(f"{name} must be a whole number, not {text!r}")
    return int(text)


def _setting_decimal(name: str, value) -> Decimal:
    """A positive, finite amount setting."""
    try:
        number = Decimal(str(value).strip())
    except InvalidOperation:
        raise ValueError(f"{name} must be a number, not {value!r}") from None
    if not number.is_finite() or number <= 0:
        raise ValueError(f"{name} must be above zero, not {value!r}")
    return number


def _subaccount_choice(choice) -> int | None:
    """Which subaccount: a number from 1 (an int, or digits as from YIEDL_SUBACCOUNT). Never an
    address: the address always comes from the registry's list of the linked owner's
    subaccounts."""
    if choice is None:
        return None
    if plain_int(choice) or (isinstance(choice, str) and choice.strip().isdigit()
                             and choice.strip().isascii()):
        number = int(choice)
        if number < 1:
            raise ValueError(f"subaccount numbers start at 1, not {number}")
        return number
    raise ValueError(
        f"subaccount is the number of one of the owner's subaccounts (1, 2, ...), not {choice!r}"
    )
