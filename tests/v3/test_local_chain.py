"""The whole participant path against the subaccount contracts on a private local chain.

The chain, the contracts and the operator's side are run by the operations repository's Rust code,
so this also proves that what this SDK seals for a subaccount is opened by the operator. It needs
that repository checked out and built, and Foundry's ``anvil``:

    YIEDL_V3_OPERATIONS_REPO=/path/to/competition-v3-operations pytest tests/v3/test_local_chain.py

Without the variable the test is skipped. The accounts are anvil's public test accounts: Alice and
Bob are owners, Charlie is Alice's delegate and Dave Bob's. What an owner does (subaccounts,
funding, linking the delegate with the string its SDK made) is done by the test itself, as the
website would.
"""
import os
from datetime import datetime, timedelta, timezone
from decimal import Decimal

import pandas
import pytest
from web3 import Web3

from yiedl.v3 import ContractRefused, NotLinked, SubaccountRefused, payload
from yiedl.v3.api import SUBMISSION_GAS

pytestmark = pytest.mark.skipif(
    not os.environ.get("YIEDL_V3_OPERATIONS_REPO"), reason="set YIEDL_V3_OPERATIONS_REPO to run"
)


def _half_long(symbols, size="0.1"):
    """Long the first half of the assets, which the local chain makes rise 10%."""
    return {symbol: Decimal(size) for symbol in symbols[: len(symbols) // 2]}


def test_the_whole_path(chain, tmp_path):  # pylint: disable=too-many-statements,too-many-locals
    """Link, list, submit, resubmit, refusals; the operator opens what was sealed; results."""
    info = chain.info
    symbols, round_num = info["symbols"], info["round"]
    w3 = chain.w3

    # ── The owners' side, on the website in real life ─────────────────────────────────────────
    first, second = chain.create_subaccount("alice"), chain.create_subaccount("alice")
    bobs = chain.create_subaccount("bob")
    chain.fund("alice", first, 500)
    chain.fund("bob", bobs, 500)
    charlie = chain.api("charlie", subaccount=1)
    assert charlie.status()["linked"] is False  # not linked yet
    assert chain.address("charlie") in charlie.status()["message"]
    chain.link("alice", "charlie")
    chain.link("bob", "dave")

    # ── The status, and the list the participant picks from ───────────────────────────────────
    status = charlie.status()
    assert (status["key"], status["linked"], status["owner"]) == (
        chain.address("charlie"), True, chain.address("alice"))
    assert status["owner_number"] == 1 and status["round"] == round_num
    assert [(s["number"], s["address"], s["free"], s["locked"], s["submitted"])
            for s in status["subaccounts"]] == [(1, first, 500, 0, False), (2, second, 0, 0, False)]
    assert charlie.subaccount == first and charlie.for_subaccount(2).subaccount == second

    # ── The round, as the contract describes it ───────────────────────────────────────────────
    assert charlie.check_round_open() and charlie.get_current_round() == round_num
    details = charlie.round_details(round_num)
    assert details == charlie.get_open_rounds()[0]
    assert (details.id, details.phase, details.symbols) == (round_num, "Open", symbols)
    assert details.public_key.hex() == info["challenge_public_key"][2:]
    assert details.submission_deadline == info["submission_deadline"]
    assert charlie.stake_threshold() == info["stake_threshold"]

    account = charlie.get_account()
    assert (account["subaccount"], account["number"], account["owner"]) == (
        first, 1, chain.address("alice"))
    assert (account["owner_number"], account["sender"], account["can_submit"]) == (
        1, chain.address("charlie"), True)
    assert (account["free"], account["locked"], account["token"]) == (500, 0, "YIEDL")
    assert account["gas_address"] == chain.address("charlie") and account["gas"] > 0

    # ── Submitting through the subaccount, three ways in, and replacing ───────────────────────
    assert charlie.submission_status() is None
    tx = charlie.upload_predictions(predictions={symbol: 0.05 for symbol in symbols}, stake=300)
    sent = w3.eth.get_transaction(tx)
    assert (sent["from"], sent["to"], sent["value"]) == (chain.address("charlie"), first, 0)
    first_gas = w3.eth.get_transaction_receipt(tx)["gasUsed"]
    assert first_gas < SUBMISSION_GAS, first_gas  # the figure the gas count is made with
    assert charlie.get_balance() == {"free": 200, "locked": 300}
    assert charlie.submission_status()["stake"] == 300

    frame = pandas.DataFrame({"symbol": symbols[:5], "prediction": [0.2, -0.2, 0.1, -0.1, 0.0]})
    charlie.upload_predictions(df=frame)  # no stake given: the round keeps its 300
    assert charlie.get_balance() == {"free": 200, "locked": 300}

    final = _half_long(symbols)
    path = tmp_path / "predictions.csv"
    pandas.DataFrame({"symbol": list(final), "prediction": list(final.values())}).to_csv(path)
    charlie.upload_predictions(str(path), stake=200)  # a smaller stake frees the difference
    assert charlie.get_balance() == {"free": 300, "locked": 200}
    assert charlie.round_details(round_num).submitters == 1

    # Our commitment is the contract's own, for the subaccount as the staker.
    values = payload.build(final, symbols)
    dry = charlie.upload_predictions(predictions=final, dry_run=True)
    theirs = charlie.competition.compute_submission_hash(first, round_num, bytes(32), values)
    assert dry["sealed"].submission_hash == theirs
    assert (dry["sender"], dry["subaccount"], dry["to"]) == (chain.address("charlie"), first,
                                                             first)
    assert charlie.competition.submission(round_num, first).submission_hash == theirs
    # The dry run's call data is a real submit: sent as it is, the subaccount takes it.
    w3.eth.call({"from": dry["sender"], "to": dry["to"], "data": dry["calldata"]})
    assert charlie.get_balance() == {"free": 300, "locked": 200}  # and it sent nothing

    # ── Bob's delegate, and the owner itself ──────────────────────────────────────────────────
    dave = chain.api("dave")
    assert dave.subaccount == bobs  # one subaccount: no number needed
    short = {symbol: -value for symbol, value in final.items()}
    tx = dave.upload_predictions(predictions=short, stake=200)
    assert (w3.eth.get_transaction(tx)["from"], w3.eth.get_transaction(tx)["to"]) == (
        chain.address("dave"), bobs)
    assert dave.get_balance() == {"free": 300, "locked": 200}

    # ── Refusals, before signing in plain words, or by the contracts' own names ───────────────
    # Each key sees its own owner's subaccounts only; an owner's own wallet is no delegate.
    assert [s["address"] for s in dave.get_subaccounts()] == [bobs]
    assert bobs not in [s["address"] for s in charlie.get_subaccounts()]
    with pytest.raises(NotLinked):
        chain.api("alice", subaccount=1).withdraw_submission()
    with pytest.raises(SubaccountRefused, match="there is no subaccount 3: owner 1 has 2"):
        chain.api("charlie", subaccount=3).upload_predictions(predictions=final)
    with pytest.raises(SubaccountRefused, match="choose one by its number"):
        chain.api("charlie").upload_predictions(predictions=final)
    on_second = charlie.for_subaccount(2)
    with pytest.raises(ContractRefused) as refused:
        on_second.upload_predictions(predictions=final)  # nothing in it yet
    assert refused.value.error == "InsufficientBalance"
    chain.fund("alice", second, 150)
    with pytest.raises(ContractRefused) as refused:
        on_second.upload_predictions(predictions=final, stake=50)
    assert refused.value.error == "BelowStakeThreshold"
    with pytest.raises(ValueError, match="NOTLISTED"):
        on_second.upload_predictions(predictions={"NOTLISTED": 1})

    # The second subaccount submits and takes it back: it is not in the round.
    on_second.upload_predictions(predictions=final)
    assert on_second.get_balance() == {"free": 50, "locked": 100}
    tx = on_second.withdraw_submission()
    assert w3.eth.get_transaction(tx)["from"] == chain.address("charlie")
    assert on_second.submission_status() is None
    assert on_second.get_balance() == {"free": 150, "locked": 0}

    # ── The operator closes and opens what was sealed here ────────────────────────────────────
    opened = chain.command("close")
    assert opened["failures"] == []
    assert set(opened["predictions"]) == {first, bobs}
    assert [int(v) for v in opened["predictions"][first]] == values
    assert [int(v) for v in opened["predictions"][bobs]] == payload.build(short, symbols)

    assert charlie.get_current_round() is None and not charlie.check_round_open()
    with pytest.raises(RuntimeError, match="no round is open"):
        charlie.upload_predictions(predictions=final)
    with pytest.raises(RuntimeError, match="closed, not open"):
        charlie.upload_predictions(predictions=final, round_num=round_num)
    with pytest.raises(RuntimeError, match="not published yet"):
        charlie.verify_round(round_num)
    assert charlie.submission_status(round_num)["evaluated"] is False

    # ── Settlement: Alice's subaccount was right, Bob's wrong ─────────────────────────────────
    assert chain.command("settle")["phase"] == 6
    mine = charlie.verify_round(round_num)
    assert mine["opens"] is True
    assert mine["predictions"] == {s: final.get(s, 0) for s in symbols}  # not held: zero
    assert mine["evaluated"] and mine["settled"] and mine["stake"] == 200
    assert mine["score"] > 0 and mine["settlement"] > 0
    theirs = dave.verify_round(round_num)
    assert theirs["score"] == -mine["score"] and theirs["settlement"] == -mine["settlement"]
    with pytest.raises(RuntimeError, match="no submission"):
        on_second.verify_round(round_num)
    assert charlie.round_model_performances() == [charlie.submission_status(round_num)]
    assert on_second.round_model_performances() == []
    assert charlie.get_balance() == {"free": 500 + mine["settlement"], "locked": 0}
    assert dave.get_balance() == {"free": 500 - mine["settlement"], "locked": 0}

    # ── The owner removes the delegate: the key is refused from then on ──────────────────────
    chain.unlink("alice")
    assert charlie.status()["linked"] is False
    assert Web3.is_address(charlie.status()["key"])


def test_round_prices_and_the_round_of_its_day(chain):
    """The real oracle's prices for the round, as the local chain recorded and locked them at
    both ends (every start 100; the first half of the assets end at 110, the rest at 100), and
    the round found by its day (this chain's clock is in 2023: the day is the round's own)."""
    info = chain.info
    api = chain.api("charlie")
    prices = api.round_prices(info["round"])
    symbols = info["symbols"]
    half = len(symbols) // 2
    assert (prices["round"], prices["end_recorded"], prices["end_final"]) == (
        info["round"], True, True)
    assert (prices["price_reference_start"], prices["price_reference_end"]) == (
        info["price_reference_start"], info["price_reference_end"])
    assert prices["oracle"] == chain.competition.functions.priceOracle().call()
    assert list(prices["prices"]) == symbols
    assert [p["start"] for p in prices["prices"].values()] == [Decimal(100)] * len(symbols)
    assert [p["end"] for p in prices["prices"].values()] == (
        [Decimal(110)] * half + [Decimal(100)] * (len(symbols) - half))
    assert "message" not in prices
    day = datetime.fromtimestamp(info["price_reference_start"], timezone.utc).date()
    assert api.rounds_for_day(day) == [info["round"]] and api.round_for_day(day) == info["round"]
    assert api.round_prices(day=day)["round"] == info["round"]
    assert api.rounds_for_day(day - timedelta(days=1)) == []
