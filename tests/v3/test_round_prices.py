"""A round's start and end prices as the competition's oracle recorded them, and the round of a
day, against the scripted RPC: what an honest node gives, and what a lying one cannot pass off."""
# pylint: disable=protected-access
import calendar
import itertools
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal

import pytest
from eth_abi import encode
from web3 import Web3
from web3.exceptions import ContractLogicError, Web3Exception

import scripted  # pylint: disable=import-error
from scripted import (  # pylint: disable=import-error,unused-import
    COMPETITION, DELEGATE_KEY, ENGINE, ORACLE, REGISTRY, ROUND, TOKEN, WALLET, rpc_fixture,
)
from yiedl.v3 import LocalKeySigner, YiedlAPI, client, deployments

DAY = 86_400
MONDAY = calendar.timegm(date(2026, 11, 23).timetuple())  # 00:00 UTC
E18 = 10**18
SETTLED, OPEN, ABORTED = 6, 1, 7


def _api(**more) -> YiedlAPI:
    return YiedlAPI("http://127.0.0.1:1", COMPETITION, **more)


def _settled_round(rpc, start=MONDAY + 300, end=MONDAY + DAY + 300):
    """Round 7 (BTC, ETH), its prices recorded and locked at both ends; rounds 1 to 6 on the
    days before."""
    rpc.round_times = {i: (SETTLED, start - (ROUND - i) * DAY, end - (ROUND - i) * DAY)
                       for i in range(1, ROUND)}
    rpc.round_times[ROUND] = (SETTLED, start, end)
    rpc.oracle_prices = {start: [59_378_471_364_170_000_000_000, 1_662 * E18],
                         end: [60_000 * E18, client.PRICE_UNAVAILABLE]}
    rpc.oracle_locked = {start, end}
    return start, end


def _batches(rpc) -> int:
    return rpc.calls.count(("competition", "getChallengeInfoBatch"))


# ── The prices ────────────────────────────────────────────────────────────────────────────────

def test_a_settled_rounds_prices_by_symbol_exactly(rpc):
    """Each symbol's start and end price, in the round's order, as exact Decimals; an
    unavailable one is None; a price of 30 digits is not rounded. No key is needed."""
    start, end = _settled_round(rpc)
    rpc.oracle_prices[end][0] = 123456789012345678901234567890
    prices = _api().round_prices(ROUND)
    assert prices == {
        "round": ROUND, "phase": "Settled", "price_reference_start": start,
        "price_reference_end": end, "oracle": ORACLE, "end_recorded": True, "end_final": True,
        "prices": {"BTC": {"start": Decimal("59378.47136417"),
                           "end": Decimal("123456789012.345678901234567890")},
                   "ETH": {"start": Decimal(1662), "end": None}},
    }
    assert list(prices["prices"]) == scripted.SYMBOLS
    asked = [args for kind, name, args in rpc.arguments if name == "getPrices"]
    assert asked == [([0, 1], start), ([0, 1], end)]  # the round's asset ids, at its two times


def test_end_prices_not_recorded_yet_are_none_with_a_message_not_an_error(rpc):
    """The oracle reverts "Price undecided" for the end: every end price is None, and
    ``end_recorded`` and ``message`` say why. Recorded but not locked: ``end_final`` is False."""
    start, end = _settled_round(rpc)
    rpc.round_times[ROUND] = (OPEN, start, end)
    del rpc.oracle_prices[end]
    rpc.oracle_locked = {start}
    prices = _api().round_prices(ROUND)
    assert (prices["end_recorded"], prices["end_final"]) == (False, False)
    assert [p["end"] for p in prices["prices"].values()] == [None, None]
    assert prices["prices"]["BTC"]["start"] == Decimal("59378.47136417")
    end_at = datetime.fromtimestamp(end, timezone.utc)
    assert prices["message"] == (f"the end prices of round {ROUND} are not recorded yet: its price "
                                 f"reference end is {end_at:%Y-%m-%d %H:%M} UTC")
    assert ("oracle", "arePricesLocked") not in rpc.calls
    rpc.oracle_prices[end] = [1, 2]
    prices = _api().round_prices(ROUND)
    assert (prices["end_recorded"], prices["end_final"]) == (True, False)
    assert "recorded but not locked yet" in prices["message"]


def test_which_round(rpc, monkeypatch):
    """``round_num``, or ``day``, or neither: the open round, else the latest; never both."""
    _settled_round(rpc)
    assert _api().round_prices()["round"] == ROUND  # the open one
    api = _api()
    monkeypatch.setattr(api, "get_current_round", lambda: None)
    assert api.round_prices()["round"] == ROUND  # the latest
    assert _api().round_prices(day="2026-11-23")["round"] == ROUND
    with pytest.raises(ValueError, match="round_num or day, not both"):
        _api().round_prices(ROUND, day="2026-11-23")
    rpc.round_times = {}
    monkeypatch.setattr(api, "get_current_round", lambda: None)
    with pytest.raises(ValueError, match="there is no round yet"):
        api.round_prices()


def test_the_oracle_must_be_the_built_in_one(rpc, monkeypatch):
    """For a built-in competition, an oracle other than the one carried is refused before any
    price is read; for one given by its address, the one it names is used."""
    _settled_round(rpc)
    monkeypatch.setattr(deployments, "BUILT_IN", {999: {"updown": deployments.Deployment(
        COMPETITION, REGISTRY, TOKEN, 6, ENGINE, ORACLE)}})
    monkeypatch.setattr(deployments, "UPGRADES", {999: scripted.upgrade_state()})
    api = YiedlAPI("http://127.0.0.1:1", competition_type="updown")
    assert api.round_prices(ROUND)["oracle"] == ORACLE
    rpc.oracle = WALLET
    with pytest.raises(RuntimeError, match=f"price oracle is now {WALLET}, not {ORACLE}, the one "
                                           "this SDK carries; no price was read"):
        api.round_prices(ROUND)
    assert rpc.calls.count(("oracle", "getPrices")) == 2  # only the first call's


@pytest.mark.parametrize("lie, error, match", [
    (lambda prices: prices[:1], RuntimeError, "not one price per asset: 1 for 2"),
    (lambda prices: prices + [5], RuntimeError, "not one price per asset: 3 for 2"),
])
def test_an_answer_that_is_not_one_price_per_asset_is_refused(rpc, lie, error, match):
    """A price list longer or shorter than the round's assets is not mapped to symbols."""
    _settled_round(rpc)
    rpc.prices_lie = lie
    with pytest.raises(error, match=match):
        _api().round_prices(ROUND)


def test_an_answer_that_does_not_decode_is_refused(rpc):
    """An oracle with no code (for a competition given by its address, the one it names is
    used), or a price that is not an int128: an error, and no prices."""
    _settled_round(rpc)
    rpc.oracle = WALLET
    with pytest.raises(Web3Exception):
        _api().round_prices(ROUND)
    rpc.oracle = ORACLE
    word = (2**127).to_bytes(32, "big")  # one past the largest int128
    rpc.oracle_raw = "0x" + (encode(["uint256", "uint256"], [32, 2]) + word + bytes(32)).hex()
    with pytest.raises(Web3Exception):
        _api().round_prices(ROUND)


def test_undecided_said_in_words_only_is_understood_too(rpc):
    """A node that gives "Price undecided" in its message alone, with no revert data: still not
    recorded yet, not an error. The same words with other data are not."""
    _, end = _settled_round(rpc)
    del rpc.oracle_prices[end]
    rpc.undecided_in_words = True
    assert _api().round_prices(ROUND)["end_recorded"] is False
    rpc.undecided_in_words = False
    rpc.oracle_revert = scripted.Reverted(b"\x01", "execution reverted: Price undecided")
    with pytest.raises(ContractLogicError):
        _api().round_prices(ROUND)


def test_any_other_revert_or_no_start_price_is_an_error(rpc):
    """Only "Price undecided", exactly, at the end means not recorded yet: another revert is
    raised, and no start price, which the contract requires before a round opens, is an error."""
    start, _ = _settled_round(rpc)
    rpc.oracle_revert = scripted.revert_with("Price undecided!")
    with pytest.raises(ContractLogicError, match="Price undecided!"):
        _api().round_prices(ROUND)
    rpc.oracle_revert = None
    del rpc.oracle_prices[start]
    with pytest.raises(RuntimeError, match="has no start prices for round 7, which the contract "
                                           "requires"):
        _api().round_prices(ROUND)


# ── The round of a day ────────────────────────────────────────────────────────────────────────

def _brute(rpc, begin) -> list:
    return sorted(i for i, (_, start, _) in rpc.round_times.items()
                  if begin <= start < begin + DAY)


def test_one_round_a_day_with_a_day_skipped(rpc):
    """Production: one round a day. A day skipped has none: ``rounds_for_day`` is empty and
    ``round_for_day`` says so; any other day is found in a few reads."""
    days = [d for d in range(40) if d != 17]
    rpc.round_times = {i + 1: (SETTLED, MONDAY + d * DAY + 300, MONDAY + (d + 1) * DAY + 300)
                       for i, d in enumerate(days)}
    api = _api()
    for d in range(-2, 43):
        begin = MONDAY + d * DAY
        rpc.calls.clear()
        assert api.rounds_for_day(date(2026, 11, 23) + timedelta(days=d)) == _brute(rpc, begin)
        assert _batches(rpc) <= 3, d
    skipped = date(2026, 11, 23) + timedelta(days=17)
    with pytest.raises(ValueError, match=f"no round's price reference start falls on {skipped}"):
        api.round_for_day(skipped)
    assert api.round_for_day(skipped + timedelta(days=1)) == 18


def test_many_rounds_a_day_with_a_gap_and_aborted_rounds(rpc):
    """Staging3: a round every 20 minutes, a gap of hours, aborted rounds among them. The day's
    rounds are listed; ``round_for_day`` names them instead of picking one."""
    starts = [MONDAY + 20 * 3600 + 1200 * n for n in range(12)]  # 20:00 to 23:40 on Monday
    starts += [MONDAY + DAY + 7 * 3600 + 1200 * n for n in range(200)]  # from 07:00 Tuesday
    rpc.round_times = {i + 1: (ABORTED if i % 9 == 4 else SETTLED, s, s + 8400)
                       for i, s in enumerate(starts)}
    api = _api()
    for d in range(-1, 6):
        rpc.calls.clear()
        assert api.rounds_for_day(date(2026, 11, 23) + timedelta(days=d)) == _brute(
            rpc, MONDAY + d * DAY), d
        assert _batches(rpc) <= 6, (d, _batches(rpc))
    assert api.rounds_for_day("2026-11-23") == list(range(1, 13))
    with pytest.raises(ValueError, match="12 rounds start on 2026-11-23 \\(UTC\\): rounds 1 to "
                                         "12; rounds_for_day lists them"):
        api.round_for_day("2026-11-23")


def test_a_change_of_cadence_is_found_in_a_few_reads(rpc):
    """Three hundred days of one round, then several thousand rounds 20 minutes apart: the
    guesses mislead, the even points do not."""
    times = {i: (SETTLED, MONDAY + i * DAY + 300, 0) for i in range(1, 301)}
    start = times[300][1]
    for i in range(301, 4301):
        start += 1200
        times[i] = (SETTLED, start, 0)
    rpc.round_times = times
    api = _api()
    for d in (1, 5, 100, 200, 299, 300, 301, 320, 340, 400):
        rpc.calls.clear()
        assert api.rounds_for_day(date(2026, 11, 23) + timedelta(days=d)) == _brute(
            rpc, MONDAY + d * DAY), d
        assert _batches(rpc) <= 6, (d, _batches(rpc))


@pytest.mark.parametrize("spacing", [[3600], [60, 86_400 * 3], [7, 50_000, 300], [43_200, 1]])
def test_any_increasing_starts_are_found_exactly(rpc, spacing):
    """Whatever the spacing, the answer is the rounds a full read would give."""
    times, start = {}, MONDAY - 3 * DAY
    for i, step in zip(range(1, 400), itertools.cycle(spacing)):
        start += step
        times[i] = (SETTLED, start, start + 1)
    rpc.round_times = times
    api = _api()
    for d in range(-4, 12):
        assert api.rounds_for_day(date(2026, 11, 23) + timedelta(days=d)) == _brute(
            rpc, MONDAY + d * DAY), (spacing, d)


def test_rounds_out_of_order_or_a_lying_answer_stop_the_search(rpc):
    """A start that does not rise with the number, an answer for another round, one of another
    length, or a latest round that does not exist: an error, never a guess."""
    rpc.round_times = {i: (SETTLED, MONDAY + i * 3600, MONDAY + i * 3600 + 1)
                       for i in range(1, 50)}
    rpc.round_times[26] = (SETTLED, MONDAY + 2 * 3600, 0)  # among the rounds the search reads
    with pytest.raises(RuntimeError, match="round 26 starts at .* not after round 25's start .*"
                                           "nothing is guessed"):
        _api().rounds_for_day("2026-11-24")
    rpc.round_times[26] = (SETTLED, MONDAY + 26 * 3600, 0)
    rpc.info_lie = lambda ids, infos: [(ids[0] + 1, *infos[0][1:])] + infos[1:]
    with pytest.raises(RuntimeError, match="answer for round 1 is not that round's"):
        _api().rounds_for_day("2026-11-24")
    rpc.info_lie = lambda ids, infos: infos[:-1]
    with pytest.raises(RuntimeError, match="gives 1 rounds for the 2 asked"):
        _api().rounds_for_day("2026-11-24")
    rpc.info_lie = None
    rpc.round_times[2**32 - 1] = (SETTLED, MONDAY + 100 * DAY, 0)  # rounds in between missing
    with pytest.raises(RuntimeError, match="is not that round's"):
        _api().rounds_for_day("2026-11-24")


def test_a_day_is_a_date_a_datetime_or_yyyy_mm_dd(rpc):
    """A datetime with a time zone counts in UTC; one without is read as UTC; anything else is
    refused."""
    rpc.round_times = {1: (SETTLED, MONDAY + 300, 0), 2: (SETTLED, MONDAY + DAY + 300, 0)}
    api = _api()
    east = timezone(timedelta(hours=5))
    for day in (date(2026, 11, 23), "2026-11-23", datetime(2026, 11, 23, 23, 59),
                datetime(2026, 11, 24, 4, 0, tzinfo=east),
                datetime(2026, 11, 23, 12, tzinfo=timezone.utc)):
        assert api.rounds_for_day(day) == [1], day
    assert api.rounds_for_day(datetime(2026, 11, 24, 5, 0, tzinfo=east)) == [2]
    for day in ("2026/11/23", "23-11-2026", "2026-11-23T00:00", "2026-13-01"):
        with pytest.raises(ValueError):
            api.rounds_for_day(day)
    for day in (20261123, None, MONDAY):
        with pytest.raises(TypeError, match="a day is a date"):
            api.rounds_for_day(day)


def test_no_key_and_nothing_signed(rpc):
    """All three only read: they need no key, and send nothing."""
    _settled_round(rpc)
    api = _api()
    assert api.sender is None
    api.round_prices(ROUND)
    api.rounds_for_day("2026-11-23")
    assert api.round_for_day("2026-11-23") == ROUND
    assert not rpc.raw
    signed = _api(signer=LocalKeySigner(DELEGATE_KEY))
    signed.round_prices(ROUND)
    assert not rpc.raw and Web3.to_checksum_address(signed.sender)
