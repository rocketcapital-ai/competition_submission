"""Turning predictions by symbol into the integers a challenge takes."""
import math
import warnings
from decimal import Decimal

import pandas
import pytest

from yiedl.v3 import payload
from yiedl.v3.crypto import MISSING, held_assets

SYMBOLS = ["BTC", "ETH", "SOL", "kPEPE"]
E18 = 10**18


def test_values_follow_the_challenges_asset_order():
    """The order is the challenge's, whatever order the values were given in."""
    values = payload.build({"SOL": 0.3, "BTC": -0.1, "kPEPE": "0.35", "ETH": "0.25"}, SYMBOLS)
    assert values == [-E18 // 10, E18 // 4, 3 * E18 // 10, 35 * E18 // 100]


def test_a_float_is_sent_as_written():
    """0.1 is one tenth exactly, not the nearest binary fraction."""
    assert payload.scale(0.1) == 10**17
    assert payload.scale(Decimal("-0.123456789012345678")) == -123456789012345678
    assert payload.scale(1e-18) == 1
    long_value = Decimal("123456789012345.123456789012345678")  # 33 significant digits
    assert payload.scale(long_value) == 123456789012345123456789012345678


def test_scaling_rounds_half_to_even():
    """Digits beyond the eighteenth are rounded, ties to even."""
    assert payload.scale(Decimal("0.0000000000000000005")) == 0
    assert payload.scale(Decimal("0.0000000000000000015")) == 2


def test_missing_symbols_and_nan_are_zero_and_not_held():
    """An asset left out, None or NaN is zero: not held, so not sent in the compact format."""
    values = payload.build({"BTC": 0.5, "ETH": math.nan, "SOL": None}, SYMBOLS)
    assert values == [E18 // 2, 0, 0, 0]
    assert held_assets(values) == 1


def test_an_explicit_missing_keeps_its_meaning():
    """``MISSING`` given as a value, as an int or a ``Decimal``, is kept, and is held: it is
    written and counts against the cap. Nothing else scales to it."""
    values = payload.build({"BTC": 0.5, "ETH": MISSING}, SYMBOLS)
    assert values == [E18 // 2, MISSING, 0, 0]
    assert held_assets(values) == 2
    assert payload.build({"BTC": Decimal(MISSING), "ETH": 0.1}, SYMBOLS)[0] == MISSING
    with pytest.raises(ValueError, match="give exactly MISSING"):
        payload.build({"BTC": MISSING + 1}, SYMBOLS)


def test_an_unknown_symbol_is_an_error():
    """A value the challenge would silently ignore is refused, naming the symbol, in the README's
    words (a round, not a challenge), and saying that nothing was sent (as found on staging4)."""
    with pytest.raises(ValueError) as refused:
        payload.build({"BTC": 0.5, "DOGE": 0.5, "AAA": 0.1}, SYMBOLS)
    assert str(refused.value) == (
        "not among the round's symbols: AAA, DOGE (round_details(round_num).symbols lists "
        "them); nothing was sent")
    for odd in ({}, {"BTC": float("inf")}):
        with pytest.raises(ValueError, match="nothing was sent$"):
            payload.build(odd, SYMBOLS)


def test_nothing_or_not_a_number_is_an_error():
    """Empty input, infinities, booleans and values too large are refused."""
    with pytest.raises(ValueError):
        payload.build({}, SYMBOLS)
    with pytest.raises(ValueError):
        payload.build({"BTC": math.inf}, SYMBOLS)
    with pytest.raises(TypeError):
        payload.build({"BTC": True}, SYMBOLS)
    with pytest.raises(ValueError):
        payload.build({"BTC": 10**30}, SYMBOLS)


ALL_ZERO = (
    "every prediction is zero or MISSING once written with 18 decimals, so the submission holds "
    "no position: both competitions score it 0, and it can never earn or lose anything (to take "
    "a submission back, use withdraw_submission()); nothing was sent"
)


def test_a_prediction_holding_no_position_is_refused():
    """In both competitions: every value zero, left out, blank, MISSING, or rounding to zero at
    18 decimals. One unit (1e-18) is a position."""
    for competition in ("updown", "neutral"):
        for nothing in ({"BTC": 0}, {"BTC": 0.0, "ETH": None, "SOL": math.nan},
                        {"BTC": MISSING}, {"BTC": MISSING, "ETH": 0, "SOL": float(MISSING)},
                        {"BTC": Decimal("0.0000000000000000005")}, {"kPEPE": "-0E-30"}):
            with warnings.catch_warnings():
                warnings.simplefilter("error")  # a refusal comes with no warning beside it
                with pytest.raises(ValueError) as refused:
                    payload.build(nothing, SYMBOLS, competition=competition)
            assert str(refused.value) == ALL_ZERO
    assert payload.build({"BTC": Decimal("1e-18")}, SYMBOLS) == [1, 0, 0, 0]
    assert payload.build({"BTC": Decimal("1e-18"), "ETH": Decimal("-1e-18")}, SYMBOLS,
                         competition="neutral") == [1, -1, 0, 0]


def test_warns_when_the_contract_would_scale_down():
    """Sizes adding up to more than 1 are flagged, in both competitions."""
    for competition in ("updown", "neutral"):
        with pytest.warns(UserWarning, match="more than 1"):
            payload.build({"BTC": 0.7, "ETH": -0.7}, SYMBOLS, competition=competition)
    with pytest.warns(UserWarning, match="more than 1"):
        payload.build({"BTC": 0.7, "ETH": -0.4}, SYMBOLS)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        payload.build({"BTC": 0.5, "ETH": -0.5}, SYMBOLS, competition="neutral")
        payload.build({"BTC": 0.5, "ETH": 0.4}, SYMBOLS)
        payload.build({"BTC": 0.5, "ETH": -0.5}, SYMBOLS)  # exactly 1 is not scaled


def test_rounding_up_to_one_unit_per_held_value_is_not_flagged():
    """Sixths of 1, 1, 4 rounded half to even add up to 1 plus one unit: no warning. One unit
    per held value is allowed, and a unit more is flagged."""
    sixths = {"BTC": Decimal("0.166666666666666667"), "ETH": Decimal("0.166666666666666667"),
              "SOL": Decimal("0.666666666666666667")}
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert sum(payload.build(sixths, SYMBOLS)) == E18 + 1
        payload.build({"BTC": Decimal("0.500000000000000001"),
                       "ETH": Decimal("-0.500000000000000001")}, SYMBOLS, competition="neutral")
    with pytest.warns(UserWarning, match="more than 1"):
        payload.build({"BTC": Decimal("0.500000000000000002"),
                       "ETH": Decimal("0.500000000000000001")}, SYMBOLS)
        payload.build({"BTC": 0.5, "ETH": -0.4}, SYMBOLS)  # UpDown takes any balance


def _neutral(predictions):
    with warnings.catch_warnings():
        warnings.simplefilter("error")  # a refusal comes with no warning beside it
        return payload.build(predictions, SYMBOLS, competition="neutral")


def test_neutral_refuses_longs_and_shorts_that_do_not_cancel_out():
    """In the Neutral competition the SDK refuses what NeutralYiedlScoring scores 0: the sum
    further from zero than ``total * 1e15 / 1e18``, rounded toward zero, both in the integers
    sent. Both sides of that line, either sign, and where the rounding decides."""
    for sign in (1, -1):
        # A total of 1 allows 0.001: exactly that passes, one unit (1e-18) more does not.
        assert _neutral({"BTC": sign * Decimal("0.5005"), "ETH": sign * Decimal("-0.4995")}) == [
            sign * 5005 * 10**14, sign * -4995 * 10**14, 0, 0]
        with pytest.raises(ValueError) as refused:
            _neutral({"BTC": sign * Decimal("0.500500000000000001"),
                      "ETH": sign * Decimal("-0.4995")})
        sum_shown = "0.001000000000000001" if sign > 0 else "-0.001000000000000001"
        assert str(refused.value) == (
            f"the predictions' longs and shorts do not cancel out: they sum to {sum_shown}, and "
            "their total size is 1.000000000000000001, so the Neutral competition allows a sum "
            "of at most ±0.001 (0.1% of the total size) and would score this submission 0; "
            "nothing was sent")
    # In units of 1e-18: a total of 1999 allows 1 (1.999 rounded toward zero), 1500 too.
    tiny = Decimal("1e-18")
    _neutral({"BTC": 1000 * tiny, "ETH": -999 * tiny})
    with pytest.raises(ValueError, match="at most ±0.000000000000000001 "):
        _neutral({"BTC": 751 * tiny, "ETH": -749 * tiny})
    # A total under 1000 allows nothing: only an exact zero sum passes.
    _neutral({"BTC": 499 * tiny, "ETH": -499 * tiny})
    with pytest.raises(ValueError, match="at most ±0 "):
        _neutral({"BTC": 500 * tiny, "ETH": -499 * tiny})
    # MISSING counts in neither the sum nor the total.
    assert _neutral({"BTC": 0.2, "ETH": -0.2, "SOL": MISSING})[2] == MISSING
    with pytest.raises(ValueError, match="sum to 0.2,"):
        _neutral({"BTC": 0.2, "SOL": MISSING})
    assert payload.neutral_allowance([3 * 10**18, -2 * 10**18, MISSING]) == (
        10**18, 5 * 10**18, 5 * 10**15)


def test_from_a_dataframe():
    """One row per symbol, in ``symbol`` and ``prediction`` columns."""
    frame = pandas.DataFrame({"symbol": ["ETH", "BTC"], "prediction": [0.25, -0.1]})
    assert payload.build(payload.from_frame(frame), SYMBOLS) == [
        -E18 // 10, E18 // 4, 0, 0
    ]
    with pytest.raises(ValueError, match="more than once"):
        payload.from_frame(pandas.DataFrame({"symbol": ["BTC", "BTC"], "prediction": [1, 2]}))
    with pytest.raises(ValueError, match="'prediction' column"):
        payload.from_frame(pandas.DataFrame({"symbol": ["BTC"], "value": [1]}))


def test_missing_as_a_csv_gives_it():
    """A CSV column of numbers is read as floats, in which -2**127 is exact: MISSING comes through,
    and so does a blank cell (zero). A value near MISSING but not it is refused, saying how
    MISSING is given."""
    import io  # pylint: disable=import-outside-toplevel
    for text in (f"symbol,prediction\nBTC,0.5\nETH,{MISSING}\nSOL,\n",
                 f"symbol,prediction\nBTC,0.5\nETH,{float(MISSING)}\n"):
        frame = pandas.read_csv(io.StringIO(text))
        assert payload.build(payload.from_frame(frame), SYMBOLS) == [E18 // 2, MISSING, 0, 0]
    assert payload.build({"BTC": 0.5, "ETH": str(MISSING)}, SYMBOLS)[1] == MISSING
    with pytest.raises(ValueError, match="give exactly MISSING"):
        payload.build({"BTC": -1.7e38}, SYMBOLS)


def test_blank_values_of_other_types_are_zero():
    """NaN of a numpy float type and pandas' NA are blanks, as None and NaN are."""
    import numpy  # pylint: disable=import-outside-toplevel
    values = payload.build({"BTC": numpy.float32("nan"), "ETH": pandas.NA, "SOL": 0.25}, SYMBOLS)
    assert values == [0, 0, E18 // 4, 0]
