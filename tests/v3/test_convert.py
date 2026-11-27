"""Converting a weekly (v1) prediction into a daily one: the shared cases against the copied
module (``yiedl/v3/convert.py``), and ``convert_weekly`` with a stand-in for the API."""
import json
import warnings
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace

import pandas
import pytest

from yiedl.v3 import ConversionError, convert_weekly, payload
from yiedl.v3.convert import PRECISION, convert_neutral, convert_updown, read_v1_prediction

VECTORS = json.loads((Path(__file__).parent / "vectors" / "v1-to-v3-conversion.json").read_text())
CONVERT = {"updown": convert_updown, "neutral": convert_neutral}
CONVERTED = [case for case in VECTORS["cases"] if "error" not in case]
E18 = 10**18


def _convert(case):
    prediction, duplicates = read_v1_prediction(case["v1_file"])
    assert duplicates == case.get("duplicates", [])
    return CONVERT[case["competition"]](prediction, case["assets"], case["max_held"],
                                        case["aliases"])


def _by_symbol(assets, values):
    return {symbol: Decimal(value).scaleb(-18) for symbol, value in zip(assets, values) if value}


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda case: case["name"])
def test_the_shared_cases(case):
    """Each of the 19 cases computed by hand: the payload, what was left out, or the refusal."""
    if "error" in case:
        with pytest.raises(ConversionError, match="^" + case["error"]):
            _convert(case)
        return
    conversion = _convert(case)
    assert conversion.payload == [int(value) for value in case["payload"]]
    assert (conversion.dropped, conversion.missing) == (case["dropped"], case["missing"])


@pytest.mark.parametrize("case", CONVERTED, ids=lambda case: case["name"])
def test_values_by_symbol_give_the_same_payload(case):
    """What ``convert_weekly`` returns, handed to ``payload.build`` as ``upload_predictions``
    does, is the converted payload exactly, with no warning and no refusal."""
    converted = _convert(case).payload
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        built = payload.build(_by_symbol(case["assets"], converted), case["assets"],
                              competition=case["competition"])
    assert built == converted
    assert 1 <= sum(1 for value in built if value) <= case["max_held"]


def test_rounding_up_is_kept_exactly_and_not_flagged():
    """Sixths of 1, 1, 4 round to a total one unit above 1: the payload comes back the same,
    with no warning (rounding is allowed for)."""
    converted = convert_updown({"A": 1, "B": 1, "C": 4}, ["A", "B", "C"], 200).payload
    assert sum(converted) == E18 + 1
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert payload.build(_by_symbol("ABC", converted), list("ABC")) == converted


def _api(competition_type, symbols, cap=200, current=35):
    """Only what ``convert_weekly`` may read; anything else is an ``AttributeError``."""
    return SimpleNamespace(
        competition_type=competition_type,
        get_current_round=lambda: current,
        round_details=lambda n: SimpleNamespace(id=n, symbols=list(symbols)),
        competition=SimpleNamespace(max_held_assets=lambda: cap),
    )


def test_updown_from_a_file(tmp_path):
    """A weekly file: divided by the sum of sizes; a symbol given twice and an asset of the round
    with no weekly value are named in warnings, a symbol not in the round is not."""
    weekly = tmp_path / "weekly.csv"
    weekly.write_text("symbol,prediction\nBTC,0.2\nETH,-0.1\nFOO,0.5\nSOL,0.1\nBTC,9\nXRP,0.1\n")
    api = _api("updown", ["BTC", "ETH", "SOL", "XRP", "DOGE"])
    with pytest.warns(UserWarning) as caught:
        predictions = convert_weekly(api, weekly)
    assert predictions == {"BTC": Decimal("0.4"), "ETH": Decimal("-0.2"), "SOL": Decimal("0.2"),
                           "XRP": Decimal("0.2")}
    messages = [str(warning.message) for warning in caught]
    assert messages == ["symbols given twice in the weekly prediction, the first value kept (1): "
                        "BTC", "assets of round 35 with no weekly value, not held (1): DOGE"]


def test_neutral_from_values_by_symbol():
    """Ranked, centred, longs +0.5 and shorts -0.5; nothing left out, so no warning."""
    api = _api("neutral", ["BTC", "ETH", "SOL", "XRP"])
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        predictions = convert_weekly(api, {"BTC": 0.9, "ETH": -0.3, "SOL": 0.1, "XRP": 0.5})
    # ranks 4, 1, 2, 3; centred 1.5, -1.5, -0.5, 0.5
    assert predictions == {"BTC": Decimal("0.375"), "ETH": Decimal("-0.375"),
                           "SOL": Decimal("-0.125"), "XRP": Decimal("0.125")}
    assert sum(predictions.values()) == 0
    assert payload.build(predictions, api.round_details(35).symbols, competition="neutral")


def test_the_cap_and_a_dataframe():
    """At most the cap held, the largest; a DataFrame is read as values by symbol."""
    frame = pandas.DataFrame({"symbol": ["BTC", "ETH", "SOL"], "prediction": [0.3, -0.6, 0.1]})
    predictions = convert_weekly(_api("updown", ["BTC", "ETH", "SOL"], cap=2), frame)
    assert predictions == {"BTC": Decimal("0.333333333333333333"),
                           "ETH": Decimal("-0.666666666666666667")}


def test_many_missing_assets_are_counted_after_ten():
    """A long list is cut after ten names; weekly symbols not in the round give no warning."""
    api = _api("updown", ["BTC"] + [f"X{i}" for i in range(13)])
    weekly = {"BTC": 1} | {f"W{i}": 1 for i in range(50)}
    with pytest.warns(UserWarning) as caught:
        assert convert_weekly(api, weekly, round_num=7) == {"BTC": 1}
    assert [str(warning.message) for warning in caught] == [
        "assets of round 7 with no weekly value, not held (13): "
        "X0, X1, X2, X3, X4, X5, X6, X7, X8, X9 and 3 more"]


def test_a_rename_and_a_rename_onto_a_symbol_given():
    """A renamed symbol counts as the round's; two symbols becoming one asset keep the first,
    and the second is named."""
    api = _api("updown", ["BTC", "RENDER"])
    assert convert_weekly(api, {"RNDR": 1, "BTC": 3}, aliases={"RNDR": "RENDER"}) == {
        "BTC": Decimal("0.75"), "RENDER": Decimal("0.25")}
    with pytest.warns(UserWarning, match=r"given twice .*\(1\): RENDER$"):
        assert convert_weekly(api, {"RNDR": 1, "RENDER": 3, "BTC": 1},
                              aliases={"RNDR": "RENDER"}) == {"BTC": Decimal("0.5"),
                                                              "RENDER": Decimal("0.5")}


def test_the_round_given_or_none_open():
    """The round given is the one read; with none given and none open, nothing is converted."""
    seen = []
    api = _api("updown", ["BTC"], current=None)
    api.round_details = lambda n: seen.append(n) or SimpleNamespace(symbols=["BTC"])
    assert convert_weekly(api, {"BTC": 2}, round_num=12) == {"BTC": 1}
    assert seen == [12]
    with pytest.raises(RuntimeError, match="no round is open"):
        convert_weekly(api, {"BTC": 2})


@pytest.mark.parametrize("competition_type, weekly, cap, reason", [
    ("updown", {"BTC": 0, "FOO": 1}, 200, "no position"),
    ("neutral", {"BTC": 1}, 200, "fewer than 2 assets"),
    ("neutral", {"BTC": 1, "ETH": 2}, 1, "cap below 2"),
    ("updown", {"BTC": 1}, 0, "cap below 1"),
])
def test_a_refusal_passes_through(competition_type, weekly, cap, reason):
    """``ConversionError`` with its reason, from ``yiedl.v3``."""
    with pytest.raises(ConversionError, match="^" + reason), warnings.catch_warnings():
        warnings.simplefilter("ignore")
        convert_weekly(_api(competition_type, ["BTC", "ETH"], cap=cap), weekly)


def test_an_unknown_competition_is_refused():
    """Never a guess at the conversion."""
    with pytest.raises(ValueError, match="no conversion"):
        convert_weekly(_api("other", ["BTC"]), {"BTC": 1})


def test_precision_is_one():
    """The copied module's fixed point is the SDK's."""
    assert PRECISION == payload.SCALE == E18
