"""Turning predictions by symbol into the list of integers a challenge takes.

A challenge has a frozen, ordered list of assets. A prediction is one number per asset, in that
order, as a signed integer scaled by 1e18. Only the held assets, the values that are not zero, are
sent; an asset left out is zero, and is not sent. ``MISSING`` (``-2**127``, the scoring engines' "no
prediction") given as a value is sent as such, and counts as held.
"""
from __future__ import annotations

import math
import numbers
import warnings
from decimal import ROUND_HALF_EVEN, Decimal, localcontext
from typing import Mapping

from yiedl.v3.crypto import INT128_MAX, INT128_MIN, MISSING

SCALE = Decimal(10) ** 18
# NeutralYiedlScoring's ZERO_SUM_RELATIVE_TOLERANCE and the engines' PRECISION
NEUTRAL_TOLERANCE, ENGINE_PRECISION = 10**15, 10**18


def scale(value) -> int:
    """A number as the contract's 18-decimal fixed point, rounded half to even.

    Floats are converted through their shortest decimal form (``0.1`` is exactly one tenth), so a
    value read from a CSV or a DataFrame is sent as written.
    """
    if isinstance(value, bool):
        raise TypeError("a prediction value must be a number")
    decimal = value if isinstance(value, Decimal) else Decimal(str(value))
    if not decimal.is_finite():
        raise ValueError(f"{value} is not a finite number; nothing was sent")
    with localcontext() as context:
        context.prec = 100  # the default 28 digits would round, or refuse, long values
        scaled = int((decimal * SCALE).quantize(Decimal(1), rounding=ROUND_HALF_EVEN))
    if not INT128_MIN < scaled <= INT128_MAX:
        raise ValueError(
            f"{value} is too large for a prediction (for no prediction on an asset, leave it out, "
            f"which is zero, or give exactly MISSING, {MISSING}); nothing was sent"
        )
    return scaled


def _blank(value) -> bool:
    """None, NaN of any float type, or pandas' NA."""
    if value is None or type(value).__name__ == "NAType":
        return True
    return isinstance(value, numbers.Real) and not isinstance(value, bool) and math.isnan(value)


def _is_missing(value) -> bool:
    """Exactly ``MISSING``, as an int, a float (a CSV column of numbers is read as floats, and
    ``-2**127`` is exact as one), a ``Decimal`` or a numpy number, or a string of it."""
    if isinstance(value, bool):
        return False
    if isinstance(value, str):
        try:
            return Decimal(value.strip()) == MISSING
        except ArithmeticError:
            return False
    return isinstance(value, numbers.Number) and value == MISSING


def build(
    predictions: Mapping[str, object], symbols: list[str], *, competition: str = "updown"
) -> list[int]:
    """The prediction for a challenge whose assets are ``symbols``, from values by symbol.

    - A symbol of the challenge without a value (left out, ``None``, NaN or pandas' NA) is zero:
      it is not held, so it is not sent. The scoring engines score a zero and ``MISSING`` alike,
      except that ``MISSING`` also skips their check that the asset's start and end prices are
      above zero, which a zero does not (the operator never saves a price that is not).
    - ``MISSING`` given as a value, exactly ``-2**127`` (also as a float, as a CSV gives it), is
      kept, and sent as a held asset.
    - A value for a symbol that is not in the challenge is an error: it would be silently ignored.
    - Nothing is rescaled or changed. Refused with a ``ValueError``, as the scoring engines score
      them 0: in both competitions, a prediction holding no position (every value zero or
      ``MISSING`` once written with 18 decimals); in the Neutral competition
      (``competition="neutral"``), one whose longs and shorts do not cancel out (see
      ``check_neutral``). Sizes adding up to more than 1 (the engine scales them down to 1) are
      reported as a warning, allowing one unit of the 18th decimal per held value (what rounding
      each value can add).
    """
    known = set(symbols)
    unknown = sorted(set(predictions) - known)
    if unknown:
        raise ValueError(
            f"not among the round's symbols: {', '.join(unknown)} (round_details(round_num)."
            "symbols lists them); nothing was sent")
    if not predictions:
        raise ValueError("no predictions given; nothing was sent")

    values: list[int] = []
    for symbol in symbols:
        value = predictions.get(symbol)
        if _blank(value):
            values.append(0)
        elif _is_missing(value):
            values.append(MISSING)
        else:
            values.append(scale(value))

    gross = sum(abs(v) for v in values if v != MISSING)
    held = sum(1 for v in values if v not in (0, MISSING))
    if gross == 0:
        raise ValueError(
            "every prediction is zero or MISSING once written with 18 decimals, so the submission "
            "holds no position: both competitions score it 0, and it can never earn or lose "
            "anything (to take a submission back, use withdraw_submission()); nothing was sent"
        )
    if competition == "neutral":
        check_neutral(values)
    if gross > SCALE + held:  # rounding each value half to even adds at most one unit
        warnings.warn(
            "the predictions' absolute values add up to more than 1: "
            "the contract scales them all down so that they add up to 1",
            stacklevel=2,
        )
    return values


def neutral_allowance(values: list[int]) -> tuple[int, int, int]:
    """The sum, the total size and the largest sum the Neutral scoring engine allows, worked out
    as ``NeutralYiedlScoring.computeScore`` does: over the values that are not ``MISSING``, the
    sum and the sum of absolute values, and ``total * 1e15 / 1e18`` rounded toward zero."""
    present = [v for v in values if v != MISSING]
    total = sum(abs(v) for v in present)
    return sum(present), total, total * NEUTRAL_TOLERANCE // ENGINE_PRECISION


def check_neutral(values: list[int]) -> None:
    """Refuses, before anything is sealed, a prediction the Neutral scoring engine would score 0
    because its longs and shorts do not cancel out: the sum further from zero than 0.1% of the
    total size (both in the 18-decimal integers sent)."""
    net, total, allowed = neutral_allowance(values)
    if abs(net) > allowed:
        def plain(number: int) -> str:
            return f"{Decimal(number) / SCALE:f}"

        raise ValueError(
            f"the predictions' longs and shorts do not cancel out: they sum to {plain(net)}, and "
            f"their total size is {plain(total)}, so the Neutral competition allows a sum of at "
            f"most ±{plain(allowed)} (0.1% of the total size) and would score this submission 0; "
            "nothing was sent"
        )


def from_frame(frame, symbol_column: str = "symbol", value_column: str = "prediction") -> dict:
    """Predictions by symbol from a DataFrame with one row per symbol."""
    for column in (symbol_column, value_column):
        if column not in frame.columns:
            raise ValueError(
                f"the predictions need a '{column}' column; found {list(frame.columns)}; "
                "nothing was sent"
            )
    if frame[symbol_column].duplicated().any():
        raise ValueError("a symbol appears more than once in the predictions; nothing was sent")
    return dict(zip(frame[symbol_column].astype(str), frame[value_column]))
