# Copied unchanged from the handover repository's Python API (yiedl_competition.v3.convert,
# commit 250fac4).
# pylint: disable=line-too-long
"""Converting a v1 prediction into a v3 prediction (``docs/V1-TO-V3-CONVERSION.md``).

A v1 prediction gives a value per symbol and is scored by the v1 rules; a v3 prediction gives one fixed-point value
per asset of the challenge's asset list. The conversion keeps the challenge's assets and builds the allocation the
v1 rules give them: UPDOWN each value divided by the norm (the sum of the absolute values); NEUTRAL the values
ranked, centred on the mean rank and divided by the norm.

This module depends on nothing else in the package and reads nothing from the chain: the challenge's asset list
comes from ``V3Client.get_challenge_assets``, the cap from ``SubaccountsClient.max_held_assets``, and the payload
goes to ``prepare_submission``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from fractions import Fraction
from itertools import groupby

PRECISION = 10**18  # the scoring engine's precision(): 1.0


class ConversionError(ValueError):
    """A v1 prediction that cannot be converted; the message starts with the reason."""


@dataclass(frozen=True)
class Conversion:
    """A converted prediction.

    ``payload``: one value per asset of the challenge's asset list, in its order, in fixed point (``PRECISION`` is
    1.0), 0 for an asset not held. ``dropped``: the v1 symbols, after the renames, not in the challenge's list.
    ``missing``: the challenge's assets with no v1 value.
    """

    payload: list[int]
    dropped: list[str]
    missing: list[str]


def read_v1_prediction(text: str) -> tuple[dict[str, Decimal], list[str]]:
    """Read a v1 file, lines ``symbol,value`` with or without the header ``symbol,prediction``, as the v1 scoring
    does: blank lines skipped, values exact decimals, of duplicate symbols the first kept. Returns the prediction and
    the duplicate symbols; a line without a symbol or with a value that is not a finite number refuses the file."""
    prediction: dict[str, Decimal] = {}
    duplicates: list[str] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        fields = [field.strip() for field in line.split(",")]
        if len(fields) < 2 or not fields[0]:
            raise ConversionError(f"not symbol,value: {line!r}")
        symbol, value = fields[0], fields[1]
        if (symbol, value) == ("symbol", "prediction"):
            continue
        if symbol in prediction:
            duplicates.append(symbol)
        else:
            prediction[symbol] = _decimal(value, symbol)
    return prediction, duplicates


def convert_updown(
    prediction: Mapping[str, object], assets: list[str], max_held: int, aliases: Mapping[str, str] | None = None
) -> Conversion:
    """The UPDOWN conversion: the challenge's assets kept, at most ``max_held`` of them held (the largest absolute
    values; at equal values the one earlier in the list), each value divided by their norm."""
    values, dropped, missing = _select(prediction, assets, aliases)
    if max_held < 1:
        raise ConversionError("cap below 1")
    held = {i: v for i, v in values.items() if v != 0}
    if not held:
        raise ConversionError("no position")
    kept = sorted(held, key=lambda i: (-abs(held[i]), i))[:max_held]
    norm = sum(abs(held[i]) for i in kept)
    return _conversion({i: held[i] / norm for i in kept}, len(assets), dropped, missing)


def convert_neutral(
    prediction: Mapping[str, object], assets: list[str], max_held: int, aliases: Mapping[str, str] | None = None
) -> Conversion:
    """The NEUTRAL conversion: the challenge's assets kept and ranked (ties on their average rank), each rank minus
    the mean rank, at most ``max_held`` held (as many of the highest as of the lowest; at a tie on the cut the one
    earlier in the list), the longs scaled to +0.5 and the shorts to -0.5."""
    values, dropped, missing = _select(prediction, assets, aliases)
    if len(values) < 2:
        raise ConversionError("fewer than 2 assets")
    if max_held < 2:
        raise ConversionError("cap below 2")
    mean = Fraction(len(values) + 1, 2)
    centred = {i: rank - mean for i, rank in _average_ranks(values).items() if rank != mean}
    if not centred:
        raise ConversionError("no position")
    side = max_held // 2  # the centred values are symmetric: there are as many longs as shorts
    longs = sorted((i for i in centred if centred[i] > 0), key=lambda i: (-centred[i], i))[:side]
    shorts = sorted((i for i in centred if centred[i] < 0), key=lambda i: (centred[i], i))[:side]
    long_sum = sum(centred[i] for i in longs)
    short_sum = -sum(centred[i] for i in shorts)
    weights = {i: centred[i] / (2 * long_sum) for i in longs} | {i: centred[i] / (2 * short_sum) for i in shorts}
    return _conversion(weights, len(assets), dropped, missing)


def _decimal(value: object, symbol: str) -> Decimal:
    """``value`` as an exact decimal: a float is read as the decimal it prints as, as in a CSV file."""
    try:
        number = Decimal(str(value))
    except InvalidOperation:
        raise ConversionError(f"not a number: {symbol} {value!r}") from None
    if not number.is_finite():
        raise ConversionError(f"not a number: {symbol} {value!r}")
    return number


def _select(
    prediction: Mapping[str, object], assets: list[str], aliases: Mapping[str, str] | None
) -> tuple[dict[int, Fraction], list[str], list[str]]:
    """The values of the challenge's assets by position in its list, after the renames; when two symbols become the
    same asset, the first is kept. Also the symbols dropped and the assets missing."""
    position = {symbol: i for i, symbol in enumerate(assets)}
    values: dict[int, Fraction] = {}
    dropped: list[str] = []
    for symbol, value in prediction.items():
        symbol = (aliases or {}).get(symbol, symbol)
        if symbol not in position:
            dropped.append(symbol)
        elif position[symbol] not in values:
            values[position[symbol]] = Fraction(_decimal(value, symbol))
    missing = [symbol for i, symbol in enumerate(assets) if i not in values]
    return values, dropped, missing


def _average_ranks(values: dict[int, Fraction]) -> dict[int, Fraction]:
    """Rank 1 for the lowest value to n for the highest; tied values share the average of their ranks."""
    ranks: dict[int, Fraction] = {}
    first = 1
    for _, group in groupby(sorted(values, key=values.__getitem__), key=values.__getitem__):
        tied = list(group)
        ranks |= dict.fromkeys(tied, Fraction(2 * first + len(tied) - 1, 2))
        first += len(tied)
    return ranks


def _conversion(weights: dict[int, Fraction], size: int, dropped: list[str], missing: list[str]) -> Conversion:
    """The weights in fixed point, rounded half to even, in the challenge's order."""
    payload = [0] * size
    for i, weight in weights.items():
        payload[i] = round(weight * PRECISION)
    return Conversion(payload=payload, dropped=dropped, missing=missing)
