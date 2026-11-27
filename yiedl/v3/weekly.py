"""A weekly (v1) prediction turned into a daily one, by the conversion in ``convert.py``::

    predictions = convert_weekly(api, "weekly.csv")
    api.upload_predictions(predictions=predictions)
"""
from __future__ import annotations

import os
import warnings
from collections.abc import Mapping
from decimal import Decimal

from yiedl.v3 import payload
from yiedl.v3.convert import convert_neutral, convert_updown, read_v1_prediction

_CONVERT = {"updown": convert_updown, "neutral": convert_neutral}
_NAMED = 10  # a warning names this many symbols, then says how many more


def convert_weekly(api, weekly, *, round_num: int | None = None,
                   aliases: Mapping[str, str] | None = None) -> dict:
    """The daily prediction for a weekly one: values by symbol, for ``upload_predictions``.

    ``weekly`` is a weekly prediction file (lines ``symbol,value``, with or without the header
    ``symbol,prediction``), values by symbol, or a DataFrame with ``symbol`` and ``prediction``
    columns. ``api`` (a ``YiedlAPI``) gives the round's symbols in order, the cap on held assets
    and the competition; nothing is sent or signed. ``round_num`` defaults to the current round:
    if you give one, give the same to ``upload_predictions``. ``aliases`` renames weekly symbols
    to the round's (``{"RNDR": "RENDER"}``) before anything else. Weekly symbols not in the round
    are left out.

    UpDown: the values divided by the sum of their sizes. Neutral: the values ranked, centred,
    the longs scaled to +0.5 and the shorts to -0.5. At most the cap (``maxHeldAssets``) held,
    the largest. The result holds only the held assets, exact to 18 decimals.

    A warning names the round's assets with no weekly value, which are not held (a symbol to
    rename, or a gap in the model), and symbols given twice (the first value kept). A prediction
    that cannot be converted raises ``ConversionError`` with its reason (``no position``,
    ``fewer than 2 assets``, ``cap below ...``).
    """
    convert = _CONVERT.get(str(api.competition_type))
    if convert is None:
        raise ValueError(f"no conversion for the competition {api.competition_type!r}")
    duplicates: list[str] = []
    if isinstance(weekly, Mapping):
        prediction = dict(weekly)
    elif hasattr(weekly, "columns"):
        prediction = payload.from_frame(weekly)
    else:
        with open(os.fspath(weekly), encoding="utf-8-sig") as file:
            prediction, duplicates = read_v1_prediction(file.read())
    if round_num is None:
        round_num = api.get_current_round()
        if round_num is None:
            raise RuntimeError("no round is open for submissions right now")
    symbols = list(api.round_details(round_num).symbols)
    conversion = convert(prediction, symbols, api.competition.max_held_assets(), aliases)

    renamed = [(aliases or {}).get(symbol, symbol) for symbol in prediction]
    duplicates += [symbol for i, (symbol, target) in enumerate(zip(prediction, renamed))
                   if target in symbols and target in renamed[:i]]
    _warn("symbols given twice in the weekly prediction, the first value kept", duplicates)
    _warn(f"assets of round {round_num} with no weekly value, not held", conversion.missing)
    return {symbol: Decimal(value).scaleb(-18)
            for symbol, value in zip(symbols, conversion.payload) if value}


def _warn(what: str, symbols: list[str]) -> None:
    if symbols:
        more = f" and {len(symbols) - _NAMED} more" if len(symbols) > _NAMED else ""
        warnings.warn(f"{what} ({len(symbols)}): {', '.join(symbols[:_NAMED])}{more}",
                      stacklevel=3)
