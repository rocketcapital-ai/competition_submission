"""The weekly competition's SDK must stay exactly as its users know it.

``weekly_api_on_main.json`` records every public class, method and function of the weekly SDK with
its parameters and their defaults. Adding the v3 competition (``yiedl.v3``) must not change any of
it. When the weekly SDK is changed on purpose, regenerate the record:

    python tests/test_weekly_unchanged.py > tests/weekly_api_on_main.json
"""
import inspect
import json
import subprocess
import sys
from pathlib import Path

import yiedl
from yiedl import contracts, delegate, settings, submitter, tools

RECORD = Path(__file__).with_name("weekly_api_on_main.json")
MODULES = (contracts, delegate, settings, submitter, tools)


def _signature(function) -> str:
    """Parameter names, kinds and defaults. Type hints are left out: Python and pandas versions
    print them differently."""
    marks = {
        inspect.Parameter.VAR_POSITIONAL: "*",
        inspect.Parameter.VAR_KEYWORD: "**",
        inspect.Parameter.KEYWORD_ONLY: "keyword ",
    }
    parts = []
    for parameter in inspect.signature(function).parameters.values():
        text = marks.get(parameter.kind, "") + parameter.name
        if parameter.default is not parameter.empty:
            text += f"={parameter.default!r}"
        parts.append(text)
    return f"({', '.join(parts)})"


def _members(cls) -> dict:
    members = {}
    for name, value in sorted(vars(cls).items()):
        if name.startswith("_") and name != "__init__":
            continue
        function = value.fget if isinstance(value, property) else value
        if isinstance(function, (staticmethod, classmethod)):
            function = function.__func__
        if callable(function):
            members[name] = _signature(function)
    return members


def _surface(module) -> dict:
    out = {}
    for name, obj in sorted(vars(module).items()):
        if name.startswith("_") or getattr(obj, "__module__", module.__name__) != module.__name__:
            continue
        if inspect.isclass(obj):
            out[name] = _members(obj)
        elif inspect.isfunction(obj):
            out[name] = _signature(obj)
    return out


def current() -> dict:
    """The weekly SDK's public surface as it is now."""
    surface = {module.__name__: _surface(module) for module in MODULES}
    return {"yiedl.__all__": sorted(yiedl.__all__), **surface}


def test_public_surface_is_what_main_has():
    """Every public name and signature of the weekly SDK is the recorded one."""
    assert current() == json.loads(RECORD.read_text(encoding="utf-8"))


def test_weekly_imports_still_work():
    """The imports existing users write."""
    # pylint: disable=import-outside-toplevel,reimported,redefined-outer-name
    from yiedl import Delegate, Submitter
    from yiedl.tools import CompetitionIds, GasPriceMode

    assert Submitter.__module__ == "yiedl.submitter"
    assert Delegate.__module__ == "yiedl.delegate"
    assert CompetitionIds and GasPriceMode


def test_importing_the_weekly_sdk_loads_nothing_of_v3():
    """``import yiedl`` must not import ``yiedl.v3`` or its extra dependencies."""
    code = (
        "import sys, yiedl; from yiedl import Submitter, Delegate; "
        "print([m for m in sys.modules if m.startswith(('yiedl.v3', 'ecies', 'coincurve'))])"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    )
    assert result.stdout.strip() == "[]"


if __name__ == "__main__":
    print(json.dumps(current(), indent=1, sort_keys=True))
