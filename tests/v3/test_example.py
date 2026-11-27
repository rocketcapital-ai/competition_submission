"""``python -m yiedl.v3.example``: the example script it writes, and that the script only calls
what the SDK has."""
import ast
import inspect
import os
import subprocess
import sys
from pathlib import Path

import pytest

from yiedl.v3 import YiedlAPI, example


def test_it_writes_the_example_to_main_py_and_never_replaces_a_file(tmp_path, monkeypatch,
                                                                    capsys):
    """main.py in the current folder, the package's own example word for word, with what to do
    next; a file already there is left as it is; another path can be given."""
    monkeypatch.chdir(tmp_path)
    assert example.main([]) == 0
    written = tmp_path / "main.py"
    assert written.read_text(encoding="utf-8") == example.example_text()
    out = capsys.readouterr().out
    assert f"Wrote {written}." in out and "keystore new my-delegate --save-password" in out
    written.write_text("mine")
    assert example.main([]) == 1
    assert "main.py exists already; it was not replaced" in capsys.readouterr().err
    assert written.read_text() == "mine"
    assert example.main(["submit_daily.py"]) == 0
    assert (tmp_path / "submit_daily.py").read_text(encoding="utf-8") == example.example_text()
    assert example.main(["a.py", "b.py"]) == 2 and example.main(["--help"]) == 0
    assert "usage: python -m yiedl.v3.example" in capsys.readouterr().err
    assert sorted(os.listdir(tmp_path)) == ["main.py", "submit_daily.py"]


def test_the_written_script_runs_and_lists_its_steps(tmp_path):
    """With no key and no chain: an unknown step stops at once, naming the steps there are."""
    script = Path(example.write_example(tmp_path / "main.py"))
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith("YIEDL_")}
    environment["HOME"] = str(tmp_path)
    # The yiedl under test, whether or not it is installed (CI runs the tests from the source).
    environment["PYTHONPATH"] = str(Path(example.__file__).resolve().parents[2])
    answer = subprocess.run([sys.executable, str(script), "nope"], cwd=tmp_path,
                            env=environment, capture_output=True, text=True, timeout=120,
                            stdin=subprocess.DEVNULL, check=False)
    assert answer.returncode == 1, answer.stderr
    assert ("no step nope; the steps are: status, data, submit, submission_status, replace, "
            "withdraw_submission, create_subaccount, move, get_subaccounts, round_prices, "
            "verify_round") in answer.stderr
    assert not (tmp_path / ".yiedl").exists()  # nothing unlocked, nothing written


def test_the_script_calls_only_what_the_sdk_has():
    """Every method the example calls on ``api()``, and every argument it gives ``YiedlAPI``,
    is the SDK's: the example cannot drift from the code it ships with."""
    tree = ast.parse(example.example_text())
    called = {node.func.attr for node in ast.walk(tree)
              if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
              and isinstance(node.func.value, ast.Call)
              and getattr(node.func.value.func, "id", None) == "api"}
    assert called >= {"status", "upload_predictions", "withdraw_submission", "verify_round"}
    assert all(callable(getattr(YiedlAPI, name, None)) for name in called), called
    made = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
            and getattr(node.func, "id", None) == "YiedlAPI"]
    parameters = set(inspect.signature(YiedlAPI).parameters)
    assert made and all(k.arg in parameters for node in made for k in node.keywords)


@pytest.mark.parametrize("name", ["example.py", "example_main.py"])
def test_both_files_are_in_the_package(name):
    """The example ships inside the package, where ``example_text`` reads it."""
    assert (Path(example.__file__).parent / name).is_file()
