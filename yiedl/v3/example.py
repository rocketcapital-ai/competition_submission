"""``python -m yiedl.v3.example [PATH]``: writes an example script for the daily competition to
``main.py`` in the current folder (or to ``PATH``), each step of the guide a small function to
run one at a time. A file already there is never replaced. The script is this package's
``yiedl/v3/example_main.py``, so it matches the SDK installed."""
from __future__ import annotations

import os
import sys
from importlib import resources

EXAMPLE = "example_main.py"
_USAGE = "usage: python -m yiedl.v3.example [PATH]   (default: main.py in the current folder)"


def example_text() -> str:
    """The example script's text."""
    return resources.files("yiedl.v3").joinpath(EXAMPLE).read_text(encoding="utf-8")


def write_example(path="main.py") -> str:
    """Writes the example script to a new file at ``path``; its full path. An existing file is
    never replaced (``FileExistsError``)."""
    path = os.path.expanduser(os.fspath(path))
    with open(path, "x", encoding="utf-8") as file:
        file.write(example_text())
    return os.path.abspath(path)


def main(arguments: list[str] | None = None) -> int:
    """The command."""
    arguments = sys.argv[1:] if arguments is None else arguments
    if len(arguments) > 1 or (arguments and arguments[0].startswith("-")):
        print(_USAGE, file=sys.stderr)
        return 0 if arguments and arguments[0] in ("-h", "--help") else 2
    try:
        path = write_example(arguments[0] if arguments else "main.py")
    except FileExistsError:
        print(f"not written: {arguments[0] if arguments else 'main.py'} exists already; it was "
              "not replaced. Give another path: python -m yiedl.v3.example PATH", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"not written: {error}", file=sys.stderr)
        return 1
    print(f"Wrote {path}.")
    print("Next: python -m yiedl.v3.keystore new my-delegate --save-password, "
          "then python -m yiedl.v3.link make --delegate my-delegate and paste the string on the "
          "website's Daily page. Then run it: python main.py (it runs the steps in its RUN list).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
