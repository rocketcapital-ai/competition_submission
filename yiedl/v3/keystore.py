"""The delegate keys, each locked with a password in the SDK's own folder.

The delegate is the key this SDK submits with: it may submit, and take a submission back, for
every subaccount of the owner that names it, and can never take funds out of them (with the
registry's program of the subaccount additions, not deployed yet, it can also create the owner's
subaccounts and move free balance between them). To make a fresh one on this machine::

    python -m yiedl.v3.keystore new alice --save-password   # for a script that runs alone
    python -m yiedl.v3.keystore new alice                   # to type the password each run

It asks for a new password, without showing it, makes a new random key, locks it with the
password in a new file readable by its owner only (on Windows, as the folder's own permissions
have it) in ``~/.yiedl/delegates``, and prints its number, its name if given, and its address,
never the key. Numbers are given in order: the first key is delegate 1. A name is 1 to 32
letters, digits, dashes and underscores, never a number, and never one another key has. Then link
the key to its owner with a link string (``python -m yiedl.v3.link make``, pasted on the
website's Daily page).

- ``list`` prints the number, name and address of every key;
- ``create [NAME]`` locks an existing key instead (asked for, hidden), for a key made elsewhere;
- ``import PATH [NAME]`` brings in a key file made before, at a path (``~/yiedl-delegate.json``),
  with the SDK's note beside it; both are left where they were;
- ``export [NAME_OR_NUMBER]`` prints a key's private key, for a wallet of your own, after its
  password is typed at the terminal: always asked, never read from a saved file;
- ``send-hype NAME_OR_NUMBER TO AMOUNT|all`` sends the key's own HYPE (its gas, never the
  competitions' tokens) to the plain wallet ``TO``, after its password is typed and ``yes``;
- ``new [NAME] --save-password``, for a script that runs with nobody there to type, also keeps
  the password just chosen beside the key, ``2.password`` for delegate 2, readable by its owner
  only; ``save-password [NAME_OR_NUMBER]`` does the same for a key made before (its password
  asked for, hidden, and checked against the key), and ``forget-password [NAME_OR_NUMBER]``
  deletes it. With its password saved, a key is as good as unlocked for anyone who can read
  the folder.

``YiedlAPI()`` uses delegate 1, and ``YiedlAPI(delegate=2)`` or ``YiedlAPI(delegate="alice")``
another. Each unlocks it with its saved password, from any folder, saying so
(``load_delegate``); with none saved it asks for the password. A saved password that does
not unlock the key is an error, never a prompt. In a script that makes more than one
``YiedlAPI`` and asks, unlock once::

    signer = keystore.load("alice")      # or 2; asks for the password
    api = YiedlAPI(signer=signer, competition_type="updown", subaccount=1)

From code, ``new_delegate``, ``create_delegate``, ``import_delegate`` and ``delegates`` do what
the commands do. ``new(path)``, ``create(path)``, ``load(path)`` and the variables
``YIEDL_KEYSTORE`` (a key file's path) and ``YIEDL_PRIVATE_KEY`` (the bare key) still work, for
tests and for a server, and are used before the folder's delegate 1.

The SDK keeps a small note beside each key file, with ``.owner.json`` added to its name: the owner
that key was first found linked to (``yiedl.v3.pin``). So each delegate has its own. It holds
nothing secret.

Once a key is in the folder, every ``YiedlAPI()`` made without a ``signer`` unlocks it, even one
that only reads: with its saved password if there is one, else by asking, which needs a
terminal.

What it protects: the key at rest. A stolen laptop, a backup, a copied or committed file gives
the key's address and nothing more without the password. What it does not: the key is in this
process's memory once unlocked, as with ``YIEDL_PRIVATE_KEY``, so malware running as you while
the script runs can still take it. The password is typed, hidden, unless code passes it in; it
is never read from the environment, and stored only where ``save-password`` is asked to keep
it, beside a script that must start alone: whoever can read that file and the key can then use
the key, as with ``YIEDL_PRIVATE_KEY``. A password that is short or guessable can be tried
offline by whoever has the key file.
"""
# send-hype needs the SDK's client for the chain, and the SDK finds its keys here: each imports
# the other only inside a function, when it runs, so neither import is circular in practice.
# pylint: disable=cyclic-import
from __future__ import annotations

import getpass
import json
import os
import re
import secrets
import sys
import warnings
from dataclasses import dataclass

from eth_account import Account
from eth_utils import to_checksum_address

from yiedl.v3.client import LocalKeySigner, _fresh
from yiedl.v3.pin import NOTE_SUFFIX, PinNote

#: Where the delegate keys are kept, one file per key, named after its number: ``1.json``.
FOLDER = "~/.yiedl/delegates"
#: The command that makes a delegate key.
NEW_COMMAND = "python -m yiedl.v3.keystore new"
#: A key's saved password (``save-password``) sits beside the key in the SDK's folder, named
#: after its number: ``2.password`` for delegate 2.
PASSWORD_SUFFIX = ".password"
_KEY_FILE = re.compile(r"([1-9][0-9]*)\.json")
# Matched at the start: a key, its note or its saved password, so that a number is never given
# again while any of them is left.
_ANY_NUMBERED = re.compile(r"([1-9][0-9]*)\.(?:json|password)")
_NUMBER = re.compile(r"[1-9][0-9]*")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}")
_NAME_FIELD = "yiedl_name"  # the key's name, in its file beside the standard fields
_MAX_FILE = 16_384  # bytes: a keystore is a few hundred
# The order of the secp256k1 group: a private key is a number from 1 to this, less one.
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def _hidden(prompt: str) -> str:
    """What is typed at ``prompt``, never shown. If the input cannot be hidden (no terminal:
    a pipe, a scheduler, a notebook kernel that cannot ask), this fails instead of reading."""
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(prompt)
        except (getpass.GetPassWarning, EOFError, NotImplementedError):
            pass
    raise RuntimeError("this needs a terminal that can hide what is typed")


def _new_path(path) -> str:
    """``path``, expanded, if a new file can be written there: nothing there yet, in a folder
    that exists."""
    path = os.path.expanduser(os.fspath(path))
    if os.path.lexists(path):
        raise FileExistsError(f"{path} exists already; it was not replaced")
    if not os.path.isdir(os.path.dirname(path) or "."):
        raise FileNotFoundError(f"the folder of {path} does not exist; nothing was written")
    return path


def _new_password() -> tuple[str | None, str | None]:
    """A new password, typed twice, hidden; or ``None`` and why not."""
    password = None
    try:
        password = _hidden("New password (hidden): ")
        if _hidden("The same password again: ") != password:
            return None, "the two passwords differ; nothing was written"
        return password, None
    finally:
        # Not left in this frame for a traceback, an interrupt at the second prompt included.
        password = None  # noqa: F841  pylint: disable=unused-variable


def _random_signer() -> LocalKeySigner:
    """A fresh private key from the operating system's secure random source."""
    while True:
        secret = secrets.token_bytes(32)
        try:
            if 0 < int.from_bytes(secret, "big") < _SECP256K1_N:
                return LocalKeySigner(secret)
        finally:
            secret = None  # noqa: F841  pylint: disable=unused-variable


def new(path, password: str | None = None) -> str:
    """Makes a fresh random private key on this machine, locks it with ``password`` (left out, it
    is asked for, hidden, twice) in a new file at ``path`` readable by its owner only, and returns
    the key's address, which is all that ever leaves this function: the key itself is never
    printed, returned or kept. An existing file is never replaced. This is the delegate's key:
    link it to the owner with a link string (``yiedl.v3.link``). ``new_delegate`` does the same
    in the SDK's own folder, with no path."""
    path = _new_path(path)
    try:
        address, text = _lock_fresh(password)
    finally:
        password = None  # noqa: F841  pylint: disable=unused-variable  # not left in this frame
    _write_new(path, text)
    return address


def _lock_fresh(password: str | None) -> tuple[str, str]:
    """A fresh random key's address and its keystore text, locked with ``password`` (asked for,
    hidden, twice, if left out)."""
    signer, failure, text, kind = None, None, None, None
    try:
        if password is None:
            password, failure = _new_password()
        if failure is None and (not isinstance(password, str) or not password):
            failure = "a password is text, and not empty; nothing was written"
        if failure is None:
            # A failure is raised afresh, below, without the frames that hold the key.
            try:
                signer = _random_signer()
                text = json.dumps(Account.encrypt(LocalKeySigner._secret(signer), password, kdf="scrypt"))  # pylint: disable=protected-access,line-too-long
            except BaseException as error:  # pylint: disable=broad-exception-caught
                kind = type(error)
    finally:
        password = None  # noqa: F841  pylint: disable=unused-variable  # as in ``create``
    if kind is not None:
        raise _fresh(kind, "the key could not be made and locked; nothing was written")
    if failure is not None:
        raise ValueError(failure)
    address, signer = signer.address, None  # only the address goes on from here
    return address, text


def create(path, private_key: str | bytes | None = None, password: str | None = None) -> str:
    """Locks an existing private key with a password in a new file at ``path`` and returns its
    address. Left out, the key and the password are asked for, hidden. An existing file is never
    replaced. Do not pass a real key from a command line or a notebook cell: both keep it. To make
    a fresh key instead, use ``new``; to keep the key in the SDK's own folder, with no path,
    ``create_delegate``."""
    path = _new_path(path)
    try:
        address, text = _lock_given(private_key, password)
    finally:
        private_key = password = None  # noqa: F841  pylint: disable=unused-variable
    _write_new(path, text)
    return address


def _lock_given(private_key, password: str | None) -> tuple[str, str]:
    """An existing key's address and its keystore text, locked with ``password``; each asked
    for, hidden, if left out."""
    signer, failure, text, kind = None, None, None, None
    try:
        if private_key is None:
            private_key = _hidden("Private key (hidden): ")
        try:
            signer = LocalKeySigner(private_key)
        except ValueError as error:
            failure = str(error)
        private_key = None
        if failure is None and password is None:
            password, failure = _new_password()
        if failure is None and (not isinstance(password, str) or not password):
            failure = "a password is text, and not empty; nothing was written"
        if failure is None:
            # A failure is raised afresh, below, without the frames that hold the key.
            try:
                text = json.dumps(Account.encrypt(LocalKeySigner._secret(signer), password, kdf="scrypt"))  # pylint: disable=protected-access,line-too-long
            except BaseException as error:  # pylint: disable=broad-exception-caught
                kind = type(error)
    finally:
        # However this ends (an interrupt at a prompt included), what was typed or passed in is
        # not left in this frame for a traceback that shows local variables.
        private_key = password = None  # noqa: F841  pylint: disable=unused-variable
    if kind is not None:
        raise _fresh(kind, "the key could not be locked; nothing was written")
    if failure is not None:
        raise ValueError(failure)
    return signer.address, text


def _write_new(path: str, text: str, encoding: str = "ascii") -> None:
    """``text`` in a new file for its owner only, and only if nothing is there: never a moment
    readable by others. A write that fails leaves no half-written file to block the next try."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding=encoding) as file:
            file.write(text)
    except BaseException:
        os.unlink(path)
        raise


def _lowered(value):
    """``value`` with every key of every object in lower case, which is how the keystore library
    reads a file. Two keys of one object that differ only in case are refused (``ValueError``):
    the library would take the last without a word, so a check made on the first would be a
    check of something else."""
    if isinstance(value, dict):
        lowered = {}
        for key, item in value.items():
            key = str(key).lower()
            if key in lowered:
                raise ValueError("two keys differ only in case")
            lowered[key] = _lowered(item)
        return lowered
    if isinstance(value, list):
        return [_lowered(item) for item in value]
    return value


def _keyfile(path: str) -> dict:
    """The keystore at ``path`` as the library will read it, or ``ValueError`` if it is not one
    this SDK opens: version 3, with a derived key of 32 bytes. With a shorter one the file's
    check value stops depending on the password, and any password would "unlock" some other
    wallet of chance."""
    with open(path, "rb") as file:
        raw = file.read(_MAX_FILE + 1)
    try:
        keyfile = _lowered(json.loads(raw)) if len(raw) <= _MAX_FILE else None
    except (ValueError, RecursionError):
        keyfile = None
    crypto = keyfile.get("crypto") if isinstance(keyfile, dict) else None
    params = crypto.get("kdfparams") if isinstance(crypto, dict) else None
    version, length = (keyfile or {}).get("version"), (params or {}).get("dklen")
    if (not isinstance(params, dict) or type(version) is not int or version != 3  # pylint: disable=unidiomatic-typecheck
            or type(length) is not int or length != 32):  # pylint: disable=unidiomatic-typecheck
        raise ValueError(f"{path} is not a keystore file this SDK opens")
    return keyfile


def load(which, password: str | None = None) -> LocalKeySigner:
    """Unlocks a delegate key: one of the SDK's folder by its number (``1`` or ``"1"``) or its
    name (``"alice"``), or a keystore file elsewhere by its path. A ``Path``, or a text with
    anything but letters, digits, dashes and underscores in it (``"~/key.json"``, ``"./alice"``),
    is a path. Left out, the password is asked for, hidden. If the file names its wallet's
    address, the unlocked key must be that wallet's."""
    try:
        if _is_path(which):
            return _unlock(os.path.expanduser(os.fspath(which)), password, None)
        key = find(which)
        return _unlock(key.path, password, key.label)
    finally:
        password = None  # noqa: F841  pylint: disable=unused-variable  # not left in this frame


def _unlock(path: str, password: str | None, label: str | None) -> LocalKeySigner:
    """The key of the keystore file at ``path``; ``label`` names it at the password prompt."""
    keyfile = _keyfile(path)
    signer, kind = None, None
    try:
        if password is None:
            password = _hidden(f"Password for {label or path} (hidden): ")
        try:
            signer = LocalKeySigner(bytes(Account.decrypt(keyfile, password)))  # pylint: disable=no-value-for-parameter
        except BaseException as error:  # pylint: disable=broad-exception-caught
            kind = type(error)
    finally:
        password = None  # noqa: F841  pylint: disable=unused-variable  # as in ``create``
    named = keyfile.get("address")
    if signer is not None and named is not None and (
        not isinstance(named, str)
        or named.lower().removeprefix("0x") != signer.address.lower().removeprefix("0x")
    ):
        signer = None  # the file says it is another wallet's: it was changed, or is not ours
    if signer is None:
        raise _fresh(kind or ValueError, "wrong password, or not a keystore file")
    signer.keystore_path = os.path.abspath(path)  # where the SDK's note goes (yiedl.v3.pin)
    return signer


# ── The SDK's folder of delegate keys ────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Delegate:
    """A key of the SDK's folder: its ``number``, its ``name`` if it was given one, its
    ``address`` (``None`` if the file cannot be read) and the file's ``path``."""

    number: int
    name: str | None
    address: str | None
    path: str

    @property
    def label(self) -> str:
        """``delegate 2 (alice)``, or ``delegate 2`` without a name."""
        return f"delegate {self.number}" + (f" ({self.name})" if self.name else "")


def folder() -> str:
    """The folder the delegate keys are kept in, one file per key: ``~/.yiedl/delegates``."""
    return os.path.expanduser(FOLDER)


def delegates() -> list[Delegate]:
    """The keys of the SDK's folder, by number. Nothing is unlocked: the address is the one
    each file names."""
    try:
        entries = os.listdir(folder())
    except FileNotFoundError:
        return []
    found = []
    for entry in entries:
        match = _KEY_FILE.fullmatch(entry)
        if match is None:
            continue  # the SDK's notes, beside the keys, and anything else
        path = os.path.join(folder(), entry)
        try:
            keyfile = _keyfile(path)
        except (OSError, ValueError):
            keyfile = {}
        name, address = keyfile.get(_NAME_FIELD), keyfile.get("address")
        if isinstance(address, str) and re.fullmatch(r"(0x)?[0-9a-fA-F]{40}", address):
            address = to_checksum_address("0x" + address.removeprefix("0x"))
        else:
            address = None
        found.append(Delegate(int(match[1]), name if _good_name(name) else None, address, path))
    return sorted(found, key=lambda key: key.number)


def find(which) -> Delegate:
    """The key of the SDK's folder with this number (``2`` or ``"2"``) or name (``"alice"``,
    in any case); ``FileNotFoundError`` if there is none."""
    if isinstance(which, int) and not isinstance(which, bool) and which > 0:
        number, name = which, None
    elif isinstance(which, str) and _NUMBER.fullmatch(which):
        number, name = int(which), None
    elif isinstance(which, str) and _good_name(which):
        number, name = None, which.lower()
    else:
        raise ValueError(f"{which!r} is not a delegate's number or name "
                         "(python -m yiedl.v3.keystore list shows them)")
    keys = delegates()
    for key in keys:
        if key.number == number or (name is not None and (key.name or "").lower() == name):
            return key
    if not keys:
        raise FileNotFoundError(f"there is no delegate key yet: make one with {NEW_COMMAND}")
    raise FileNotFoundError(
        f"there is no delegate {which}; the keys are: "
        + ", ".join(key.label for key in keys)
    )


def new_delegate(name: str | None = None, password: str | None = None) -> Delegate:
    """Makes a fresh random key, as ``new`` does, and keeps it in the SDK's folder as the next
    number, with ``name`` if given. A name already taken, in any case, is refused before
    anything is asked or written."""
    _name_free(name)
    try:
        address, text = _lock_fresh(password)
    finally:
        password = None  # noqa: F841  pylint: disable=unused-variable  # not left in this frame
    return _add(text, name, address)


def create_delegate(name: str | None = None, private_key: str | bytes | None = None,
                    password: str | None = None) -> Delegate:
    """Locks an existing key, as ``create`` does, and keeps it in the SDK's folder as the next
    number, with ``name`` if given. A key already there is refused."""
    _name_free(name)
    try:
        address, text = _lock_given(private_key, password)
    finally:
        private_key = password = None  # noqa: F841  pylint: disable=unused-variable
    return _add(text, name, address)


def import_delegate(path, name: str | None = None, password: str | None = None) -> Delegate:
    """Brings a keystore file made before (``~/yiedl-delegate.json``, say) into the SDK's folder
    as the next number, with ``name`` if given, once its password unlocks it (asked for, hidden,
    if left out). The SDK's note beside it, of the owner the key was found linked to, comes with
    it. The file and its note are left where they are. A key already there is refused."""
    _name_free(name)
    source = os.path.abspath(os.path.expanduser(os.fspath(path)))
    if os.path.dirname(source) == os.path.abspath(folder()):
        raise ValueError(f"{source} is in the SDK's folder already; nothing was written")
    keyfile = _keyfile(source)
    try:
        address = _unlock(source, password, None).address
    finally:
        password = None  # noqa: F841  pylint: disable=unused-variable  # not left in this frame
    keyfile["address"] = address[2:].lower()
    keyfile.pop(_NAME_FIELD, None)
    note = None
    if os.path.lexists(source + NOTE_SUFFIX):
        PinNote(source + NOTE_SUFFIX, address)._read()  # pylint: disable=protected-access  # sound
        with open(source + NOTE_SUFFIX, encoding="ascii") as file:
            note = file.read()
    return _add(json.dumps(keyfile), name, address, note)


def _good_name(name) -> bool:
    return isinstance(name, str) and bool(_NAME.fullmatch(name)) and not name.isdigit()


def _name_free(name: str | None) -> None:
    """Refuses a name that is not a delegate's name, or that a key of the folder has."""
    if name is None:
        return
    if not _good_name(name):
        raise ValueError(
            f"{name!r} is not a delegate's name: 1 to 32 letters, digits, dashes and underscores, "
            "starting with a letter or digit, and not a number (numbers are the SDK's own); "
            "nothing was written"
        )
    for key in delegates():
        if (key.name or "").lower() == name.lower():
            raise ValueError(f"the name {name} is taken by {key.label} ({key.address}); nothing "
                             "was written")


def password_path(key: Delegate) -> str:
    """Where ``key``'s password is saved, or would be: beside its file in the SDK's folder,
    ``2.password`` for delegate 2."""
    return os.path.join(os.path.dirname(key.path), f"{key.number}{PASSWORD_SUFFIX}")


def saved_password_path(which) -> str | None:
    """The saved password file of the key ``which`` (number or name), ``None`` if it has none."""
    path = password_path(find(which))
    return path if os.path.lexists(path) else None


def save_password(which=1) -> str:
    """For a script that runs with nobody there to type: asks for the password of the SDK's
    delegate ``which`` (number or name), hidden, checks that it unlocks that key, and keeps it
    beside the key, in ``2.password`` for delegate 2 (``password_path``), readable by its owner
    only. Returns the file's path. A saved password is never replaced (``forget_password``
    first), and a password that does not unlock the key is not written.
    ``python -m yiedl.v3.keystore new NAME --save-password`` does the same for a new key.

    ``YiedlAPI(delegate=which)`` then unlocks the key with it from any folder
    (``load_delegate``). With its password saved, the key is as good as unlocked for anyone who
    can read the SDK's folder: it can submit, create subaccounts and move free balance for the
    owner, never take tokens out."""
    key = find(which)
    path = password_path(key)
    if os.path.lexists(path):
        raise FileExistsError(_saved_already(key, path))
    password = None
    try:
        password = _hidden(f"Password for {key.label} (hidden): ")
        _unlock(key.path, password, key.label)  # a wrong one raises; nothing is written
        _keep_password(key, password)
    finally:
        password = None  # noqa: F841  pylint: disable=unused-variable  # as in ``create``
    return path


def forget_password(which=1) -> str | None:
    """Deletes the saved password of the SDK's delegate ``which``: its path, or ``None`` if it
    had none. The key itself is left as it is; ``YiedlAPI`` then asks for its password."""
    path = password_path(find(which))
    if not os.path.lexists(path):
        return None
    os.unlink(path)
    return path


def _keep_password(key: Delegate, password: str) -> None:
    """``password`` in a new file beside ``key``, for its owner only, never over one there."""
    path = password_path(key)
    try:
        _write_new(path, password, encoding="utf-8")
    except FileExistsError:  # one made since the check: never replaced
        raise FileExistsError(_saved_already(key, path)) from None
    finally:
        password = None  # noqa: F841  pylint: disable=unused-variable


def _saved_already(key: Delegate, path: str) -> str:
    return (f"the password of {key.label} is saved already, in {path}; it was not replaced. To "
            f"save another, first run python -m yiedl.v3.keystore forget-password "
            f"{key.name or key.number}")


def load_delegate(which) -> LocalKeySigner:
    """The SDK's delegate ``which`` (number or name) unlocked as ``YiedlAPI(delegate=...)``
    unlocks it: with its saved password (``saved_password_path``) when it has one, saying so on
    stderr; else asked for, hidden. A saved password that does not unlock the key, or a file
    that cannot be read, is an error naming the file, never a prompt: a script with nobody there
    must stop, not wait."""
    key = find(which)
    path = saved_password_path(key.number)
    if path is None:
        return _unlock(key.path, None, key.label)
    which = key.name or key.number
    password = None
    try:
        try:
            with open(path, encoding="utf-8", newline="") as file:  # read as written
                password = file.read()
            # One line break at the end, as an editor or echo leaves: never part of a password
            # typed at the hidden prompt. Nothing else is taken off, a space included.
            password = password.removesuffix("\n").removesuffix("\r") if password.endswith(
                "\n") else password
        except (OSError, ValueError) as error:
            raise ValueError(
                f"{path} cannot be read ({type(error).__name__}); nothing was asked. Forget it "
                f"with python -m yiedl.v3.keystore forget-password {which} to be asked for the "
                "password") from None
        try:
            signer = _unlock(key.path, password, key.label)
        except (ValueError, TypeError):
            raise ValueError(
                f"{path} holds a password that does not unlock {key.label}; nothing was asked. "
                f"Forget it with python -m yiedl.v3.keystore forget-password {which}, then save "
                f"the right one with save-password {which}, or leave it forgotten to be "
                "asked") from None
    finally:
        password = None  # noqa: F841  pylint: disable=unused-variable  # not left in this frame
    print(f"{key.label} unlocked with the password saved in {path}", file=sys.stderr)
    return signer


def _add(text: str, name: str | None, address: str, note: str | None = None) -> Delegate:
    """The locked key ``text`` in the folder as the next number, with ``name``, and the SDK's
    ``note`` for it beside it. A number taken meanwhile is skipped; a number is never one a
    file there already starts with, a note left by a deleted key included."""
    _name_free(name)
    for key in delegates():
        if key.address == to_checksum_address(address):
            raise ValueError(f"this key, {key.address}, is {key.label} already; nothing was "
                             "written")
    keyfile = json.loads(text)
    if name is not None:
        keyfile[_NAME_FIELD] = name
    root = folder()
    for created in (os.path.dirname(root), root):
        os.makedirs(created, mode=0o700, exist_ok=True)
    for _ in range(100):
        taken = [int(match[1]) for match in map(_ANY_NUMBERED.match, os.listdir(root)) if match]
        number = max(taken, default=0) + 1
        path = os.path.join(root, f"{number}.json")
        try:
            _write_new(path, json.dumps(keyfile))
        except FileExistsError:
            continue
        if note is not None:
            try:
                _write_new(path + NOTE_SUFFIX, note)
            except BaseException:
                os.unlink(path)
                raise
        return Delegate(number, name, to_checksum_address(address), path)
    raise RuntimeError(f"no free number in {root}; nothing was written")


def _is_path(which) -> bool:
    """Whether ``load`` takes ``which`` as a path rather than a delegate's number or name."""
    if isinstance(which, (os.PathLike, bytes)):
        return True
    return isinstance(which, str) and not re.fullmatch(r"[A-Za-z0-9_-]+", which)


def _written_as_path(text: str) -> bool:
    """Whether ``new``/``create`` on the command line are given a path to write, rather than a
    name: a folder in it, ``~`` at its start, or ``.json`` at its end."""
    separators = [os.sep] + ([os.altsep] if os.altsep else [])
    return (any(separator in text for separator in separators) or text.startswith("~")
            or text.endswith(".json"))


# ── The command ──────────────────────────────────────────────────────────────────────────────

_USAGE = ("usage: python -m yiedl.v3.keystore new [NAME] [--save-password]\n"
          "       python -m yiedl.v3.keystore create [NAME]\n"
          "       python -m yiedl.v3.keystore import PATH [NAME]\n"
          "       python -m yiedl.v3.keystore list\n"
          "       python -m yiedl.v3.keystore save-password [NAME_OR_NUMBER]\n"
          "       python -m yiedl.v3.keystore forget-password [NAME_OR_NUMBER]\n"
          "       python -m yiedl.v3.keystore export [NAME_OR_NUMBER]\n"
          "       python -m yiedl.v3.keystore send-hype NAME_OR_NUMBER TO AMOUNT|all")


def main(arguments: list[str] | None = None) -> int:  # pylint: disable=too-many-return-statements
    """``python -m yiedl.v3.keystore new [NAME] [--save-password]`` (a fresh key; with the flag,
    its password also kept beside the script, ``save-password``), ``create [NAME]`` (an existing
    key), ``import PATH [NAME]`` (a key file made before), ``save-password [NAME_OR_NUMBER]`` or
    ``list``. A key is never an
    argument, which the shell's history and the process list would keep, and never printed:
    ``create`` asks for it, hidden, and ``new`` makes it. ``new PATH`` and ``create PATH`` (with
    a folder in it, ``~`` at its start or ``.json`` at its end) write a file there instead, as
    earlier versions did."""
    arguments = sys.argv[1:] if arguments is None else arguments
    action, rest = (arguments[0], arguments[1:]) if arguments else (None, [])
    if action == "new" and "--save-password" in rest:
        rest = [argument for argument in rest if argument != "--save-password"]
        if len(rest) <= 1 and not (rest and (rest[0].startswith("-") or _written_as_path(rest[0]))):
            return _new_saving_password(rest[0] if rest else None)
        print(_USAGE, file=sys.stderr)
        return 2
    if "--save-password" in rest:
        print("--save-password goes with new; for a key made before: python -m yiedl.v3.keystore "
              "save-password [NAME_OR_NUMBER]", file=sys.stderr)
        return 2
    if action == "list" and not rest:
        return _print_list()
    if action == "send-hype" and len(rest) == 3:
        return _send_hype(*rest)
    one_key = {"export": _export, "save-password": _save_password,
               "forget-password": _forget_password}.get(action)
    if one_key is not None and len(rest) <= 1:
        return one_key(rest[0] if rest else 1)  # delegate 1 unless one is named
    if not ((action in ("new", "create") and len(rest) <= 1)
            or (action == "import" and len(rest) in (1, 2))):
        print(_USAGE, file=sys.stderr)
        return 2
    try:
        if action != "import" and rest and _written_as_path(rest[0]):
            address = (new if action == "new" else create)(rest[0])
            print(f"created {os.path.expanduser(rest[0])} for {address}")
            return 0
        if action == "import":
            key = import_delegate(rest[0], rest[1] if len(rest) > 1 else None)
        else:
            key = (new_delegate if action == "new" else create_delegate)(rest[0] if rest else None)
    except (OSError, ValueError, RuntimeError) as error:
        print(f"not {'imported' if action == 'import' else 'created'}: {error}", file=sys.stderr)
        return 1
    _print_created(key, action, rest)
    return 0


def _print_created(key: Delegate, action: str, rest: list[str]) -> None:
    print(f"{key.label}: {key.address}")
    print(f"Kept in {key.path}, locked with its password.")
    if action == "import":
        print(f"{os.path.expanduser(rest[0])} was left where it is"
              + (", and the SDK's note of this key's owner came with it." if os.path.lexists(
                  key.path + NOTE_SUFFIX) else "."))
    choose = "" if key.number == 1 else f" --delegate {key.name or key.number}"
    print(f"Next, if it is not linked yet: send it a little HYPE for gas, run python -m "
          f"yiedl.v3.link make{choose}, and paste the string on the website's Daily page.")


def _new_saving_password(name: str | None) -> int:
    """``new [NAME] --save-password``: a fresh key, as ``new``, and the password just chosen kept
    beside it, as ``save-password`` keeps one."""
    password, key = None, None
    try:
        _name_free(name)
        password, failure = _new_password()
        if failure is not None:
            raise ValueError(failure)
        key = new_delegate(name, password)
        _keep_password(key, password)
    except (OSError, ValueError, RuntimeError) as error:
        if key is None:
            print(f"not created: {error}", file=sys.stderr)
        else:  # the key is made: say so, and how to save its password now
            _print_created(key, "new", [name] if name else [])
            print(f"{key.label} was made, but its password was not saved: {error}. Save it with "
                  f"python -m yiedl.v3.keystore save-password {key.name or key.number}",
                  file=sys.stderr)
        return 1
    finally:
        password = None  # noqa: F841  pylint: disable=unused-variable  # not left in this frame
    _print_created(key, "new", [name] if name else [])
    _print_saved(key)
    return 0


def _print_saved(key: Delegate) -> None:
    which = key.name or key.number
    print(f"Its password is saved in {password_path(key)}, readable by you only: "
          f'YiedlAPI(delegate="{which}") now unlocks the key from any folder, with nobody there to '
          "type. Anyone who can read that folder can use the key. To be asked again: "
          f"python -m yiedl.v3.keystore forget-password {which}")


def _save_password(which) -> int:
    try:
        key = find(which)
        save_password(which)
    except (OSError, ValueError, RuntimeError) as error:
        print(f"not saved: {error}", file=sys.stderr)
        return 1
    _print_saved(key)
    return 0


def _forget_password(which) -> int:
    try:
        key = find(which)
        path = forget_password(which)
    except (OSError, ValueError) as error:
        print(f"not forgotten: {error}", file=sys.stderr)
        return 1
    print(f"Forgot the saved password of {key.label} ({path}): it will be asked for."
          if path else f"{key.label} has no saved password.")
    return 0


_EXPORT_WARNING = (
    "This prints the private key of {label} ({address}). Whoever has it controls that wallet: "
    "the HYPE on it, and submitting, creating subaccounts and moving free balance for your "
    "owner while the key is linked (never taking tokens out). Paste it only into your own "
    "wallet, never into a website, a chat or a file you share.")


def _export(which) -> int:
    """``export [NAME_OR_NUMBER]``: prints a delegate key's private key, for a wallet of your
    own (to take back the HYPE left on it, say). The password is always asked for, hidden, at a
    terminal: never read from a saved password file, an argument or the environment, and there
    is no function for code to call, so no script can export a key by itself."""
    try:
        key = find(which)
        print(_EXPORT_WARNING.format(label=key.label, address=key.address), file=sys.stderr)
        signer = _unlock(key.path, _hidden(f"Password for {key.label} (hidden): "), key.label)
    except (OSError, ValueError, RuntimeError) as error:
        print(f"not exported: {error}", file=sys.stderr)
        return 1
    try:
        print("0x" + LocalKeySigner._secret(signer).hex())  # pylint: disable=protected-access
    finally:
        signer = None  # noqa: F841  pylint: disable=unused-variable  # not left in this frame
    return 0


def _send_hype(which, to: str, amount: str) -> int:  # pylint: disable=too-many-locals
    """``send-hype NAME_OR_NUMBER TO AMOUNT|all``: sends a delegate key's own HYPE (its gas coin,
    never the competitions' tokens) to the wallet ``TO``, ``all`` of it less the fee. The
    password is always asked for, hidden; then what will be sent, to whom and the most it can
    cost are shown, and nothing is sent unless ``yes`` is typed."""
    # Imported here, so that ``python -m yiedl.v3.keystore`` runs this module as the main one.
    from decimal import Decimal, InvalidOperation  # pylint: disable=import-outside-toplevel
    from yiedl.v3.api import YiedlAPI  # pylint: disable=import-outside-toplevel
    from yiedl.v3.client import (  # pylint: disable=import-outside-toplevel
        NotConfirmed, SigningRefused, typed_address)

    try:
        key = find(which)
        to = typed_address(to)
        whole = None
        if amount != "all":
            try:
                whole = Decimal(amount)
            except InvalidOperation:
                whole = None
            if whole is None or not whole.is_finite() or whole <= 0:
                raise ValueError(f"{amount!r} is not an amount of HYPE, nor all")
            if whole.normalize().as_tuple().exponent < -18:
                raise ValueError(f"{amount} has more than 18 decimals, more than HYPE has")
        signer = _unlock(key.path, _hidden(f"Password for {key.label} (hidden): "), key.label)
        # Any competition's connection signs for the chain; HYPE belongs to none of them.
        competition = YiedlAPI(signer=signer, competition_type="updown").competition
        balance, top_price = competition.coin_quote()
        fee = competition.COIN_TRANSFER_GAS * top_price
        value = balance - fee if whole is None else int(whole * 10**18)
        if value <= 0 or value + fee > balance:
            raise ValueError(
                f"{key.label} holds {Decimal(balance) / 10**18} HYPE: not enough to send "
                f"{'anything' if whole is None else whole} and pay up to "
                f"{Decimal(fee) / 10**18} in fees")
        print(f"Send {Decimal(value) / 10**18} HYPE from {key.label} ({key.address}) to {to} "
              f"on HyperEVM, paying at most {Decimal(fee) / 10**18} HYPE in fees.")
        if input("Type yes to send it: ").strip() != "yes":
            print("Nothing was sent.")
            return 1
        sent = competition.send_coin(to, value, top_price)
    except (OSError, ValueError, RuntimeError, EOFError) as error:
        if isinstance(error, NotConfirmed):
            print(f"{error}", file=sys.stderr)
        else:
            refused = "nothing was sent" in str(error) or isinstance(error, SigningRefused)
            print(f"not sent: {error}" if not refused else f"{error}", file=sys.stderr)
        return 1
    print(f"Sent: {sent}")
    return 0


def _print_list() -> int:
    keys = delegates()
    if not keys:
        print(f"no delegate key yet: make one with {NEW_COMMAND}")
        return 0
    print(f"Delegate keys in {folder()}:")
    for key in keys:
        saved = "  password saved" if os.path.lexists(password_path(key)) else ""
        print(f"{key.number:>4}  {key.name or '-':<32}  {key.address or 'cannot be read'}{saved}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
