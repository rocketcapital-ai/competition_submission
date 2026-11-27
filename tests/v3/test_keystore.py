"""The password-locked key file: what it writes, what it refuses, and what it never shows."""
import getpass
import hashlib
import json
import os
import stat

import pytest
from eth_account import Account
from eth_utils import keccak

from yiedl.v3 import LocalKeySigner, YiedlAPI, keystore

# anvil's public test account 10: never a real wallet
KEY = "0xf214f2b2cd398c806f84e317254e0f0b801d0643303237d97a22a48e01628897"
ADDRESS = "0xBcd4042DE499D14e55001CcbB24a551F3b954096"
COMPETITION = "0x" + "33" * 20


def typed(monkeypatch, *answers):
    """What ``getpass`` will hand back, in order; the prompts it was shown."""
    answers, prompts = list(answers), []

    def fake(prompt):
        prompts.append(prompt)
        return answers.pop(0)

    monkeypatch.setattr(getpass, "getpass", fake)
    return prompts


def test_a_key_goes_in_and_the_same_key_comes_out(tmp_path, monkeypatch):
    """Typed in hidden, locked with the typed password, and unlocked with it again: the same
    key."""
    path = tmp_path / "main.json"
    prompts = typed(monkeypatch, KEY, "correct horse", "correct horse", "correct horse")
    assert keystore.create(path) == ADDRESS
    signer = keystore.load(path)
    assert len(prompts) == 4 and all("hidden" in p or "again" in p for p in prompts)
    assert isinstance(signer, LocalKeySigner) and signer.address == ADDRESS
    assert keystore.load(str(path), "correct horse").address == ADDRESS  # given in code: no prompt
    assert len(prompts) == 4


def test_the_file_is_a_standard_keystore_for_its_owner_only(tmp_path):
    """Version 3 with scrypt, readable by another tool, holding no key in the clear, and not
    readable by anyone else from the moment it exists."""
    path = tmp_path / "main.json"
    keystore.create(path, KEY, "pw")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    text = path.read_text(encoding="ascii")
    stored = json.loads(text)
    assert stored["version"] == 3 and stored["crypto"]["kdf"] == "scrypt"
    assert stored["crypto"]["kdfparams"]["n"] >= 2**17
    assert KEY[2:] not in text.lower() and "pw" not in stored
    assert bytes(Account.decrypt(stored, "pw")).hex() == KEY[2:]  # pylint: disable=no-value-for-parameter


def test_nothing_is_ever_replaced(tmp_path):
    """An existing file, a link, even a directory at the path: left as it is."""
    path = tmp_path / "main.json"
    path.write_text("mine")
    with pytest.raises(FileExistsError, match="was not replaced"):
        keystore.create(path, KEY, "pw")
    assert path.read_text() == "mine"
    link = tmp_path / "link.json"
    link.symlink_to(tmp_path / "nowhere.json")
    with pytest.raises(FileExistsError):
        keystore.create(link, KEY, "pw")
    assert not (tmp_path / "nowhere.json").exists()


@pytest.mark.parametrize("answers, error", [
    ((KEY, "one", "two"), "the two passwords differ"),
    ((KEY, "", ""), "not empty"),
    (("not a key",), "not a valid private key"),
])
def test_a_bad_entry_writes_nothing(tmp_path, monkeypatch, answers, error):
    """Passwords that differ, an empty one, or something that is no key."""
    typed(monkeypatch, *answers)
    path = tmp_path / "main.json"
    with pytest.raises(ValueError, match=error):
        keystore.create(path)
    assert not path.exists()


def test_without_a_terminal_that_hides_typing_nothing_is_read(tmp_path, monkeypatch):
    """getpass warns when it cannot hide the input, and ends at a closed input: either way the
    key or password is not taken, and nothing is written."""
    def cannot_hide(_prompt):
        import warnings  # pylint: disable=import-outside-toplevel
        warnings.warn("Can not control echo on the terminal.", getpass.GetPassWarning)
        return KEY

    def closed(_prompt):
        raise EOFError

    path = tmp_path / "main.json"
    for broken in (cannot_hide, closed):
        monkeypatch.setattr(getpass, "getpass", broken)
        with pytest.raises(RuntimeError, match="needs a terminal that can hide"):
            keystore.create(path)
        assert not path.exists()
    keystore.create(path, KEY, "pw")
    with pytest.raises(RuntimeError, match="needs a terminal that can hide"):
        keystore.load(path)


def test_a_wrong_password_or_another_file_unlocks_nothing(tmp_path):
    """The error says so, and holds neither the password nor anything of the file's."""
    path = tmp_path / "main.json"
    keystore.create(path, KEY, "right password")
    with pytest.raises(ValueError, match="wrong password, or not a keystore file") as caught:
        keystore.load(path, "wrong password")
    assert "wrong password" == str(caught.value)[:14] and caught.value.__context__ is None
    for content in ("", "not json", "[]", '{"crypto": 5}', '{"version": 3}', "x" * 20_000):
        other = tmp_path / "other.json"
        other.write_text(content)
        with pytest.raises(ValueError, match="is not a keystore file"):
            keystore.load(other, "pw")
    (tmp_path / "half.json").write_text('{"crypto": {"kdf": "scrypt"}, "version": 3}')
    with pytest.raises(ValueError, match="is not a keystore file"):
        keystore.load(tmp_path / "half.json", "pw")
    with pytest.raises(FileNotFoundError):
        keystore.load(tmp_path / "missing.json", "pw")


def test_a_failure_while_locking_leaves_no_key_behind(tmp_path, monkeypatch):
    """The library's own error could hold the key: it is not passed on, and no file is left."""
    def failing(key, _password):
        raise RuntimeError(f"cannot encrypt {bytes(key).hex()}")

    monkeypatch.setattr(keystore.Account, "encrypt", failing)
    path = tmp_path / "main.json"
    with pytest.raises(ValueError, match="could not be locked") as caught:
        keystore.create(path, KEY, "pw")
    assert KEY[2:] not in str(caught.value) and caught.value.__context__ is None
    assert not path.exists()


def test_the_api_takes_the_keystore_from_the_environment_or_the_bare_key_never_both(
        tmp_path, monkeypatch):
    """``YIEDL_KEYSTORE`` asks for the password once, when the object is made; with
    ``YIEDL_PRIVATE_KEY`` set as well it is refused, since they could name different wallets;
    and a signer given in code wins over both without a prompt."""
    path = tmp_path / "main.json"
    keystore.create(path, KEY, "pw")
    monkeypatch.delenv("YIEDL_PRIVATE_KEY", raising=False)
    monkeypatch.setenv("YIEDL_KEYSTORE", str(path))
    prompts = typed(monkeypatch, "pw")
    api = YiedlAPI("http://127.0.0.1:1", COMPETITION)
    assert (api.sender, len(prompts)) == (ADDRESS, 1) and str(path) in prompts[0]
    assert api.for_subaccount(2).sender == ADDRESS
    assert len(prompts) == 1  # another subaccount's object keeps the unlocked key: no prompt
    other = LocalKeySigner("0x" + "11" * 32)
    assert YiedlAPI("http://127.0.0.1:1", COMPETITION, signer=other).sender == other.address
    monkeypatch.setenv("YIEDL_PRIVATE_KEY", KEY)
    with pytest.raises(ValueError, match="YIEDL_PRIVATE_KEY or YIEDL_KEYSTORE, not both"):
        YiedlAPI("http://127.0.0.1:1", COMPETITION)
    assert len(prompts) == 1


def test_the_command_only_ever_types_the_key(tmp_path, monkeypatch, capsys):
    """``create PATH`` or ``new PATH`` and nothing else: there is no way to pass a key as an
    argument."""
    path = tmp_path / "main.json"
    typed(monkeypatch, KEY, "pw", "pw")
    assert keystore.main(["create", str(path)]) == 0
    assert ADDRESS in capsys.readouterr().out and keystore.load(path, "pw").address == ADDRESS
    assert keystore.main(["create", str(path)]) == 1  # exists already
    assert "not created" in capsys.readouterr().err
    for arguments in ([], ["create", str(path), KEY], ["import"], ["import", str(path), "a", KEY],
                      ["list", KEY], ["load", KEY], ["new", str(path), KEY], ["new", "a", KEY]):
        assert keystore.main(arguments) == 2
    output = capsys.readouterr()
    assert "usage" in output.err and KEY[2:] not in output.err + output.out


# ── A fresh delegate key: keystore.new ─────────────────────────────────────────────────────────

def _key_made_by(monkeypatch) -> list:
    """Records each key ``keystore.new`` makes, as the signer it becomes, for the test to look
    for afterwards."""
    made = []
    real = keystore._random_signer  # pylint: disable=protected-access

    def recording():
        signer = real()
        made.append(signer)
        return signer

    monkeypatch.setattr(keystore, "_random_signer", recording)
    return made


def _secret_of(signer) -> str:
    return LocalKeySigner._secret(signer).hex()  # pylint: disable=protected-access


def test_new_makes_a_fresh_key_each_time_and_gives_back_only_its_address(tmp_path, monkeypatch):
    """Two calls, two different keys; what comes back is the address, which the file unlocks
    to, and nowhere in it, its type, its repr or the file's text is the key."""
    made = _key_made_by(monkeypatch)
    first = keystore.new(tmp_path / "a.json", "pw")
    second = keystore.new(tmp_path / "b.json", "pw")
    assert isinstance(first, str) and type(first) is str  # pylint: disable=unidiomatic-typecheck
    assert first != second and len(made) == 2
    assert [s.address for s in made] == [first, second]
    assert _secret_of(made[0]) != _secret_of(made[1])
    for address, signer, name in ((first, made[0], "a.json"), (second, made[1], "b.json")):
        secret = _secret_of(signer)
        assert secret not in (address + repr(address) + str(address)).lower()
        assert secret not in (tmp_path / name).read_text().lower()
        assert keystore.load(tmp_path / name, "pw").address == address
        assert _secret_of(keystore.load(tmp_path / name, "pw")) == secret
    assert first.startswith("0x") and len(first) == 42


def test_new_writes_an_owner_only_file_and_never_replaces_one(tmp_path, monkeypatch):
    """The file is readable by its owner only; an existing file, a link or a missing folder is
    found out before any password is asked for or any key made, and nothing is written."""
    path = tmp_path / "delegate.json"
    keystore.new(path, "pw")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    stored = json.loads(path.read_text(encoding="ascii"))
    assert stored["version"] == 3 and stored["crypto"]["kdf"] == "scrypt"
    before = path.read_text()
    made = _key_made_by(monkeypatch)
    prompts = typed(monkeypatch)
    with pytest.raises(FileExistsError, match="was not replaced"):
        keystore.new(path)
    link = tmp_path / "link.json"
    link.symlink_to(tmp_path / "nowhere.json")
    with pytest.raises(FileExistsError):
        keystore.new(link, "pw")
    with pytest.raises(FileNotFoundError, match="folder of .* does not exist"):
        keystore.new(tmp_path / "no-such-folder" / "d.json")
    assert path.read_text() == before and not (tmp_path / "nowhere.json").exists()
    assert not made and not prompts


@pytest.mark.parametrize("answers, error", [
    (("one", "two"), "the two passwords differ"),
    (("", ""), "not empty"),
])
def test_new_with_a_bad_password_makes_no_key_and_writes_nothing(tmp_path, monkeypatch, answers,
                                                                  error):
    """The password is asked for, hidden, twice; a mismatch or an empty one stops everything
    before a key is made."""
    made = _key_made_by(monkeypatch)
    prompts = typed(monkeypatch, *answers)
    with pytest.raises(ValueError, match=error):
        keystore.new(tmp_path / "d.json")
    assert not (tmp_path / "d.json").exists() and not made
    assert len(prompts) == 2 and all("hidden" in p or "again" in p for p in prompts)


def test_new_leaves_no_key_or_password_in_an_error(tmp_path, monkeypatch):
    """A failure while locking (the library's error could hold the key), an interrupt there, a
    file that cannot be written, and an interrupt at the second prompt: the error, its chain and
    the frames of its traceback hold neither the key nor the password, and no file is left."""
    made = _key_made_by(monkeypatch)
    real_encrypt = keystore.Account.encrypt

    def failing(key, _password, **_more):
        raise RuntimeError(f"cannot encrypt {bytes(key).hex()}")

    monkeypatch.setattr(keystore.Account, "encrypt", failing)
    path = tmp_path / "d.json"
    with pytest.raises(ValueError, match="could not be made and locked") as caught:
        keystore.new(path, "pw-SECRET")
    secret = _secret_of(made[-1])
    shown = str(caught.value) + repr(caught.value) + _locals_along(caught)
    assert secret not in shown.lower() and "SECRET" not in shown
    assert caught.value.__context__ is None and caught.value.__cause__ is None
    assert not path.exists()

    def interrupted(*_arguments, **_more):
        raise KeyboardInterrupt("holding the key")

    monkeypatch.setattr(keystore.Account, "encrypt", interrupted)
    with pytest.raises(KeyboardInterrupt) as caught:
        keystore.new(path, "pw-SECRET")
    assert caught.value.args == () and caught.value.__context__ is None
    assert _secret_of(made[-1]) not in _locals_along(caught).lower()
    assert "SECRET" not in _locals_along(caught) and not path.exists()
    monkeypatch.setattr(keystore.Account, "encrypt", real_encrypt)

    def full(*_arguments, **_more):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(keystore.os, "open", full)
    with pytest.raises(OSError) as caught:
        keystore.new(path, "pw-SECRET")
    assert _secret_of(made[-1]) not in _locals_along(caught).lower()
    assert "SECRET" not in _locals_along(caught) and not path.exists()
    monkeypatch.undo()

    answers = ["typed-SECRET"]

    def then_interrupt(_prompt):
        if answers:
            return answers.pop(0)
        raise KeyboardInterrupt

    monkeypatch.setattr(getpass, "getpass", then_interrupt)
    with pytest.raises(KeyboardInterrupt) as caught:
        keystore.new(path)
    assert "SECRET" not in _locals_along(caught) and not path.exists()


def test_the_new_command_prints_the_address_and_never_the_key(tmp_path, monkeypatch, capsys):
    """``new PATH`` asks for the password only, prints the file and the address to set as the
    delegate, and the key appears in neither output."""
    made = _key_made_by(monkeypatch)
    path = tmp_path / "delegate.json"
    typed(monkeypatch, "pw", "pw")
    assert keystore.main(["new", str(path)]) == 0
    output = capsys.readouterr()
    assert made[0].address in output.out and "delegate" in output.out
    assert _secret_of(made[0]) not in (output.out + output.err).lower()
    assert keystore.load(path, "pw").address == made[0].address
    assert keystore.main(["new", str(path)]) == 1  # exists already
    assert "not created" in capsys.readouterr().err


def _locals_along(caught) -> str:
    """Every local variable of every frame of a caught error's traceback, as text: the SDK's
    frames, not this test's own, which holds the very words it looks for."""
    shown, step = [], caught.tb
    while step is not None:
        if step.tb_frame.f_code.co_filename != __file__:
            shown += [repr(value) for value in step.tb_frame.f_locals.values()]
        step = step.tb_next
    assert shown, "no frame of the SDK's in the traceback"
    return " ".join(shown)


def test_what_was_typed_is_not_left_in_the_frames_of_an_error(tmp_path, monkeypatch):
    """A traceback printed with its local variables shows no password and no key: after a wrong
    password, passwords that differ, a key that is none, and a file that cannot be written."""
    path = tmp_path / "main.json"
    keystore.create(path, KEY, "right-SECRET")
    with pytest.raises(ValueError, match="wrong password") as caught:
        keystore.load(path, "typo-SECRET")
    assert "SECRET" not in _locals_along(caught)
    new = tmp_path / "new.json"
    typed(monkeypatch, KEY, "first-SECRET", "second-SECRET")
    with pytest.raises(ValueError, match="differ") as caught:
        keystore.create(new)
    assert "SECRET" not in _locals_along(caught) and KEY[2:] not in _locals_along(caught)
    with pytest.raises(ValueError, match="not a valid private key") as caught:
        keystore.create(new, KEY[:-1] + "z", "pw-SECRET")
    assert KEY[2:-1] not in _locals_along(caught) and "SECRET" not in _locals_along(caught)

    def full(*_arguments, **_more):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(keystore.os, "open", full)
    with pytest.raises(OSError) as caught:
        keystore.create(new, KEY, "pw-SECRET")
    assert "SECRET" not in _locals_along(caught) and KEY[2:] not in _locals_along(caught)
    assert not new.exists()


def test_a_write_that_fails_leaves_nothing_in_the_way(tmp_path, monkeypatch):
    """Half a file would be no keystore and would block the next try: it is removed. A folder
    that does not exist is found out before anything is asked for."""
    path = tmp_path / "main.json"
    real = keystore.os.fdopen

    class Failing:  # pylint: disable=too-few-public-methods
        """A file that takes ten bytes and then has no room."""

        def __init__(self, file):
            self.file = file

        def __enter__(self):
            return self

        def __exit__(self, *_error):
            self.file.close()

        def write(self, text):
            """Writes a little, then fails."""
            self.file.write(text[:10])
            raise OSError(28, "No space left on device")

    monkeypatch.setattr(keystore.os, "fdopen", lambda *a, **k: Failing(real(*a, **k)))
    with pytest.raises(OSError):
        keystore.create(path, KEY, "pw")
    assert not path.exists()
    monkeypatch.undo()
    assert keystore.create(path, KEY, "pw") == ADDRESS
    prompts = typed(monkeypatch)
    with pytest.raises(FileNotFoundError, match="folder of .* does not exist"):
        keystore.create(tmp_path / "no-such-folder" / "main.json")
    assert not prompts


def test_a_file_made_between_the_look_and_the_write_is_not_replaced(tmp_path, monkeypatch):
    """The file is opened so that it must be new, whatever a look a moment earlier said."""
    path = tmp_path / "main.json"
    path.write_text("somebody else's")
    monkeypatch.setattr(keystore.os.path, "lexists", lambda _path: False)
    with pytest.raises(FileExistsError):
        keystore.create(path, KEY, "pw")
    assert path.read_text() == "somebody else's"


def test_the_key_is_stretched_with_scrypt_whatever_the_environment_says(tmp_path, monkeypatch):
    """eth_account lets a variable (``ETH_ACCOUNT_KDF``, read when it is imported) pick a
    weaker stretching; the file promises scrypt."""
    monkeypatch.setattr(keystore.Account, "_default_kdf", "pbkdf2")
    keystore.create(tmp_path / "main.json", KEY, "pw")
    assert json.loads((tmp_path / "main.json").read_text())["crypto"]["kdf"] == "scrypt"


def test_a_changed_file_does_not_unlock_as_some_other_wallet(tmp_path):
    """The file's own address must be the unlocked key's; a shortened derived key, which would
    let any password open a wallet of chance, is refused; a file too large to be a keystore is
    not read. A file without an address, or an older one spelling ``Crypto``, still opens."""
    path = tmp_path / "main.json"
    keystore.create(path, KEY, "pw")
    stored = json.loads(path.read_text())

    def loaded(changed):
        other = tmp_path / "changed.json"
        other.write_text(json.dumps(changed))
        return keystore.load(other, "pw").address

    assert loaded(stored) == ADDRESS
    assert loaded({k: v for k, v in stored.items() if k != "address"}) == ADDRESS
    assert loaded({**stored, "address": ADDRESS}) == ADDRESS  # with 0x and capitals
    legacy = {("Crypto" if k == "crypto" else k): v for k, v in stored.items()}
    assert loaded(legacy) == ADDRESS
    for changed in ({**stored, "address": "00" * 20}, {**stored, "address": 5},
                    {("Address" if k == "address" else k): "00" * 20 if k == "address" else v
                     for k, v in stored.items()}):
        with pytest.raises(ValueError, match="wrong password, or not a keystore file"):
            loaded(changed)
    short = json.loads(json.dumps(stored))
    short["crypto"]["kdfparams"]["dklen"] = 16
    for changed in (short, {**stored, "version": 4}, {**stored, "version": True},
                    {**stored, "version": "3"}, {**stored, "padding": "x" * 20_000}):
        with pytest.raises(ValueError, match="is not a keystore file"):
            loaded(changed)
    (tmp_path / "deep.json").write_text("[" * 10_000)
    with pytest.raises(ValueError, match="is not a keystore file"):
        keystore.load(tmp_path / "deep.json", "pw")
    (tmp_path / "nested.json").write_text('{"a":' * 800 + "1" + "}" * 800)
    with pytest.raises(ValueError, match="is not a keystore file"):
        keystore.load(tmp_path / "nested.json", "pw")


def test_a_forged_file_opens_with_no_password_at_all(tmp_path):
    """With a derived key of 16 bytes the file's check value no longer depends on the password:
    set to the hash of the ciphertext alone, it fits any password, and each would open a
    different wallet of chance (and let the forger, who also picks how little the password is
    stretched, search for it from the address that wallet then shows). The library reads keys in
    any case, the last one winning, and reads another layout for another version: so the short
    key is hidden behind a decoy in each way there is, and none opens."""
    path = tmp_path / "main.json"
    keystore.create(path, KEY, "pw")
    stored = {k: v for k, v in json.loads(path.read_text()).items() if k != "address"}
    crypto = stored["crypto"]
    weak = json.loads(json.dumps(crypto))
    weak["kdfparams"]["dklen"] = 16
    weak["mac"] = keccak(bytes.fromhex(weak["ciphertext"])).hex()
    plain = {**stored, "crypto": weak}
    assert len(Account.decrypt(plain, "anything")) == 32  # pylint: disable=no-value-for-parameter
    # Version 4 keeps its parameters elsewhere and checks with SHA-256; a decoy ``kdfparams``
    # with 32 sits where version 3 keeps them.
    as_version_4 = {**stored, "version": 4, "crypto": {
        "kdfparams": crypto["kdfparams"],
        "kdf": {"function": weak["kdf"], "params": weak["kdfparams"], "message": ""},
        "cipher": {"function": "aes-128-ctr", "params": weak["cipherparams"],
                   "message": weak["ciphertext"]},
        "checksum": {"function": "sha256", "params": {},
                     "message": hashlib.sha256(bytes.fromhex(weak["ciphertext"])).hexdigest()},
    }}
    forgeries = {
        "plain": json.dumps(plain),
        "two crypto objects": json.dumps({**stored, "Crypto": weak}),
        "two kdfparams": json.dumps({**stored, "crypto": {
            **crypto, "mac": weak["mac"], "KDFPARAMS": weak["kdfparams"]}}),
        "two dklen": json.dumps({**stored, "crypto": {
            **crypto, "mac": weak["mac"], "kdfparams": {**crypto["kdfparams"], "DKLEN": 16}}}),
        "another version's layout": json.dumps(as_version_4),
    }
    for name, text in forgeries.items():
        # Each is a real forgery: the library itself opens it with any password.
        opened = {bytes(Account.decrypt(text, password)) for password in ("anything", "other")}  # pylint: disable=no-value-for-parameter
        assert len(opened) == 2 and all(len(key) == 32 for key in opened), name
        other = tmp_path / "forged.json"
        other.write_text(text)
        for password in ("anything", "pw", "other"):
            with pytest.raises(ValueError, match="is not a keystore file"):
                keystore.load(other, password)


def test_an_interrupt_while_a_key_is_in_use_carries_nothing(tmp_path, monkeypatch):
    """Ctrl-C inside the library, while locking or unlocking: still an interrupt, but a fresh
    one, with none of the library's frames, and no file left."""
    path = tmp_path / "main.json"
    keystore.create(path, KEY, "pw")

    def interrupted(*arguments, **_more):
        raise KeyboardInterrupt(f"stopped holding {arguments!r}")

    monkeypatch.setattr(keystore.Account, "decrypt", interrupted)
    with pytest.raises(KeyboardInterrupt) as caught:
        keystore.load(path, "pw-SECRET")
    assert caught.value.args == () and caught.value.__context__ is None
    assert "SECRET" not in _locals_along(caught)
    monkeypatch.setattr(keystore.Account, "encrypt", interrupted)
    new = tmp_path / "new.json"
    with pytest.raises(KeyboardInterrupt) as caught:
        keystore.create(new, KEY, "pw-SECRET")
    assert caught.value.args == () and caught.value.__context__ is None
    assert "SECRET" not in _locals_along(caught) and not new.exists()


def test_an_interrupt_at_a_prompt_or_in_the_middle_leaves_nothing_typed_behind(
        tmp_path, monkeypatch):
    """Ctrl-C or a closed input at the second password prompt, and an interrupt while the typed
    key is being read: the frames of what comes out hold neither password nor key, and no file
    is written. An interrupt in the middle of writing leaves no half file."""
    path = tmp_path / "main.json"
    def prompts_then(ending):
        answers = [KEY, "typed-SECRET"]

        def prompt(_text):
            if answers:
                return answers.pop(0)
            raise ending

        return prompt

    for ending, raised in ((KeyboardInterrupt, KeyboardInterrupt), (EOFError, RuntimeError)):
        monkeypatch.setattr(getpass, "getpass", prompts_then(ending))
        with pytest.raises(raised) as caught:
            keystore.create(path)
        assert "SECRET" not in _locals_along(caught) and KEY[2:] not in _locals_along(caught)
        assert not path.exists()

    def interrupted(_key):
        raise KeyboardInterrupt

    typed(monkeypatch, KEY)
    monkeypatch.setattr(keystore, "LocalKeySigner", interrupted)
    with pytest.raises(KeyboardInterrupt) as caught:
        keystore.create(path)
    assert KEY[2:] not in _locals_along(caught) and not path.exists()
    monkeypatch.undo()

    def stopped(*_arguments, **_more):
        raise KeyboardInterrupt

    real = keystore.os.fdopen

    class Stopping:  # pylint: disable=too-few-public-methods
        """A file whose write is interrupted after some of it is on disk."""

        def __init__(self, file):
            self.file = file

        def __enter__(self):
            self.file.write("half")
            self.file.flush()
            return self

        def __exit__(self, *_error):
            self.file.close()

        write = stopped

    monkeypatch.setattr(keystore.os, "fdopen", lambda *a, **k: Stopping(real(*a, **k)))
    with pytest.raises(KeyboardInterrupt):
        keystore.create(path, KEY, "pw")
    assert not path.exists()


def test_a_notebook_kernel_that_cannot_ask_is_no_terminal_either(tmp_path, monkeypatch):
    """ipykernel raises its own NotImplementedError when it has no way to ask."""
    class StdinNotImplementedError(NotImplementedError):
        """As ``IPython.core.error`` names it."""

    def cannot_ask(_prompt):
        raise StdinNotImplementedError("getpass was called, but this frontend does not support it")

    monkeypatch.setattr(getpass, "getpass", cannot_ask)
    with pytest.raises(RuntimeError, match="needs a terminal that can hide"):
        keystore.create(tmp_path / "main.json")


def test_the_command_runs_as_the_main_module_without_a_warning():
    """``python -m yiedl.v3.keystore``: importing the package must not have imported it first."""
    import subprocess  # pylint: disable=import-outside-toplevel
    import sys  # pylint: disable=import-outside-toplevel

    done = subprocess.run(
        [sys.executable, "-W", "error::RuntimeWarning", "-m", "yiedl.v3.keystore"],
        capture_output=True, text=True, check=False, timeout=60,
    )
    assert done.returncode == 2 and "usage" in done.stderr and "Warning" not in done.stderr
