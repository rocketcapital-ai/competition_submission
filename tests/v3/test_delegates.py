"""The SDK's own folder of delegate keys: numbered in order, named if the participant wants, picked
with ``delegate=`` or ``--delegate``, each with its own note of its owner. No path, no variable."""
# pylint: disable=redefined-outer-name
import os
import stat

import pytest
from eth_account import Account
from test_keystore import typed  # pylint: disable=import-error

from yiedl.v3 import LocalKeySigner, YiedlAPI, keystore, link
from yiedl.v3.pin import PinNote

# anvil's public test accounts 10 and 11: never real wallets
KEY = "0xf214f2b2cd398c806f84e317254e0f0b801d0643303237d97a22a48e01628897"
ADDRESS = "0xBcd4042DE499D14e55001CcbB24a551F3b954096"
OTHER_KEY = "0x701b615bbdfb9de65240bc28bd21bbc0d996645a3dd57e7b12bc2bdf6f192c82"
OTHER_ADDRESS = "0x71bE63f3384f5fb98995898A86B02Fb2426c5788"
COMPETITION = "0x" + "33" * 20
RPC = "http://127.0.0.1:1"
REGISTRY_A, REGISTRY_B = "0x" + "a4" * 20, "0x" + "a5" * 20
OWNER_A, OWNER_B = "0x" + "c1" * 20, "0x" + "c2" * 20


@pytest.fixture(autouse=True)
def nothing_set(monkeypatch):
    """No key in the environment, and a quick lock: the files are the same kind, made faster."""
    for name in ("YIEDL_PRIVATE_KEY", "YIEDL_KEYSTORE", "YIEDL_COMPETITION_ADDRESS"):
        monkeypatch.delenv(name, raising=False)
    real = Account.encrypt
    monkeypatch.setattr(keystore.Account, "encrypt",
                        lambda key, password, **_more: real(key, password, kdf="scrypt",
                                                            iterations=2**4))


def _files() -> list:
    try:
        return sorted(os.listdir(keystore.folder()))
    except FileNotFoundError:
        return []


def test_keys_are_numbered_in_order_in_a_folder_for_their_owner_only(private_home, monkeypatch,
                                                                       capsys):
    """``new`` and ``new NAME`` make the next number, in ``~/.yiedl/delegates``, readable by
    its owner only; each prints its number, name and address, never the key; ``list`` lists
    them."""
    assert keystore.folder() == str(private_home / ".yiedl" / "delegates")
    assert keystore.main(["list"]) == 0
    assert "no delegate key yet: make one with python -m yiedl.v3.keystore new" in \
        capsys.readouterr().out
    typed(monkeypatch, "pw", "pw", "pw2", "pw2")
    assert keystore.main(["new"]) == 0
    first = keystore.delegates()[0]
    out = capsys.readouterr().out
    assert f"delegate 1: {first.address}" in out and "link make," in out  # 1: no --delegate
    assert keystore.main(["new", "alice"]) == 0
    second = keystore.delegates()[1]
    out = capsys.readouterr().out
    assert f"delegate 2 (alice): {second.address}" in out and "link make --delegate alice" in out
    assert (first.number, first.name, second.number, second.name) == (1, None, 2, "alice")
    assert _files() == ["1.json", "2.json"]
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(keystore.folder()).st_mode) == 0o700
        assert stat.S_IMODE(os.stat(second.path).st_mode) == 0o600
    assert keystore.load(1, "pw").address == first.address
    assert keystore.load("alice", "pw2").address == second.address
    assert keystore.main(["list"]) == 0
    out = capsys.readouterr().out
    assert first.address in out and "alice" in out and second.address in out


def test_a_name_taken_in_any_case_is_refused_before_anything_is_asked_or_written(monkeypatch,
                                                                                 capsys):
    """A name another key has, in any case, is refused, and no password is asked."""
    keystore.create_delegate("alice", KEY, "pw")
    prompts = typed(monkeypatch)
    for name in ("alice", "ALICE", "Alice"):
        assert keystore.main(["new", name]) == 1
        assert "the name" in capsys.readouterr().err
        with pytest.raises(ValueError, match="is taken by delegate 1"):
            keystore.create_delegate(name, OTHER_KEY, "pw")
    assert not prompts and _files() == ["1.json"]


@pytest.mark.parametrize("name", ["1", "007", "-x", "_x", "a.b", "a b", "x" * 33, "é", "a\n",
                                  ""])
def test_a_bad_name_is_refused_and_nothing_is_written(name, monkeypatch, capsys):
    """Letters, digits, dash and underscore, 1 to 32, starting with a letter or digit, and never
    a bare number. (On the command line, one with a ``/`` or ending in ``.json`` is a path:
    ``new PATH``, as before.)"""
    prompts = typed(monkeypatch)
    with pytest.raises(ValueError, match="not a delegate's name"):
        keystore.new_delegate(name, "pw")
    assert keystore.main(["new", name]) == 1
    assert "not a delegate's name" in capsys.readouterr().err
    assert not prompts and not _files() and (not name or not os.path.lexists(name))


def test_numbers_and_names_are_told_apart_by_their_shape():
    """``1_0`` is a name, not the number 10 that Python's ``int`` would read; a number is never a
    name; a path is never looked up in the folder."""
    keystore.create_delegate("1_0", KEY, "pw")
    keystore.create_delegate(None, OTHER_KEY, "pw")
    assert keystore.find("1_0").number == 1 and keystore.find("2").address == OTHER_ADDRESS
    with pytest.raises(FileNotFoundError, match="there is no delegate 10; the keys are: "
                                                "delegate 1 \\(1_0\\), delegate 2"):
        keystore.find(10)
    for which in ("~/x.json", "./alice", "0", 0, True, -1, 1.0):
        with pytest.raises(ValueError, match="not a delegate's number or name"):
            keystore.find(which)


def test_without_any_key_the_errors_say_to_make_one(capsys):
    """No key at all: ``YiedlAPI()`` still reads, and whatever needs the key, or a delegate
    asked for, says to run ``python -m yiedl.v3.keystore new``."""
    api = YiedlAPI(RPC, COMPETITION)
    assert api.sender is None
    for needs_key in (api.pin_note, api.status):
        with pytest.raises(RuntimeError, match="python -m yiedl.v3.keystore new"):
            needs_key()
    with pytest.raises(FileNotFoundError, match="no delegate key yet: make one with python -m "
                                                "yiedl.v3.keystore new"):
        YiedlAPI(RPC, COMPETITION, delegate=1)
    assert link.main(["status"]) == 1
    assert "make one with python -m yiedl.v3.keystore new" in capsys.readouterr().err
    assert _files() == []


def test_delegate_1_is_the_default_and_delegate_picks_another(monkeypatch):
    """``YiedlAPI()`` unlocks delegate 1, once; ``delegate=`` takes a number or a name; one that
    is not there is refused with the list; ``signer`` and ``delegate`` together are refused."""
    keystore.create_delegate(None, KEY, "pw")
    keystore.create_delegate("alice", OTHER_KEY, "pw2")
    prompts = typed(monkeypatch, "pw", "pw2", "pw2")
    api = YiedlAPI(RPC, COMPETITION)
    assert api.sender == ADDRESS and prompts == ["Password for delegate 1 (hidden): "]
    assert api.for_subaccount(2).sender == ADDRESS and len(prompts) == 1  # no second prompt
    assert YiedlAPI(RPC, COMPETITION, delegate="ALICE").sender == OTHER_ADDRESS
    assert YiedlAPI(RPC, COMPETITION, delegate=2).sender == OTHER_ADDRESS
    assert prompts[1:] == ["Password for delegate 2 (alice) (hidden): "] * 2
    with pytest.raises(FileNotFoundError, match="there is no delegate bob; the keys are: "
                                                "delegate 1, delegate 2 \\(alice\\)"):
        YiedlAPI(RPC, COMPETITION, delegate="bob")
    with pytest.raises(ValueError, match="not a delegate's number or name"):
        YiedlAPI(RPC, COMPETITION, delegate="~/yiedl-delegate.json")  # a path is not a delegate
    with pytest.raises(ValueError, match="a signer or a delegate, not both"):
        YiedlAPI(RPC, COMPETITION, signer=LocalKeySigner(KEY), delegate=1)
    assert len(prompts) == 3


def test_a_signer_or_a_variable_wins_over_the_default_and_a_delegate_asked_for_wins_over_both(
        tmp_path, monkeypatch):
    """The routes of tests and servers keep working: a signer first, with no prompt; then a
    delegate asked for; then ``YIEDL_PRIVATE_KEY`` or ``YIEDL_KEYSTORE``; then delegate 1."""
    keystore.create_delegate(None, KEY, "pw")
    prompts = typed(monkeypatch, "file-pw", "pw")
    given = LocalKeySigner("0x" + "11" * 32)
    assert YiedlAPI(RPC, COMPETITION, signer=given).sender == given.address
    monkeypatch.setenv("YIEDL_PRIVATE_KEY", OTHER_KEY)
    assert YiedlAPI(RPC, COMPETITION).sender == OTHER_ADDRESS
    monkeypatch.delenv("YIEDL_PRIVATE_KEY")
    elsewhere = tmp_path / "elsewhere.json"
    keystore.create(elsewhere, OTHER_KEY, "file-pw")
    monkeypatch.setenv("YIEDL_KEYSTORE", str(elsewhere))
    api = YiedlAPI(RPC, COMPETITION)
    assert api.sender == OTHER_ADDRESS and api.pin_note().path == f"{elsewhere}.owner.json"
    assert YiedlAPI(RPC, COMPETITION, delegate=1).sender == ADDRESS
    assert prompts == [f"Password for {elsewhere} (hidden): ",
                       "Password for delegate 1 (hidden): "]
    assert keystore.load(elsewhere, "file-pw").address == OTHER_ADDRESS  # load(path) still works


def test_two_delegates_for_two_owners_keep_separate_notes(monkeypatch):
    """Each key's note is beside its own file: one delegate's owner is never another's."""
    keystore.create_delegate("updown-bot", KEY, "pw")
    keystore.create_delegate("other-team", OTHER_KEY, "pw")
    typed(monkeypatch, "pw", "pw", "pw", "pw")
    first = YiedlAPI(RPC, COMPETITION, delegate="updown-bot")
    second = YiedlAPI(RPC, COMPETITION, delegate="other-team")
    assert first.pin_note().path == os.path.join(keystore.folder(), "1.json.owner.json")
    assert second.pin_note().path == os.path.join(keystore.folder(), "2.json.owner.json")
    first.pin_note().check(999, REGISTRY_A, 7, OWNER_A)
    second.pin_note().check(999, REGISTRY_A, 9, OWNER_B)
    again_first = YiedlAPI(RPC, COMPETITION, delegate=1).pin_note()
    again_second = YiedlAPI(RPC, COMPETITION, delegate=2).pin_note()
    assert again_first.pinned(999, REGISTRY_A)[0] == 7
    assert again_second.pinned(999, REGISTRY_A)[0] == 9
    assert again_first.pinned(999, REGISTRY_B) is None
    assert keystore.delegates()[0].name == "updown-bot"
    assert _files() == ["1.json", "1.json.owner.json", "2.json", "2.json.owner.json"]


def test_a_number_is_never_given_again_while_a_file_of_it_is_left(monkeypatch):
    """A key deleted by hand with its note left behind: the next key is not given its number,
    and so never inherits another key's owner."""
    keystore.create_delegate(None, KEY, "pw")
    PinNote(os.path.join(keystore.folder(), "1.json.owner.json"), ADDRESS).check(
        999, REGISTRY_A, 7, OWNER_A)
    os.unlink(os.path.join(keystore.folder(), "1.json"))
    typed(monkeypatch)
    assert keystore.create_delegate(None, OTHER_KEY, "pw").number == 2
    assert [key.number for key in keystore.delegates()] == [2]
    with pytest.raises(ValueError, match="is delegate 2 already"):
        keystore.create_delegate("again", OTHER_KEY, "pw")


def test_a_key_file_made_before_is_imported_with_its_note(tmp_path, monkeypatch, capsys):
    """``import PATH [NAME]`` unlocks the file once, keeps it as the next number with its note,
    and leaves both where they were; the same key twice, a wrong password or a note of another
    key brings in nothing."""
    old = tmp_path / "yiedl-delegate.json"
    keystore.create(old, KEY, "old-pw")
    PinNote(f"{old}.owner.json", ADDRESS).check(999, REGISTRY_A, 7, OWNER_A)
    typed(monkeypatch, "wrong")
    assert keystore.main(["import", str(old), "main"]) == 1
    assert "not imported: wrong password" in capsys.readouterr().err and _files() == []
    typed(monkeypatch, "old-pw")
    assert keystore.main(["import", str(old), "main"]) == 0
    out = capsys.readouterr().out
    assert f"delegate 1 (main): {ADDRESS}" in out and "note of this key's owner came" in out
    assert os.path.exists(old) and os.path.exists(f"{old}.owner.json")
    assert _files() == ["1.json", "1.json.owner.json"]
    prompts = typed(monkeypatch, "old-pw")
    api = YiedlAPI(RPC, COMPETITION, delegate="main")
    assert api.sender == ADDRESS and api.pin_note().pinned(999, REGISTRY_A)[0] == 7
    assert prompts == ["Password for delegate 1 (main) (hidden): "]  # the same password
    typed(monkeypatch, "old-pw")
    with pytest.raises(ValueError, match="is delegate 1 \\(main\\) already"):
        keystore.import_delegate(old)
    with pytest.raises(ValueError, match="is in the SDK's folder already"):
        keystore.import_delegate(os.path.join(keystore.folder(), "1.json"), password="old-pw")
    foreign = tmp_path / "foreign.json"
    keystore.create(foreign, OTHER_KEY, "pw")
    PinNote(f"{foreign}.owner.json", ADDRESS).check(999, REGISTRY_A, 7, OWNER_A)  # not its key
    with pytest.raises(RuntimeError, match="belongs to another key"):
        keystore.import_delegate(foreign, password="pw")
    assert _files() == ["1.json", "1.json.owner.json"]


def test_an_import_without_a_note_and_without_a_name(tmp_path, monkeypatch, capsys):
    """A file with no note beside it comes in alone, as the next number."""
    keystore.create_delegate(None, OTHER_KEY, "pw")
    old = tmp_path / "plain.json"
    keystore.create(old, KEY, "pw")
    typed(monkeypatch, "pw")
    assert keystore.main(["import", str(old)]) == 0
    out = capsys.readouterr().out
    assert f"delegate 2: {ADDRESS}" in out and "came with it" not in out
    assert "link make --delegate 2" in out
    assert _files() == ["1.json", "2.json"]


@pytest.mark.filterwarnings("ignore:YIEDL_COMPETITION_ADDRESS is set")
def test_the_link_command_takes_a_delegate(monkeypatch, capsys):
    """``--delegate NAME_OR_NUMBER`` picks the key every link command uses; one not there stops
    with the list, before anything is read or sent."""
    keystore.create_delegate(None, KEY, "pw")
    keystore.create_delegate("alice", OTHER_KEY, "pw2")
    typed(monkeypatch, "pw2", "pw")
    monkeypatch.setenv("YIEDL_COMPETITION_ADDRESS", COMPETITION)
    assert [api.sender for api in link._apis(None, "alice")] == [OTHER_ADDRESS]  # pylint: disable=protected-access
    assert [api.sender for api in link._apis(None)] == [ADDRESS]  # pylint: disable=protected-access
    assert link.main(["status", "--delegate", "bob"]) == 1
    assert "there is no delegate bob; the keys are: delegate 1, delegate 2 (alice)" in \
        capsys.readouterr().err


# ── Saved passwords: beside the key, for a script that runs with nobody there to type ────────

def _saved(number) -> str:
    """Where delegate ``number``'s password is saved: beside its key."""
    return os.path.join(keystore.folder(), f"{number}.password")


def _never_asked(monkeypatch):
    monkeypatch.setattr("getpass.getpass", lambda _prompt: pytest.fail("asked"))


def test_save_password_keeps_a_checked_password_beside_the_key(tmp_path, monkeypatch, capsys):
    """Asked for hidden, checked against the key, written beside it (``1.password``) readable by
    its owner only; nothing goes into the current folder. ``list`` shows it; the key then
    unlocks with it from any folder. Quotes, a dollar sign and other letters come back exactly."""
    password = "it's a p$ss \"x\" é"
    keystore.create_delegate("my-model", KEY, password)
    monkeypatch.chdir(tmp_path)
    prompts = typed(monkeypatch, password)
    assert keystore.main(["save-password", "my-model"]) == 0
    out = capsys.readouterr().out
    assert prompts == ["Password for delegate 1 (my-model) (hidden): "]
    assert f"Its password is saved in {_saved(1)}, readable by you only" in out
    assert 'YiedlAPI(delegate="my-model") now unlocks the key from any folder' in out
    assert "Anyone who can read that folder can use the key" in out and password not in out
    with open(_saved(1), encoding="utf-8") as file:
        assert file.read() == password
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(_saved(1)).st_mode) == 0o600
    assert not list(tmp_path.iterdir())
    assert keystore.saved_password_path("my-model") == _saved(1)
    assert keystore.main(["list"]) == 0
    assert "my-model" in capsys.readouterr().out.split("password saved")[0]
    _never_asked(monkeypatch)
    monkeypatch.chdir("/")
    assert keystore.load_delegate("my-model").address == ADDRESS


def test_save_password_writes_nothing_for_a_wrong_password_or_over_a_saved_one(monkeypatch,
                                                                                 capsys):
    """A password that does not unlock the key, a password saved already, no such key: refused,
    nothing written or replaced; forget-password clears the way. Delegate 1 is the default."""
    keystore.create_delegate(None, KEY, "pw")
    typed(monkeypatch, "wrong")
    assert keystore.main(["save-password"]) == 1
    assert "not saved: wrong password" in capsys.readouterr().err
    assert not os.path.exists(_saved(1))
    assert keystore.main(["save-password", "bob"]) == 1
    assert "there is no delegate bob" in capsys.readouterr().err
    typed(monkeypatch, "pw")
    assert keystore.main(["save-password"]) == 0
    _never_asked(monkeypatch)
    assert keystore.main(["save-password", "1"]) == 1  # refused before anything is asked
    assert ("the password of delegate 1 is saved already, in " in capsys.readouterr().err)
    with open(_saved(1), encoding="utf-8") as file:
        assert file.read() == "pw"
    assert keystore.main(["forget-password", "1"]) == 0
    assert f"Forgot the saved password of delegate 1 ({_saved(1)})" in capsys.readouterr().out
    assert not os.path.exists(_saved(1)) and os.path.exists(keystore.find(1).path)
    assert keystore.main(["forget-password"]) == 0
    assert "delegate 1 has no saved password." in capsys.readouterr().out
    assert keystore.main(["save-password", "1", "2"]) == 2  # one key at most


def test_new_with_save_password_makes_the_key_and_keeps_its_password(tmp_path, monkeypatch,
                                                                     capsys):
    """``new NAME --save-password``: the key, as ``new`` makes it, and the password just typed
    twice kept beside it; nothing in the current folder."""
    monkeypatch.chdir(tmp_path)
    typed(monkeypatch, "pw ' $x", "pw ' $x")
    assert keystore.main(["new", "my-model", "--save-password"]) == 0
    out = capsys.readouterr().out
    key = keystore.delegates()[0]
    assert f"delegate 1 (my-model): {key.address}" in out and "link make," in out
    assert f"Its password is saved in {_saved(1)}" in out and "$x" not in out
    with open(_saved(1), encoding="utf-8") as file:
        assert file.read() == "pw ' $x"
    assert not list(tmp_path.iterdir())
    assert sorted(os.listdir(keystore.folder())) == ["1.json", "1.password"]
    _never_asked(monkeypatch)
    assert keystore.load_delegate("my-model").address == key.address


def test_new_with_save_password_makes_neither_when_the_passwords_or_name_are_wrong(monkeypatch,
                                                                                   capsys):
    """Two passwords that differ make no key and no file; a name taken stops it before anything
    is asked. The flag goes only with ``new``."""
    typed(monkeypatch, "a", "b")
    assert keystore.main(["new", "--save-password"]) == 1
    assert "the two passwords differ" in capsys.readouterr().err
    assert _files() == []
    keystore.create_delegate("alice", KEY, "pw")
    _never_asked(monkeypatch)
    assert keystore.main(["new", "ALICE", "--save-password"]) == 1
    assert "the name ALICE is taken" in capsys.readouterr().err
    assert _files() == ["1.json"]
    for wrong in (["create", "--save-password"], ["new", "a", "b", "--save-password"],
                  ["new", "~/k.json", "--save-password"], ["list", "--save-password"]):
        assert keystore.main(wrong) == 2, wrong


def test_a_key_made_whose_password_could_not_be_saved_is_said_to_be_made(monkeypatch, capsys):
    """A password file that appears beside the new key before it is written: the key was made,
    and the command says so, with its address and how to save the password; the file found
    there is not replaced. Exit 1."""
    real = keystore.new_delegate

    def made_and_raced(name, password):
        made = real(name, password)
        with open(_saved(made.number), "w", encoding="utf-8") as file:
            file.write("someone else's")
        return made

    monkeypatch.setattr(keystore, "new_delegate", made_and_raced)
    typed(monkeypatch, "pw", "pw")
    assert keystore.main(["new", "my-model", "--save-password"]) == 1
    captured = capsys.readouterr()
    key = keystore.delegates()[0]
    assert f"delegate 1 (my-model): {key.address}" in captured.out
    assert "not created" not in captured.err
    assert ("delegate 1 (my-model) was made, but its password was not saved: " in captured.err
            and "is saved already" in captured.err
            and "Save it with python -m yiedl.v3.keystore save-password my-model" in captured.err)
    with open(_saved(1), encoding="utf-8") as file:
        assert file.read() == "someone else's"
    assert keystore.load("my-model", "pw").address == key.address


def test_a_number_is_not_given_again_while_its_saved_password_is_left(monkeypatch):
    """A saved password left without its key (the key file deleted by hand) keeps its number
    taken: a new key never picks up another key's password."""
    keystore.create_delegate(None, KEY, "pw")
    with open(_saved(2), "w", encoding="utf-8") as file:
        file.write("stray")
    assert keystore.create_delegate(None, OTHER_KEY, "pw2").number == 3


# ── YiedlAPI uses the saved password by itself ───────────────────────────────────────────────

def test_the_saved_password_unlocks_the_key_from_any_folder_and_says_so(tmp_path, monkeypatch,
                                                                        capsys):
    """``delegate=`` or the default delegate 1, with a saved password: unlocked with it, nothing
    asked, one line on stderr naming the file, whatever the current folder."""
    from yiedl.v3.api import find_signer  # pylint: disable=import-outside-toplevel
    keystore.create_delegate("my-model", KEY, "pw ' $x")
    with open(_saved(1), "w", encoding="utf-8") as file:
        file.write("pw ' $x")
    monkeypatch.chdir(tmp_path)
    _never_asked(monkeypatch)
    assert find_signer(delegate="my-model").address == ADDRESS
    assert capsys.readouterr().err == \
        f"delegate 1 (my-model) unlocked with the password saved in {_saved(1)}\n"
    assert find_signer().address == ADDRESS  # delegate 1 by default
    assert YiedlAPI(RPC, COMPETITION, delegate=1).sender == ADDRESS
    monkeypatch.chdir("/")
    assert find_signer(delegate=1).address == ADDRESS


def test_without_a_saved_password_it_is_asked_as_before(monkeypatch, capsys):
    """No saved password: asked for, hidden."""
    from yiedl.v3.api import find_signer  # pylint: disable=import-outside-toplevel
    keystore.create_delegate("my-model", KEY, "pw")
    prompts = typed(monkeypatch, "pw")
    assert find_signer(delegate="my-model").address == ADDRESS
    assert prompts == ["Password for delegate 1 (my-model) (hidden): "]
    assert "saved" not in capsys.readouterr().err


@pytest.mark.parametrize("content, said", [
    ("wrong", "holds a password that does not unlock delegate 1 (my-model); nothing was asked"),
    ("", "holds a password that does not unlock"),
    (b"\xff\xfe", "cannot be read (UnicodeDecodeError); nothing was asked"),
    (None, "cannot be read (IsADirectoryError); nothing was asked"),
])
def test_a_saved_password_that_does_not_work_stops_instead_of_asking(monkeypatch, content, said):
    """A wrong password, an empty file, one that is not text or not a file: an error naming the
    file and how to forget it, never a prompt, so a run with nobody there stops instead of
    waiting."""
    from yiedl.v3.api import find_signer  # pylint: disable=import-outside-toplevel
    keystore.create_delegate("my-model", KEY, "pw")
    if content is None:
        os.mkdir(_saved(1))
    else:
        with open(_saved(1), "wb") as file:
            file.write(content if isinstance(content, bytes) else content.encode())
    _never_asked(monkeypatch)
    with pytest.raises(ValueError) as caught:
        find_signer(delegate="my-model")
    assert str(caught.value).startswith(f"{_saved(1)} ") and said in str(caught.value)
    assert "python -m yiedl.v3.keystore forget-password my-model" in str(caught.value)


def test_a_signer_or_the_keystore_variable_ignores_the_saved_password(tmp_path, monkeypatch):
    """``signer=`` always wins, and ``YIEDL_KEYSTORE`` asks for its password as before; an
    explicit ``keystore.load(..., password=...)`` is untouched."""
    from yiedl.v3.api import find_signer  # pylint: disable=import-outside-toplevel
    keystore.create_delegate("my-model", KEY, "pw")
    elsewhere = tmp_path / "key.json"
    keystore.create(elsewhere, OTHER_KEY, "other")
    with open(_saved(1), "w", encoding="utf-8") as file:
        file.write("wrong")
    _never_asked(monkeypatch)
    given = LocalKeySigner(OTHER_KEY)
    assert find_signer(signer=given) is given
    assert keystore.load("my-model", password="pw").address == ADDRESS
    monkeypatch.setenv("YIEDL_KEYSTORE", str(elsewhere))
    typed(monkeypatch, "other")
    assert find_signer().address == OTHER_ADDRESS


@pytest.mark.parametrize("written, password", [
    ("pw\n", "pw"),            # echo, or an editor
    ("pw\r\n", "pw"),          # an editor on Windows
    ("pw \n", "pw "),          # only the line break goes: a trailing space is the password's
    ("pw ", "pw "),
    ("pw\n\n", None),          # one line break only: the rest is the file's, and wrong
    ("pw\r", None),            # a lone carriage return is not a line end here
])
def test_one_line_break_at_the_end_of_a_saved_password_is_not_part_of_it(monkeypatch, capsys,
                                                                         written, password):
    """A file written by hand or with echo ends in a line break, which a password typed at the
    hidden prompt never does: one "\\n" or "\\r\\n" at the end is dropped, nothing else."""
    from yiedl.v3.api import find_signer  # pylint: disable=import-outside-toplevel
    keystore.create_delegate("my-model", KEY, password or "pw")
    with open(_saved(1), "wb") as file:
        file.write(written.encode())
    _never_asked(monkeypatch)
    if password is None:
        with pytest.raises(ValueError, match="holds a password that does not unlock"):
            find_signer(delegate="my-model")
    else:
        assert find_signer(delegate="my-model").address == ADDRESS
        assert "unlocked with the password saved in" in capsys.readouterr().err


def test_several_keys_keep_their_passwords_side_by_side(tmp_path, monkeypatch, capsys):
    """Each key's password sits beside it: each unlocks only its own key, from any folder, and a
    key with no saved password is asked for."""
    from yiedl.v3.api import find_signer  # pylint: disable=import-outside-toplevel
    monkeypatch.chdir(tmp_path)
    typed(monkeypatch, "pw-a", "pw-a")
    assert keystore.main(["new", "my-model", "--save-password"]) == 0
    typed(monkeypatch, "pw-b", "pw-b")
    assert keystore.main(["new", "my-delegate", "--save-password"]) == 0
    typed(monkeypatch, "pw-c", "pw-c")
    assert keystore.main(["new"]) == 0  # no saved password
    capsys.readouterr()
    assert sorted(os.listdir(keystore.folder())) == [
        "1.json", "1.password", "2.json", "2.password", "3.json"]
    assert not list(tmp_path.iterdir())
    first, second, third = keystore.delegates()
    _never_asked(monkeypatch)
    assert find_signer(delegate="my-model").address == first.address
    assert find_signer(delegate="my-delegate").address == second.address
    assert "delegate 2 (my-delegate) unlocked with the password saved in " \
        f"{_saved(2)}" in capsys.readouterr().err
    prompts = typed(monkeypatch, "pw-c")
    assert find_signer(delegate=3).address == third.address
    assert prompts == ["Password for delegate 3 (hidden): "]
    assert keystore.main(["list"]) == 0
    listed = capsys.readouterr().out.splitlines()
    assert [line.endswith("password saved") for line in listed[1:]] == [True, True, False]


# ── export: the private key, for a wallet of one's own ───────────────────────────────────────

def test_export_always_asks_for_the_password_and_prints_the_key(monkeypatch, capsys):
    """The key is printed only after its password is typed, hidden, at the terminal: a saved
    password file beside it is never used. A warning naming the key comes first."""
    keystore.create_delegate("my-model", KEY, "pw")
    with open(_saved(1), "w", encoding="utf-8") as file:
        file.write("pw")
    prompts = typed(monkeypatch, "pw")
    assert keystore.main(["export", "my-model"]) == 0
    output = capsys.readouterr()
    assert prompts == ["Password for delegate 1 (my-model) (hidden): "]
    assert output.out == KEY + "\n"
    assert f"This prints the private key of delegate 1 (my-model) ({ADDRESS})" in output.err
    assert KEY[2:] not in output.err
    typed(monkeypatch, "pw")
    assert keystore.main(["export"]) == 0  # delegate 1 by default
    assert capsys.readouterr().out == KEY + "\n"


def test_export_prints_nothing_without_the_right_password_or_a_terminal(monkeypatch, capsys):
    """A wrong password, no terminal to type it at, or no such key: refused, and the key is in
    neither output. There is no function for code to export with."""
    keystore.create_delegate("my-model", KEY, "pw")
    typed(monkeypatch, "wrong")
    assert keystore.main(["export", "my-model"]) == 1
    assert "not exported: wrong password" in capsys.readouterr().err

    def no_terminal(_prompt):
        raise EOFError

    monkeypatch.setattr("getpass.getpass", no_terminal)
    assert keystore.main(["export", "my-model"]) == 1
    assert "not exported: this needs a terminal that can hide what is typed" in \
        capsys.readouterr().err
    assert keystore.main(["export", "bob"]) == 1
    assert keystore.main(["export", "my-model", "pw"]) == 2  # no password argument
    output = capsys.readouterr()
    assert KEY[2:] not in (output.out + output.err).lower()
    assert not any("export" in name for name in dir(keystore) if not name.startswith("_"))
