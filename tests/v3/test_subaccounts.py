"""Submitting through a subaccount, against a scripted chain: the owner found from the key alone,
the owner recorded and held, which subaccount is used, what is checked on chain before anything
is signed, and exactly what the delegate signs."""
# pylint: disable=protected-access
import json
from decimal import Decimal
from pathlib import Path

import pytest
from eth_abi import decode, encode
from eth_utils import keccak
from web3 import Web3

from scripted import (  # pylint: disable=import-error,unused-import
    COMPETITION, DELEGATE, DELEGATE_KEY, ENGINE, FOREIGN_SUB, ORACLE, OTHER_COMPETITION,
    OTHER_OWNER, OTHER_OWNERS_SUB, OTHER_REGISTRY, OWNER, REGISTRY, ROUND, STRANGER, STRANGER_KEY,
    SUB1, SUB2, SYMBOLS, TOKEN, WALLET, ZERO, _address, decoded, rpc_fixture, upgrade_state,
)
from yiedl.v3 import (
    LocalKeySigner, NotLinked, OwnerChanged, SigningRefused, SubaccountRefused, YiedlAPI, client,
    deployments, keystore, payload, submission_hash,
)
from yiedl.v3.pin import NOTE_SUFFIX

PREDICTION = {"BTC": 0.1, "ETH": -0.2}


def _api(key=DELEGATE_KEY, **more) -> YiedlAPI:
    more.setdefault("registry_address", REGISTRY)
    competition = more.pop("competition", COMPETITION)
    return YiedlAPI("http://127.0.0.1:1", competition, signer=LocalKeySigner(key),
                    token_decimals=6, **more)


def _submit(api, **more):
    return api.upload_predictions(predictions=PREDICTION, round_num=ROUND, stake="2.5", **more)


def _signing_actions(api):
    return (lambda: _submit(api), lambda: api.withdraw_submission(ROUND),
            lambda: _submit(api, dry_run=True))


# ── What the delegate signs ────────────────────────────────────────────────────────────────────

def test_a_submission_goes_to_the_subaccount_with_exactly_the_submit_call(rpc):
    """To the chosen subaccount (from the registry's list), no value, the subaccount's ``submit``
    selector and the arguments asked for, the commitment computed with the subaccount's address
    as the staker, signed by the delegate for chain 999."""
    returned = _submit(_api(subaccount=2))
    assert len(rpc.raw) == 1 and returned == "0x" + keccak(hexstr=rpc.raw[0]).hex()
    kind, chain, sender, to, fields = decoded(rpc.raw[0])
    assert (kind, chain, sender, to, fields["value"]) == (2, 999, DELEGATE, SUB2, 0)
    data = bytes(fields["data"])
    assert data[:4] == keccak(text="submit(uint32,bytes32,bytes,bytes,bytes32,uint256)")[:4]
    round_id, commitment, _key, sealed, request_id, stake = decode(client.SUBMIT[1], data[4:])
    assert (round_id, stake) == (ROUND, 2_500_000)
    values = payload.build(PREDICTION, SYMBOLS)
    assert commitment == submission_hash(SUB2, ROUND, request_id, values)
    assert commitment != submission_hash(DELEGATE, ROUND, request_id, values)
    assert commitment != submission_hash(OWNER, ROUND, request_id, values)
    assert len(sealed) == 18 * 2 + 28  # the two held assets, by position
    # The subaccount's own interface reads it the same way.
    contract = Web3().eth.contract(abi=client.subaccount_abi())
    function, arguments = contract.decode_function_input(data)
    assert function.fn_name == "submit" and arguments["challengeStake"] == 2_500_000


def test_a_withdrawal_and_a_release_are_pinned_too(rpc):
    """A withdrawal goes to the subaccount with ``withdrawSubmission(round)``; a release, which
    anyone may send, to the competition with the subaccount as the one staker."""
    api = _api(subaccount=2)
    api.withdraw_submission(ROUND)
    api.release_stake(ROUND)
    (_, _, s1, to1, f1), (_, _, s2, to2, f2) = (decoded(r) for r in rpc.raw)
    assert (s1, to1, f1["value"], s2, to2, f2["value"]) == (
        DELEGATE, SUB2, 0, DELEGATE, COMPETITION, 0)
    assert bytes(f1["data"]) == keccak(text="withdrawSubmission(uint32)")[:4] + ROUND.to_bytes(
        32, "big")
    release = bytes(f2["data"])
    assert release[:4] == keccak(text="releaseAbortedChallengeStakes(uint32,address[])")[:4]
    assert decode(["uint32", "address[]"], release[4:]) == (ROUND, (SUB2.lower(),))


def test_a_dry_run_shows_the_same_transaction_and_sends_nothing(rpc):
    """The dry run's ``to`` is the checked subaccount and its call data the ``submit`` call."""
    dry = _submit(_api(subaccount=1), dry_run=True)
    assert not rpc.raw
    assert (dry["to"], dry["subaccount"], dry["sender"]) == (SUB1, SUB1, DELEGATE)
    data = bytes.fromhex(dry["calldata"][2:])
    assert data[:4] == keccak(text=client.SUBMIT[0])[:4]
    assert decode(client.SUBMIT[1], data[4:])[1] == dry["sealed"].submission_hash
    assert dry["stake"] == Decimal("2.5")


def test_leaving_the_owner_is_exactly_that_transaction(rpc):
    """``removeSelfAsDelegate()`` to the registry, no value, signed by the key; the key is then
    not linked, and the owner recorded is kept."""
    api = _api()
    api.status()
    sent = api.remove_self_as_delegate()
    kind, chain, sender, to, fields = decoded(rpc.raw[0])
    assert (kind, chain, sender, to, fields["value"]) == (2, 999, DELEGATE, REGISTRY, 0)
    assert bytes(fields["data"]) == keccak(text="removeSelfAsDelegate()")[:4]
    assert sent == "0x" + keccak(hexstr=rpc.raw[0]).hex()
    assert api.status()["linked"] is False
    assert api.pin_note().pinned(999, REGISTRY) == (1, OWNER)


# ── The owner, found from the key alone ────────────────────────────────────────────────────────

def test_owner_and_YIEDL_OWNER_are_gone(rpc, monkeypatch):
    """Nothing names the owner: not an argument, not the environment. A leftover YIEDL_OWNER
    changes nothing."""
    with pytest.raises(TypeError):
        _api(owner=OTHER_OWNER)  # pylint: disable=unexpected-keyword-arg
    monkeypatch.setenv("YIEDL_OWNER", OTHER_OWNER)
    status = _api().status()
    assert (status["owner_number"], status["owner"]) == (1, OWNER)
    assert not hasattr(_api(), "owner")


def test_the_status_finds_the_owner_and_lists_its_subaccounts_at_one_block(rpc, capsys):
    """Linked: the owner's number and wallet from ``ownerOfDelegate``, the open round and the
    owner's subaccounts by its number, all read at one block, never by wallet; a visible line
    names the owner's wallet the first time."""
    status = _api().status()
    assert (status["key"], status["linked"], status["owner_number"], status["owner"],
            status["round"]) == (DELEGATE, True, 1, OWNER, ROUND)
    assert status["subaccounts"] == [
        {"number": 1, "name": "Subaccount 1", "address": SUB1, "free": 10, "locked": 0,
         "submitted": False},
        {"number": 2, "name": "Subaccount 2", "address": SUB2, "free": 20, "locked": 5,
         "submitted": True},
    ]
    assert f"linked to owner 1, wallet {OWNER}" in capsys.readouterr().err
    names = [name for _, name in rpc.calls]
    assert "getSubaccounts" not in names and "delegateOf" not in names
    assert "ownerIdOf" not in names and "subaccountCount" not in names
    assert {"ownerOfDelegate", "getSubaccountsOfOwner", "canSubmit"} <= set(names)
    assert not rpc.raw


def _inside_multicall(rpc):
    """Records the selectors of the calls made inside each multicall."""
    seen = []

    def record(calls, results):
        seen.append({bytes(data[:4]) for _, _, data in calls})
        return results

    rpc.multicall_lie = record
    return seen


def _selector(contract_abi, name):
    entry = next(e for e in contract_abi if e.get("name") == name and e["type"] == "function")
    types = ",".join(client._abi_type(i) for i in entry["inputs"])
    return keccak(text=f"{name}({types})")[:4]


def test_the_status_reads_that_must_agree_come_from_one_multicall(rpc):
    """The node answers every call at its latest block whatever block is named, so naming a
    block would not make reads agree: the owner, its list, ``canSubmit``, the balances, the open
    round and the submissions are all answered by one ``eth_call`` to Multicall3."""
    seen = _inside_multicall(rpc)
    api = _api()
    api.status()
    assert rpc.multicalls == 1 and len(seen) == 1
    registry, competition = client.registry_abi(), client.competition_abi()
    assert {_selector(registry, n) for n in ("ownerOfDelegate", "getSubaccountsOfOwner",
                                             "canSubmit")} | {
        _selector(competition, n) for n in ("getBalances", "getTotalLocked", "getOpenChallenges",
                                            "getSubmissionInfoBatch")} <= seen[0]


def test_only_the_multicalls_answers_are_used(rpc):
    """What the one call says is what the status shows: a subaccount the key may not submit
    for inside that call is left out, even if a read on its own said otherwise."""
    can_submit = _selector(client.registry_abi(), "canSubmit")

    def refuse_sub1(calls, results):
        return [(ok, encode(["bool"], [False]) if bytes(data[:4]) == can_submit
                 and decode(["address", "address"], bytes(data[4:]))[0] == SUB1.lower()
                 else answer) for (_, _, data), (ok, answer) in zip(calls, results)]

    rpc.multicall_lie = refuse_sub1
    assert [s["address"] for s in _api().status()["subaccounts"]] == [SUB2]


def test_a_chain_that_moves_between_the_reads_is_read_again(rpc):
    """The owner's list read one by one and inside the one call differ (a subaccount was
    created in between): read again; a chain that never holds still stops the reads."""
    tries = []

    def moving():
        tries.append(1)
        if len(tries) == 1:
            rpc.owners[OWNER] = [SUB1, SUB2, _address("54")]

    rpc.before_multicall = moving
    status = _api().status()
    assert len(tries) == 2 and len(status["subaccounts"]) == 3
    rpc.before_multicall = lambda: rpc.owners.__setitem__(
        OWNER, rpc.owners[OWNER] + [_address(f"{55 + len(rpc.owners[OWNER]):02x}")])
    with pytest.raises(RuntimeError, match="the chain changed every time"):
        _api().status()
    with pytest.raises(RuntimeError, match="the chain changed every time"):
        _submit(_api(subaccount=1))
    assert not rpc.raw


def test_not_linked_says_how_and_is_cheap(rpc, capsys):
    """Not linked: the key's address and what to do, and only the owner is read."""
    rpc.delegates = {}
    api = _api()
    _ = api.competition.registry  # checked once per object
    calls = len(rpc.calls)
    status = api.status()
    assert status["linked"] is False and status["key"] == DELEGATE
    assert "python -m yiedl.v3.link make" in status["message"]
    assert "website's Daily page" in status["message"]
    assert len(rpc.calls) - calls == 1  # ownerOfDelegate alone
    assert not capsys.readouterr().err  # nothing recorded
    for action in (*_signing_actions(api), api.get_subaccounts, lambda: api.subaccount):
        with pytest.raises(NotLinked, match="not linked to an owner"):
            action()
    assert not rpc.raw


def test_a_key_that_is_not_linked_shows_no_one_elses_subaccounts(rpc):
    """A stranger's key: not linked, and nothing of any owner's subaccounts is read."""
    _api(STRANGER_KEY).status()
    assert not [c for c in rpc.calls if c[1] in ("getSubaccountsOfOwner", "getBalances")]


# ── Choosing the subaccount ────────────────────────────────────────────────────────────────────

def test_subaccounts_are_chosen_by_number(rpc, monkeypatch):
    """Numbered from 1 in the registry's order; chosen by number, from the argument or the
    environment."""
    assert _api(subaccount=1).subaccount == SUB1
    assert _api(subaccount="2").subaccount == SUB2
    other = _api(subaccount=1).for_subaccount(2)
    assert (other.subaccount, other.number, other.sender) == (SUB2, 2, DELEGATE)
    monkeypatch.setenv("YIEDL_SUBACCOUNT", "2")
    from_environment = YiedlAPI("http://127.0.0.1:1", COMPETITION,
                                signer=LocalKeySigner(DELEGATE_KEY), registry_address=REGISTRY)
    assert from_environment.subaccount == SUB2
    assert not rpc.raw


def test_one_subaccount_needs_no_number_and_several_need_one(rpc):
    """One subaccount: used. Several and none chosen, a number past the last, or none at all:
    refused in plain words, with the list or the count."""
    rpc.delegates = {OTHER_OWNER: DELEGATE}
    assert _api().subaccount == OTHER_OWNERS_SUB
    _api().forget_owner()  # linked again, on purpose, to the first owner
    rpc.delegates = {OWNER: DELEGATE}
    with pytest.raises(SubaccountRefused, match=f"owner 1 has 2 subaccounts .* subaccount=1 to 2.*"
                                                f"1 = {SUB1}, 2 = {SUB2}"):
        _ = _api().subaccount
    with pytest.raises(SubaccountRefused, match="there is no subaccount 3: owner 1 has 2"):
        _api(subaccount=3).upload_predictions(predictions=PREDICTION, round_num=ROUND)
    rpc.owners[OWNER] = []
    with pytest.raises(SubaccountRefused, match="owner 1 has no subaccount in the updown"):
        _ = _api().subaccount
    assert not rpc.raw


@pytest.mark.parametrize("choice", [0, -1, "0", "abc", True, 1.0, "1.5", "0x1234", SUB1])
def test_a_number_that_cannot_be_meant_is_refused(choice):
    """Numbers start at 1; an address is never a choice: it always comes from the registry."""
    with pytest.raises(ValueError, match="subaccount"):
        _api(subaccount=choice)


def test_a_large_owner_is_read_page_by_page(rpc):
    """The registry's list is read 100 at a time, in order, to the end."""
    many = [_address(f"{i:02x}")[:-4] + f"{i:04x}" for i in range(250)]
    many = [Web3.to_checksum_address(a) for a in many]
    rpc.owners = {OWNER: many}
    listed = _api().get_subaccounts()
    assert [s["address"] for s in listed] == many and listed[-1]["number"] == 250
    # Three pages to learn the list, and the same three again inside the one call to Multicall3.
    assert rpc.calls.count(("registry", "getSubaccountsOfOwner")) == 6
    assert rpc.multicalls == 1
    assert _api(subaccount=250).subaccount == many[-1]


# ── What is checked before anything is signed ──────────────────────────────────────────────────

@pytest.mark.parametrize("listed, refused", [
    (WALLET, "is not a subaccount of this competition"),
    (FOREIGN_SUB, f"is a subaccount of another competition \\({OTHER_COMPETITION}\\)"),
    (OTHER_OWNERS_SUB, "is not a subaccount of owner 1"),
])
def test_a_node_listing_what_is_not_this_owners_subaccount_gets_nothing_signed(rpc, listed,
                                                                               refused):
    """A lying node that slips into the owner's list an address that is no subaccount,
    another competition's, or another owner's: refused before anything is signed."""
    rpc.listed = {1: [listed]}
    api = _api()
    for action in (*_signing_actions(api), api.get_account, lambda: api.release_stake(ROUND)):
        with pytest.raises(SubaccountRefused, match=refused + ".*"):
            action()
    assert not rpc.raw


def test_a_key_the_registry_refuses_gets_nothing_signed(rpc):
    """When ``canSubmit`` says no at signing time, nothing is signed."""
    api = _api(subaccount=1)
    assert api.subaccount == SUB1
    rpc.delegates[OWNER] = ZERO  # the owner removed the delegate since
    for action in _signing_actions(api):
        with pytest.raises(NotLinked):
            action()
    assert not rpc.raw


def test_a_subaccount_the_key_may_not_submit_for_is_not_listed(rpc, monkeypatch):
    """Only subaccounts ``canSubmit`` allows are listed, keeping their registry numbers."""
    real = rpc._answer

    def answer(kind, to, name, args):
        if name == "canSubmit" and args[0] == SUB1:
            return [False]
        return real(kind, to, name, args)

    monkeypatch.setattr(rpc, "_answer", answer)
    assert [(s["number"], s["address"]) for s in _api().get_subaccounts()] == [(2, SUB2)]
    with pytest.raises(SubaccountRefused, match="may not submit"):
        _submit(_api(subaccount=1))
    assert not rpc.raw


@pytest.mark.parametrize("change, refused", [
    ({"registry_named": OTHER_REGISTRY}, "not 0x3A3a.*the registry this SDK expects"),
    ({"registry_named": ZERO}, "has no subaccount registry yet"),
    ({"registry_competition": OTHER_COMPETITION}, "does not name the competition"),
])
def test_a_registry_that_is_not_the_competitions_stops_everything(rpc, change, refused):
    """The competition must name the expected registry, and the registry the competition."""
    rpc.__dict__.update(change)
    for action in (lambda: _submit(_api(subaccount=1)), _api().status):
        with pytest.raises(RuntimeError, match=refused):
            action()
    assert not rpc.raw


def _built_in(monkeypatch):
    """The scripted competitions as if built in, with their scoring engine and oracle, and the
    scripted chain's upgrade record."""
    monkeypatch.setattr(deployments, "BUILT_IN", {999: {
        "updown": deployments.Deployment(COMPETITION, REGISTRY, TOKEN, 6, ENGINE, ORACLE),
        "neutral": deployments.Deployment(OTHER_COMPETITION, OTHER_REGISTRY, TOKEN, 6,
                                          _address("e3"), ORACLE),
    }})
    monkeypatch.setattr(deployments, "UPGRADES", {999: upgrade_state()})


@pytest.mark.parametrize("field, word", [("engine", "scoring engine"), ("oracle", "price oracle")])
def test_another_scoring_engine_or_oracle_stops_every_signature(rpc, monkeypatch, field, word):
    """For a built-in competition, a scoring engine or oracle other than the one carried stops a
    submission, a dry run and a withdrawal, naming which; nothing is signed."""
    _built_in(monkeypatch)
    api = YiedlAPI("http://127.0.0.1:1", competition_type="updown",
                   signer=LocalKeySigner(DELEGATE_KEY), subaccount=1)
    assert api.competition._engines == {"scoring engine": ENGINE, "price oracle": ORACLE}
    _submit(api, dry_run=True)
    setattr(rpc, field, WALLET)
    for action in _signing_actions(api):
        with pytest.raises(SigningRefused, match=f"competition's {word} is now {WALLET}, not"):
            action()
    assert not rpc.raw


def test_a_competition_that_is_not_built_in_has_no_engine_to_check(rpc):
    """Staging and tests carry no scoring engine or oracle: they are not read."""
    _submit(_api(subaccount=1))
    assert ("competition", "scoringEngine") not in rpc.calls
    assert ("competition", "priceOracle") not in rpc.calls


# ── The owner recorded ─────────────────────────────────────────────────────────────────────────

def test_another_owner_stops_everything_until_forgotten_on_purpose(rpc, capsys):
    """The first owner found is recorded; a node or a link naming another owner stops the
    status, the list and every signature, reading nothing of the other owner; only
    ``forget_owner`` lets it go on, and then records the new owner."""
    api = _api(subaccount=1)
    api.status()
    capsys.readouterr()
    rpc.owner_lie = (2, OTHER_OWNER)
    rpc.arguments.clear()
    for action in (api.status, api.get_subaccounts, api.get_account, *_signing_actions(api),
                   lambda: _api().subaccount):
        with pytest.raises(OwnerChanged, match="now linked to owner 2 .* not to owner 1"):
            action()
    assert not rpc.raw
    seen = [a for _, name, args in rpc.arguments for a in args if name != "ownerOfDelegate"]
    assert OTHER_OWNERS_SUB not in seen and 2 not in seen
    assert not [c for c in rpc.arguments if c[1] == "getSubaccountsOfOwner"]
    assert api.forget_owner() == (1, OWNER)
    rpc.owner_lie, rpc.delegates = None, {OTHER_OWNER: DELEGATE}  # linked again on purpose
    status = _api().status()
    assert (status["owner_number"], [s["address"] for s in status["subaccounts"]]) == (
        2, [OTHER_OWNERS_SUB])
    assert f"linked to owner 2, wallet {OTHER_OWNER}" in capsys.readouterr().err


def test_an_unlinked_key_keeps_its_record(rpc):
    """Not linked is never recorded and never clears the record: linked again to another owner,
    the key still stops."""
    _api().status()
    rpc.delegates = {}
    assert _api().status()["linked"] is False
    rpc.delegates = {OTHER_OWNER: DELEGATE}
    with pytest.raises(OwnerChanged):
        _api().status()


def test_an_owner_move_is_a_notice_not_a_stop(rpc, capsys):
    """The same owner number with a new wallet (a move on the website): a visible notice, and
    the new wallet recorded."""
    _api().status()
    capsys.readouterr()
    new_wallet = _address("0c")
    rpc.owner_lie = (1, new_wallet)
    status = _api().status()
    assert status["owner"] == new_wallet
    assert f"owner 1's wallet is now {new_wallet}, no longer {OWNER}" in capsys.readouterr().err
    assert _api().pin_note().pinned(999, REGISTRY) == (1, new_wallet)


def test_the_note_is_beside_the_keystore_or_in_the_home_folder(rpc, tmp_path, monkeypatch,
                                                              private_home):
    """Beside a keystore file; under the home folder by the key's address for a key given
    without a file; where ``pin_file`` or ``YIEDL_PIN_FILE`` says otherwise. It holds no
    secret."""
    path = tmp_path / "delegate.json"
    keystore.create(path, DELEGATE_KEY, "pw")
    signer = keystore.load(path, "pw")
    api = YiedlAPI("http://127.0.0.1:1", COMPETITION, signer=signer, registry_address=REGISTRY)
    api.status()
    beside = Path(str(path) + NOTE_SUFFIX)
    assert beside.exists() and api.pin_note().path == str(beside)
    raw = _api()
    raw.status()
    assert raw.pin_note().path == str(private_home / ".yiedl" / f"delegate-{DELEGATE}{NOTE_SUFFIX}")
    chosen = tmp_path / "mine.json"
    assert _api(pin_file=str(chosen)).pin_note().path == str(chosen)
    monkeypatch.setenv("YIEDL_PIN_FILE", str(chosen))
    _api().status()
    for note in (beside, Path(raw.pin_note().path), chosen):
        text = note.read_text("utf-8")
        assert DELEGATE_KEY[2:] not in text.lower()
        assert json.loads(text)["competitions"][f"999:{REGISTRY}"]["owner_number"] == 1


@pytest.mark.parametrize("content, why", [
    ("not json", "is not a note this SDK wrote"),
    (json.dumps({"version": 1, "key": _address("99"), "competitions": {}}), "another key"),
    (json.dumps({"version": 1, "key": DELEGATE, "competitions": {"x": {"owner_number": "1"}}}),
     "did not write"),
])
def test_a_damaged_note_stops_and_is_not_replaced(rpc, private_home, content, why):
    """A note that cannot be read is never written over: the owner it held would be lost."""
    folder = private_home / ".yiedl"
    folder.mkdir()
    note = folder / f"delegate-{DELEGATE}{NOTE_SUFFIX}"
    note.write_text(content)
    for action in (_api().status, lambda: _submit(_api(subaccount=1))):
        with pytest.raises(RuntimeError, match=why):
            action()
    assert note.read_text() == content and not rpc.raw


def test_link_offers_still_open_are_shown(rpc):
    """After a string is made, the status says it may still be used until the registry's nonce
    passes it or it expires (the latest end of any string made here: on the safe side); a
    revocation closes it."""
    api = _api()
    api.make_link_string(60)
    assert "revoke_link_offers()" in api.status()["link_offers_open"]
    rpc.time += 61
    assert "link_offers_open" not in api.status()
    api.make_link_string()
    assert "link_offers_open" in api.status()
    api.revoke_link_offers()
    assert "link_offers_open" not in api.status()


# ── Two keys, two competitions ─────────────────────────────────────────────────────────────────

def test_two_keys_for_two_owners_side_by_side(rpc):
    """One script may hold one object per key: each finds its own owner, signs with its own key
    for its own owner's subaccount, and sees nothing of the other's."""
    rpc.delegates[OTHER_OWNER] = STRANGER
    first, second = _api(DELEGATE_KEY, subaccount=1), _api(STRANGER_KEY)
    assert [s["address"] for s in first.status()["subaccounts"]] == [SUB1, SUB2]
    assert [s["address"] for s in second.status()["subaccounts"]] == [OTHER_OWNERS_SUB]
    _submit(first)
    _submit(second)
    first.withdraw_submission(ROUND)
    assert [(decoded(r)[2], decoded(r)[3]) for r in rpc.raw] == [
        (DELEGATE, SUB1), (STRANGER, OTHER_OWNERS_SUB), (DELEGATE, SUB1)]
    assert first.pin_note().path != second.pin_note().path
    assert first.pin_note().pinned(999, REGISTRY) == (1, OWNER)
    assert second.pin_note().pinned(999, REGISTRY) == (2, OTHER_OWNER)


def test_one_key_in_two_competitions_keeps_one_record_each(rpc):
    """The same key in the UpDown and Neutral registries: one record per registry, and
    forgetting one leaves the other."""
    up, neutral = _api(), _api(competition=OTHER_COMPETITION, registry_address=OTHER_REGISTRY)
    up.status()
    neutral.status()
    note = up.pin_note()
    assert note.pinned(999, REGISTRY) == note.pinned(999, OTHER_REGISTRY) == (1, OWNER)
    neutral.forget_owner()
    assert note.pinned(999, OTHER_REGISTRY) is None and note.pinned(999, REGISTRY) == (1, OWNER)
