"""The upgrade checks, against a scripted chain: the Safe holds the six upgrade rights directly and
an upgrade takes effect at once. The direct reads compared with the carried record, each
difference stopping a submission and named; a withdrawal that never stops; the read-only views
untouched; a lying node on each read; the Safe's threshold and nonce never read; and a note
written by the earlier development version read safely."""
# pylint: disable=protected-access,redefined-outer-name
import json

import pytest
from eth_utils import keccak

from scripted import (  # pylint: disable=import-error,unused-import
    BEACON, COMPETITION, COMPETITION_ADMIN, COMPETITION_PROGRAM, DELEGATE, DELEGATE_KEY, ENGINE,
    INTRUDER, NEW_PROGRAM, OTHER_COMPETITION, OTHER_REGISTRY, ORACLE, OWNER, REGISTRY,
    REGISTRY_ADMIN, REGISTRY_PROGRAM, ROUND, SAFE, SAFE_OWNERS, SUBACCOUNT_PROGRAM, TOKEN, ZERO,
    _address, rpc_fixture, upgrade_state,
)
from yiedl.v3 import (
    LocalKeySigner, OwnerChanged, SigningRefused, UpgradeChanged, YiedlAPI, client, deployments,
    upgrades,
)

PREDICTION = {"BTC": 0.1, "ETH": -0.2}
OTHER_OWNER_OF_SAFE = _address("0e")


def _api(state=None, **more):
    more.setdefault("registry_address", REGISTRY)
    competition = more.pop("competition_address", COMPETITION)
    return YiedlAPI("http://127.0.0.1:1", competition, signer=LocalKeySigner(DELEGATE_KEY),
                    token_decimals=6, subaccount=2, upgrade_state=state, **more)


def _submit(api, **more):
    return api.upload_predictions(predictions=PREDICTION, round_num=ROUND, stake="2.5", **more)


# ── The direct reads ───────────────────────────────────────────────────────────────────────────

def test_an_unchanged_chain_lets_the_submission_through_after_every_read(rpc):
    """Nothing differs: the submission is signed, after the owners of the rights (each
    administrator taken from its proxy's slot), the programs, the beacon, the registry's beacon,
    the Safe's modules, guards and owners were read."""
    _submit(_api(upgrade_state()))
    assert len(rpc.raw) == 1
    names = {name for kind, name in rpc.calls if kind == "upgrade"}
    assert {"owner", "implementation", "getModulesPaginated", "getOwners"} <= names
    slots = {int(s, 16) for kind, s in rpc.calls if kind == "storage"}
    assert slots == {int(s, 16) for s in (upgrades.ADMIN_SLOT, upgrades.IMPLEMENTATION_SLOT,
                                          upgrades.SAFE_GUARD_SLOT,
                                          upgrades.SAFE_MODULE_GUARD_SLOT)}
    assert ("registry", "beacon") in rpc.calls


# Each a change of the chain (or a node lying on that one read), and the words that must name it.
DIFFERENCES = {
    "competition administrator": (
        lambda r: r.slots.__setitem__((COMPETITION, upgrades.ADMIN_SLOT), INTRUDER),
        f"the UpDown competition's proxy administrator is now {INTRUDER}"),
    "registry administrator": (
        lambda r: r.slots.__setitem__((REGISTRY, upgrades.ADMIN_SLOT), INTRUDER),
        f"the UpDown subaccount registry's proxy administrator is now {INTRUDER}"),
    "competition program": (
        lambda r: r.slots.__setitem__((COMPETITION, upgrades.IMPLEMENTATION_SLOT), NEW_PROGRAM),
        f"the UpDown competition's program is now {NEW_PROGRAM}, not {COMPETITION_PROGRAM}"),
    "registry program": (
        lambda r: r.slots.__setitem__((REGISTRY, upgrades.IMPLEMENTATION_SLOT), NEW_PROGRAM),
        f"the UpDown subaccount registry's program is now {NEW_PROGRAM}"),
    "competition right": (
        lambda r: r.right_owners.__setitem__(COMPETITION_ADMIN, INTRUDER),
        f"the right to upgrade the UpDown competition is held by {INTRUDER}, not the Safe "
        f"{SAFE}"),
    "registry right": (
        lambda r: r.right_owners.__setitem__(REGISTRY_ADMIN, INTRUDER),
        f"the right to upgrade the UpDown subaccount registry is held by {INTRUDER}"),
    "beacon right": (
        lambda r: r.right_owners.__setitem__(BEACON, INTRUDER),
        f"the right to upgrade the UpDown subaccounts \\(their beacon\\) is held by {INTRUDER}"),
    "subaccount program": (lambda r: setattr(r, "beacon_program", NEW_PROGRAM),
                           f"the UpDown subaccounts' program is now {NEW_PROGRAM}"),
    "registry's beacon": (lambda r: setattr(r, "registry_beacon", INTRUDER),
                          f"the UpDown registry names the beacon {INTRUDER}"),
    "a module": (lambda r: setattr(r, "modules", [INTRUDER]),
                 f"the Safe has modules enabled \\({INTRUDER}\\)"),
    "a guard": (lambda r: r.slots.__setitem__((SAFE, upgrades.SAFE_GUARD_SLOT), INTRUDER),
                f"the Safe's transaction guard is now {INTRUDER}"),
    "a module guard": (
        lambda r: r.slots.__setitem__((SAFE, upgrades.SAFE_MODULE_GUARD_SLOT), INTRUDER),
        f"the Safe's module guard is now {INTRUDER}"),
    "an owner added": (lambda r: r.safe_owners.append(OTHER_OWNER_OF_SAFE),
                       "the Safe's owners are now"),
    "an owner removed": (lambda r: r.safe_owners.pop(), "the Safe's owners are now"),
    "an owner replaced": (lambda r: r.safe_owners.__setitem__(0, OTHER_OWNER_OF_SAFE),
                          "the Safe's owners are now"),
    "an owner twice": (lambda r: r.safe_owners.append(SAFE_OWNERS[0]),
                       "the Safe's owners are now"),
}


@pytest.mark.parametrize("change", list(DIFFERENCES))
def test_each_difference_stops_a_submission_and_is_named(rpc, change):
    """A node that answers any one of the direct reads otherwise than the record (a changed
    chain, or a lying node): the submission and its dry run stop, naming what changed and
    saying that only a new release goes on, and nothing is signed."""
    alter, words = DIFFERENCES[change]
    alter(rpc)
    api = _api(upgrade_state())
    for action in (lambda: _submit(api), lambda: _submit(api, dry_run=True)):
        with pytest.raises(UpgradeChanged, match=words) as raised:
            action()
        assert "Nothing was signed" in str(raised.value)
        assert "until a new release" in str(raised.value)
        assert isinstance(raised.value, SigningRefused)
    assert api.upgrades()["differences"] and not rpc.raw


def test_several_differences_are_all_named(rpc):
    """An upgrade of the competition by the Safe and a new owner of the Safe: both are named."""
    rpc.slots[(COMPETITION, upgrades.IMPLEMENTATION_SLOT)] = NEW_PROGRAM
    rpc.safe_owners.append(OTHER_OWNER_OF_SAFE)
    with pytest.raises(UpgradeChanged) as raised:
        _submit(_api(upgrade_state()))
    assert "competition's program is now" in str(raised.value)
    assert "the Safe's owners are now" in str(raised.value)
    assert not rpc.raw


def test_the_safes_owners_are_compared_as_a_set(rpc):
    """The same owners in another order are no difference."""
    rpc.safe_owners.reverse()
    _submit(_api(upgrade_state()))
    assert len(rpc.raw) == 1


def test_the_threshold_and_the_nonce_are_never_read(rpc):
    """Not by the checks, a submission, a withdrawal or the view, nor anywhere in the SDK's
    code: the Safe's signature threshold is out of scope, and its nonce means nothing to the
    checks. The scripted Safe would answer both."""
    _submit(_api(upgrade_state()))
    rpc.slots[(COMPETITION, upgrades.IMPLEMENTATION_SLOT)] = NEW_PROGRAM
    with pytest.raises(UpgradeChanged):
        _submit(_api(upgrade_state()))
    _api(upgrade_state()).withdraw_submission(ROUND)
    _api(upgrade_state()).upgrades()
    assert ("upgrade", "getThreshold") not in rpc.calls
    assert ("upgrade", "nonce") not in rpc.calls
    threshold = keccak(text="getThreshold()")[:4].hex()
    sources = (p.read_text("utf-8") for p in
               __import__("pathlib").Path(client.__file__).parent.glob("*.py"))
    assert not [s for s in sources if "getThreshold" in s or threshold in s.lower()]


def test_a_garbled_or_missing_multicall_stops_a_submission(rpc):
    """A node whose Multicall3 answer does not decode (or a chain without Multicall3) gets
    nothing signed."""
    rpc.multicall_lie = lambda calls, results: results[:-1]
    with pytest.raises(RuntimeError, match="another number of reads"):
        _submit(_api(upgrade_state()))
    rpc.multicall_lie = lambda calls, results: [(ok, b"\x01") for ok, _ in results]
    with pytest.raises(RuntimeError):
        _submit(_api(upgrade_state()))
    assert not rpc.raw


def test_a_failed_read_of_an_upgrade_right_is_a_stop(rpc):
    """An administrator's slot naming an address that answers nothing (no ``owner()``)."""
    rpc.slots[(COMPETITION, upgrades.ADMIN_SLOT)] = _address("99")
    with pytest.raises(UpgradeChanged, match="could not be read"):
        _submit(_api(upgrade_state()))
    assert not rpc.raw


# ── After the upgrade rights are given up ──────────────────────────────────────────────────────

def _upgrade_reads_only(lie):
    """A node's lie told only in the upgrade reads' multicall (its first read: an owner)."""
    return lambda calls, results: (
        lie(results) if calls[0][0].lower() == COMPETITION_ADMIN.lower() else results)


def _renounced(rpc):
    """The chain after the Safe gave up the six rights for good (``renounceOwnership``): the
    owner of each is the zero address. The record carries the zero address as the Safe, no
    owners and zero guards."""
    for right in rpc.right_owners:
        rpc.right_owners[right] = ZERO
    return upgrade_state(safe=ZERO, safe_owners=())


def test_the_renounced_reads_let_a_submission_through_and_never_read_the_safe(rpc, capsys):
    """Every right held by nobody, the programs unchanged: the submission is signed. The Safe is
    not read at all (no owners, modules, guards, threshold or nonce), so its owners, a module
    or a guard it gains later change nothing."""
    state = _renounced(rpc)
    assert state.renounced and not upgrade_state().renounced
    _submit(_api(state))
    rpc.safe_owners.append(OTHER_OWNER_OF_SAFE)
    rpc.modules = [INTRUDER]
    rpc.slots[(SAFE, upgrades.SAFE_GUARD_SLOT)] = INTRUDER
    rpc.slots[(SAFE, upgrades.SAFE_MODULE_GUARD_SLOT)] = INTRUDER
    _submit(_api(state))
    _api(state).withdraw_submission(ROUND)
    assert "upgrade" not in capsys.readouterr().err
    assert _api(state).upgrades() == {"checked": True, "differences": []}
    assert len(rpc.raw) == 3
    assert SAFE not in rpc.targets and ZERO not in rpc.targets
    names = {name for kind, name in rpc.calls if kind == "upgrade"}
    assert {"owner", "implementation"} <= names
    assert not names & {"getOwners", "getModulesPaginated", "getThreshold", "nonce"}
    slots = {int(s, 16) for kind, s in rpc.calls if kind == "storage"}
    assert slots == {int(s, 16) for s in (upgrades.ADMIN_SLOT, upgrades.IMPLEMENTATION_SLOT)}


# Once the rights are given up: each change of the chain (or a node lying on that one read), and
# the words that must name it.
RENOUNCED_DIFFERENCES = {
    "competition right held": (
        lambda r: r.right_owners.__setitem__(COMPETITION_ADMIN, INTRUDER),
        f"the right to upgrade the UpDown competition is held by {INTRUDER}, not nobody: the "
        "rights were given up"),
    "registry right held": (
        lambda r: r.right_owners.__setitem__(REGISTRY_ADMIN, INTRUDER),
        f"the right to upgrade the UpDown subaccount registry is held by {INTRUDER}, not nobody"),
    "beacon right held": (
        lambda r: r.right_owners.__setitem__(BEACON, INTRUDER),
        f"the right to upgrade the UpDown subaccounts \\(their beacon\\) is held by {INTRUDER}, "
        "not nobody"),
    "a right held by the old Safe": (
        lambda r: r.right_owners.__setitem__(BEACON, SAFE),
        f"\\(their beacon\\) is held by {SAFE}, not nobody: the rights were given up"),
    "a right's owner unanswered": (
        lambda r: setattr(r, "multicall_lie", _upgrade_reads_only(
            lambda results: [(True, b"")] + results[1:])),
        "who holds the right to upgrade the UpDown competition could not be read"),
    "competition administrator": (
        lambda r: r.slots.__setitem__((COMPETITION, upgrades.ADMIN_SLOT), INTRUDER),
        f"the UpDown competition's proxy administrator is now {INTRUDER}"),
    "registry administrator": (
        lambda r: r.slots.__setitem__((REGISTRY, upgrades.ADMIN_SLOT), INTRUDER),
        f"the UpDown subaccount registry's proxy administrator is now {INTRUDER}"),
    "competition program": (
        lambda r: r.slots.__setitem__((COMPETITION, upgrades.IMPLEMENTATION_SLOT), NEW_PROGRAM),
        f"the UpDown competition's program is now {NEW_PROGRAM}, not {COMPETITION_PROGRAM}"),
    "registry program": (
        lambda r: r.slots.__setitem__((REGISTRY, upgrades.IMPLEMENTATION_SLOT), NEW_PROGRAM),
        f"the UpDown subaccount registry's program is now {NEW_PROGRAM}, not {REGISTRY_PROGRAM}"),
    "subaccount program": (lambda r: setattr(r, "beacon_program", NEW_PROGRAM),
                           f"the UpDown subaccounts' program is now {NEW_PROGRAM}, not "
                           f"{SUBACCOUNT_PROGRAM}"),
    "registry's beacon": (lambda r: setattr(r, "registry_beacon", INTRUDER),
                          f"the UpDown registry names the beacon {INTRUDER}"),
}


@pytest.mark.parametrize("change", list(RENOUNCED_DIFFERENCES))
def test_once_renounced_each_difference_stops_a_submission_and_is_named(rpc, change):
    """A right held again by anyone, a changed program, or a node lying on any one read: the
    submission and its dry run stop, naming it, and nothing is signed; the Safe is not read."""
    state = _renounced(rpc)
    alter, words = RENOUNCED_DIFFERENCES[change]
    alter(rpc)
    api = _api(state)
    for action in (lambda: _submit(api), lambda: _submit(api, dry_run=True)):
        with pytest.raises(UpgradeChanged, match=words) as raised:
            action()
        assert "Nothing was signed" in str(raised.value)
    assert not rpc.raw and SAFE not in rpc.targets


def test_once_renounced_a_garbled_multicall_stops_a_submission(rpc):
    """A node that drops an answer or garbles them, in the renounced reads too."""
    state = _renounced(rpc)
    rpc.multicall_lie = _upgrade_reads_only(lambda results: results[:-1])
    with pytest.raises(RuntimeError, match="another number of reads"):
        _submit(_api(state))
    rpc.multicall_lie = _upgrade_reads_only(lambda results: [(ok, b"\x01") for ok, _ in results])
    with pytest.raises(UpgradeChanged, match="could not be read"):
        _submit(_api(state))
    assert not rpc.raw


# ── What keeps working ─────────────────────────────────────────────────────────────────────────

def test_a_withdrawal_goes_on_whatever_the_checks_find(rpc, capsys):
    """A difference, or reads that fail: the withdrawal of a submission is signed all the same,
    with a line saying what was found."""
    _api(upgrade_state()).withdraw_submission(ROUND)
    assert "upgrade" not in capsys.readouterr().err
    rpc.right_owners[BEACON] = INTRUDER
    _api(upgrade_state()).withdraw_submission(ROUND)
    said = capsys.readouterr().err
    assert f"subaccounts (their beacon) is held by {INTRUDER}" in said
    assert "Going on with the withdrawal" in said
    rpc.multicall_lie = lambda calls, results: (  # only the upgrade reads' multicall
        results[:1] if calls[0][0].lower() == COMPETITION_ADMIN.lower() else results)
    _api(upgrade_state()).withdraw_submission(ROUND)
    assert "the upgrade checks could not be made" in capsys.readouterr().err
    assert len(rpc.raw) == 3


def test_the_read_only_views_make_no_upgrade_read(rpc):
    """The status, the subaccounts, the balance and the rounds work when every upgrade read
    would fail: they make none."""
    rpc.slots.clear()
    rpc.right_owners.clear()
    api = _api(upgrade_state())
    calls = len(rpc.calls)
    api.status()
    api.get_subaccounts()
    api.get_balance()
    api.get_open_rounds()
    assert not [c for c in rpc.calls[calls:] if c[0] in ("upgrade", "storage")
                and c[1] != "getCurrentBlockTimestamp"]


def test_without_a_record_a_line_says_the_checks_were_not_made(rpc, capsys):
    """A competition that is not built in and given no record: a submission goes on, with a line,
    once per object, saying that the upgrade checks were not made; the view says so too."""
    api = _api()
    _submit(api)
    _submit(api)
    said = capsys.readouterr().err
    assert said.count("The upgrade checks were not made") == 1
    assert api.upgrades() == {"checked": False, "message": api.upgrades()["message"]}
    assert "not built into this SDK" in api.upgrades()["message"]
    assert not [c for c in rpc.calls if c[0] in ("upgrade", "storage")
                and c[1] != "getCurrentBlockTimestamp"]


def test_a_release_and_the_key_s_own_transactions_make_no_upgrade_check(rpc):
    """Releasing an aborted round's stake, revoking link strings and leaving the owner are sent
    whatever the upgrade settings say, and read none of them."""
    rpc.right_owners[COMPETITION_ADMIN] = INTRUDER
    rpc.slots[(COMPETITION, upgrades.IMPLEMENTATION_SLOT)] = NEW_PROGRAM
    api = _api(upgrade_state())
    calls = len(rpc.calls)
    api.release_stake(ROUND)
    api.revoke_link_offers()
    api.remove_self_as_delegate()
    assert len(rpc.raw) == 3
    assert not [c for c in rpc.calls[calls:] if c[0] in ("upgrade", "storage")]


def test_a_release_with_nothing_locked_sends_nothing(rpc, monkeypatch):
    """The competition now skips a stake already released instead of refusing it, so a second
    release would be a transaction that does nothing: the SDK refuses it before sending."""
    api = _api()
    held = client.SubmissionInfo(b"\x01" * 32, b"\0" * 32, 0, 0, 0, 0, False, False)
    monkeypatch.setattr(api.competition, "submission", lambda *_: held)
    with pytest.raises(RuntimeError, match="has nothing locked in round 7"):
        api.release_stake(ROUND)
    assert not rpc.raw


# ── Where the record comes from ────────────────────────────────────────────────────────────────

def _built_in(monkeypatch, state):
    monkeypatch.setattr(deployments, "BUILT_IN", {999: {
        "updown": deployments.Deployment(COMPETITION, REGISTRY, TOKEN, 6, ENGINE, ORACLE),
        "neutral": deployments.Deployment(OTHER_COMPETITION, OTHER_REGISTRY, TOKEN, 6, ENGINE,
                                          ORACLE)}})
    monkeypatch.setattr(deployments, "UPGRADES", {999: state} if state else {})


def test_a_built_in_competition_uses_the_built_in_record_only(rpc, monkeypatch):
    """The record is built in for a built-in competition: one given is refused, and the chain is
    held to the built-in one."""
    _built_in(monkeypatch, upgrade_state(safe_owners=(SAFE_OWNERS[0],)))
    signer = LocalKeySigner(DELEGATE_KEY)
    with pytest.raises(ValueError, match="Leave upgrade_state out"):
        YiedlAPI("http://127.0.0.1:1", competition_type="updown",
                 signer=signer, upgrade_state=upgrade_state())
    api = YiedlAPI("http://127.0.0.1:1", competition_type="updown", signer=signer, subaccount=2)
    with pytest.raises(UpgradeChanged, match="the Safe's owners are now"):
        _submit(api)
    assert api.for_subaccount(1).competition.upgrade_state.safe_owners == (SAFE_OWNERS[0],)
    assert not rpc.raw


def test_a_built_in_competition_without_a_record_stops_submissions(rpc, monkeypatch, capsys):
    """A version that carries the competition but no upgrade record naming it (none for the
    network, or one for other competitions): submissions stop, saying so; a withdrawal and the
    views go on."""
    for records in (None, upgrade_state(competitions={"updown": upgrades.Programs(
            OTHER_COMPETITION, OTHER_REGISTRY, *[_address(f"d{i}") for i in range(1, 7)])})):
        _built_in(monkeypatch, records)
        api = YiedlAPI("http://127.0.0.1:1", competition_type="updown",
                       signer=LocalKeySigner(DELEGATE_KEY), subaccount=2)
        with pytest.raises(UpgradeChanged, match="carries no upgrade record for this built-in"):
            _submit(api)
        api.withdraw_submission(ROUND)
        assert "carries no upgrade record" in capsys.readouterr().err
        assert api.status()["linked"] and api.upgrades()["checked"] is False
    assert len(rpc.raw) == 2


def test_a_record_given_must_be_for_this_chain_and_competition(rpc):
    """Staging and tests give the record; one for another chain or competition is refused, and
    ``for_subaccount`` keeps the one given."""
    with pytest.raises(ValueError, match="for chain 1, not 999"):
        _api(upgrade_state(chain_id=1))
    with pytest.raises(ValueError, match="does not name the competition"):
        _api(upgrade_state(), competition_address=OTHER_COMPETITION,
             registry_address=OTHER_REGISTRY)
    state = upgrade_state()
    assert _api(state).for_subaccount(1).competition.upgrade_state is state
    del rpc


def _record_json(state):
    """The record in the website's form (version 2), in the order its build step writes it."""
    def programs(p):
        return {"competition": p.competition, "registry": p.registry,
                "competitionAdmin": p.competition_admin, "registryAdmin": p.registry_admin,
                "competitionImplementation": p.competition_implementation,
                "registryImplementation": p.registry_implementation, "beacon": p.beacon,
                "subaccountImplementation": p.subaccount_implementation}
    return {"version": 2, "chainId": state.chain_id, "safe": state.safe,
            "safeOwners": list(state.safe_owners), "safeGuard": state.safe_guard,
            "safeModuleGuard": state.safe_module_guard,
            "competitions": {k: programs(p) for k, p in state.competitions.items()}}


def test_the_record_is_read_from_the_websites_form():
    """The line the website carries gives the same record; a bad field is refused by name."""
    state = upgrade_state()
    assert upgrades.parse_upgrade_state(json.dumps(_record_json(state))) == state
    for name, value in (("safe", SAFE.lower()), ("safeOwners", []),
                        ("safeOwners", [SAFE_OWNERS[0], SAFE_OWNERS[0]]), ("chainId", "999"),
                        ("safeGuard", None), ("competitions", {"other": {}}), ("version", 1)):
        with pytest.raises(ValueError, match=name):
            upgrades.parse_upgrade_state(json.dumps({**_record_json(state), name: value}))
    with pytest.raises(ValueError, match="not JSON"):
        upgrades.parse_upgrade_state("{")


# The website's own test record (src/lib/daily/upgrades.test.ts, ``base``), as its build step
# writes it: ``JSON.stringify`` of the parsed record, every address checksummed.
_WEBSITE_LINE = (
    '{"version":2,"chainId":999,"safe":"0x0000000000000000000000000000000000005aFE",'
    '"safeOwners":["0x0000000000000000000000000000000000000051",'
    '"0x0000000000000000000000000000000000000052"],'
    '"safeGuard":"0x0000000000000000000000000000000000000000",'
    '"safeModuleGuard":"0x0000000000000000000000000000000000000000","competitions":{"updown":{'
    '"competition":"0x00000000000000000000000000000000000000C0",'
    '"registry":"0x00000000000000000000000000000000000000E0",'
    '"competitionAdmin":"0x00000000000000000000000000000000000000a0",'
    '"registryAdmin":"0x00000000000000000000000000000000000000A1",'
    '"competitionImplementation":"0x00000000000000000000000000000000000000B0",'
    '"registryImplementation":"0x00000000000000000000000000000000000000B1",'
    '"beacon":"0x00000000000000000000000000000000000000Be",'
    '"subaccountImplementation":"0x00000000000000000000000000000000000000b2"},"neutral":{'
    '"competition":"0x00000000000000000000000000000000000000C1",'
    '"registry":"0x00000000000000000000000000000000000000e1",'
    '"competitionAdmin":"0x00000000000000000000000000000000000000A2",'
    '"registryAdmin":"0x00000000000000000000000000000000000000A3",'
    '"competitionImplementation":"0x00000000000000000000000000000000000000b3",'
    '"registryImplementation":"0x00000000000000000000000000000000000000B4",'
    '"beacon":"0x00000000000000000000000000000000000000Bf",'
    '"subaccountImplementation":"0x00000000000000000000000000000000000000b5"}}}')


def test_the_websites_own_line_is_read():
    """A line exactly as the website writes it: both competitions, the Safe, its owners and its
    guards; and it is a sound record for a release."""
    state = upgrades.parse_upgrade_state(_WEBSITE_LINE)
    assert state.chain_id == 999 and state.safe == "0x0000000000000000000000000000000000005aFE"
    assert state.safe_owners == ("0x0000000000000000000000000000000000000051",
                                 "0x0000000000000000000000000000000000000052")
    assert state.safe_guard == state.safe_module_guard == ZERO
    assert state.competitions["neutral"].beacon == "0x00000000000000000000000000000000000000Bf"
    assert upgrades.problems(state) == []
    assert json.loads(_WEBSITE_LINE) == _record_json(state)


def test_a_renounced_record_is_read_and_must_carry_nothing_of_the_safe():
    """The website's line once the rights are given up (its build step's ``JSON.stringify``):
    the zero address as the Safe, no owners, zero guards. The zero address with owners listed,
    with a guard, or with no list of owners at all is refused, by the website's words."""
    renounced = _WEBSITE_LINE.replace(
        '"safe":"0x0000000000000000000000000000000000005aFE","safeOwners":['
        '"0x0000000000000000000000000000000000000051",'
        '"0x0000000000000000000000000000000000000052"]',
        f'"safe":"{ZERO}","safeOwners":[]')
    state = upgrades.parse_upgrade_state(renounced)
    assert state.renounced and state.safe == ZERO and state.safe_owners == ()
    assert state.safe_guard == state.safe_module_guard == ZERO
    assert upgrades.problems(state) == []
    assert json.loads(renounced) == _record_json(state)
    record = _record_json(state)
    for change, words in (
            ({"safeOwners": [SAFE_OWNERS[0]]}, "safeOwners \\(empty once the rights are"),
            ({"safeOwners": list(SAFE_OWNERS)}, "safeOwners \\(empty once the rights are"),
            ({"safeOwners": None}, "safeOwners \\(empty once the rights are"),
            ({"safeGuard": INTRUDER}, "safeGuard and safeModuleGuard \\(zero once the rights"),
            ({"safeModuleGuard": INTRUDER}, "safeGuard and safeModuleGuard \\(zero once the")):
        with pytest.raises(ValueError, match=words):
            upgrades.parse_upgrade_state(json.dumps({**record, **change}))
    record.pop("safeOwners")
    with pytest.raises(ValueError, match="safeOwners"):
        upgrades.parse_upgrade_state(json.dumps(record))
    # Built directly, not read: a release's record is held to the same rule.
    for wrong in (upgrades.UpgradeState(**{**vars(state), "safe_owners": SAFE_OWNERS}),
                  upgrades.UpgradeState(**{**vars(state), "safe_guard": INTRUDER})):
        assert "yet the record carries the Safe's owners or a guard" in " ".join(
            upgrades.problems(wrong))
    assert "carries no owner of the Safe" in " ".join(
        upgrades.problems(upgrade_state(safe_owners=())))


def test_a_record_with_a_timelock_is_refused():
    """The earlier form, with a timelock, its delay, the Safe's nonce and operations, is refused
    whatever its version says, naming the fields this form does not have: it described rights
    held by a timelock, which the chain no longer has."""
    state = _record_json(upgrade_state())
    old = {**state, "version": 1, "timelock": _address("71"), "minDelay": "604800",
           "safeNonce": "3", "operations": []}
    with pytest.raises(ValueError, match="version"):
        upgrades.parse_upgrade_state(json.dumps(old))
    with pytest.raises(ValueError, match="minDelay, operations, safeNonce, timelock"):
        upgrades.parse_upgrade_state(json.dumps({**old, "version": 2}))


def test_a_release_needs_a_sound_record_naming_its_competitions():
    """``deployments.problems`` with the records: missing, naming another registry, one
    competition only, one address for two parts, or the Safe as one of the parts."""
    table = {999: {
        "updown": deployments.Deployment(COMPETITION, REGISTRY, TOKEN, 6, ENGINE, ORACLE),
        "neutral": deployments.Deployment(OTHER_COMPETITION, OTHER_REGISTRY, TOKEN, 6,
                                          _address("e3"), ORACLE)}}
    neutral = upgrades.Programs(OTHER_COMPETITION, OTHER_REGISTRY, *[_address(f"d{i}")
                                                                    for i in range(1, 7)])
    good = upgrade_state()
    good = upgrades.UpgradeState(**{**vars(good), "competitions": {
        **good.competitions, "neutral": neutral}})
    assert deployments.problems(table, {999: good}) == []
    assert deployments.problems(table, {}) == ["chain 999 has no upgrade record"]
    assert deployments.problems(table, {999: upgrade_state()})
    wrong = upgrades.UpgradeState(**{**vars(good), "competitions": {
        **good.competitions, "neutral": upgrades.Programs(OTHER_COMPETITION, REGISTRY,
                                                          *[_address(f"d{i}") for i in
                                                            range(1, 7)])}})
    assert deployments.problems(table, {999: wrong})
    safe_is_a_part = upgrades.UpgradeState(**{**vars(good), "safe": BEACON})
    assert deployments.problems(table, {999: safe_is_a_part}) == [
        "chain 999: the Safe is also another part"]


def test_the_command_shows_and_has_nothing_else(rpc, monkeypatch, capsys):
    """``python -m yiedl.v3.upgrades show``: no difference, then a difference; ``accept`` and
    ``clear`` no longer exist."""
    _built_in(monkeypatch, upgrade_state())
    monkeypatch.setenv("YIEDL_PRIVATE_KEY", DELEGATE_KEY)
    for name in ("YIEDL_KEYSTORE", "YIEDL_COMPETITION_ADDRESS", "YIEDL_CHAIN_ID"):
        monkeypatch.delenv(name, raising=False)
    assert upgrades.main(["show"]) == 0
    assert "no difference" in capsys.readouterr().out
    rpc.slots[(COMPETITION, upgrades.IMPLEMENTATION_SLOT)] = NEW_PROGRAM
    assert upgrades.main(["show"]) == 0
    assert f"difference: the UpDown competition's program is now {NEW_PROGRAM}" in \
        capsys.readouterr().out
    for gone in (["accept", "0x" + "ab" * 32], ["clear"]):
        with pytest.raises(SystemExit):
            upgrades.main(gone)
        assert "invalid choice" in capsys.readouterr().err
    assert not rpc.raw
    for gone in ("accept_operation", "clear_accepted_operations"):
        assert not hasattr(YiedlAPI, gone)
    assert not hasattr(client, "UpgradePending")


# ── The note of the earlier development version ────────────────────────────────────────────────

def _old_note(path, owner_number=1):
    """A note as the earlier development version wrote it: the owner pin, the link statements
    signed, and upgrade acceptances."""
    registry = f"999:{REGISTRY}"
    note = {"version": 1, "key": DELEGATE,
            "competitions": {registry: {"owner_number": owner_number, "owner_wallet": OWNER,
                                        "highest_nonce_signed": 4,
                                        "offers_valid_until": 1_700_000_000}},
            "accepted_operations": {f"999:{_address('71')}": ["0x" + "ab" * 32]}}
    with open(path, "w", encoding="ascii") as file:
        json.dump(note, file)
    return note


def test_a_note_with_acceptances_is_read_and_keeps_the_owner_pin(rpc, tmp_path):
    """The note of the earlier development version: read without a stop, the owner pin and the
    link statements signed kept, a submission signed, and the acceptances left out once the
    note is written again."""
    path = tmp_path / "note.json"
    _old_note(path)
    api = _api(upgrade_state(), pin_file=str(path))
    note = api.pin_note()
    assert note.pinned(999, REGISTRY) == (1, OWNER)
    assert note.signed(999, REGISTRY) == (4, 1_700_000_000)
    _submit(api)
    assert len(rpc.raw) == 1
    note.record_signed(999, REGISTRY, 5, 1_700_000_001)
    written = json.loads(path.read_text("ascii"))
    assert "accepted_operations" not in written
    assert written["competitions"][f"999:{REGISTRY}"] == {
        "owner_number": 1, "owner_wallet": OWNER, "highest_nonce_signed": 5,
        "offers_valid_until": 1_700_000_001}


def test_a_note_with_acceptances_still_holds_the_owner(rpc, tmp_path):
    """The owner pinned in such a note still stops the SDK when the chain names another owner,
    whatever the acceptances hold."""
    path = tmp_path / "note.json"
    note = _old_note(path, owner_number=9)
    note["accepted_operations"] = "anything at all"
    path.write_text(json.dumps(note), "ascii")
    with pytest.raises(OwnerChanged):
        _submit(_api(upgrade_state(), pin_file=str(path)))
    assert json.loads(path.read_text("ascii"))["competitions"][f"999:{REGISTRY}"][
        "owner_number"] == 9
    assert not rpc.raw


def test_a_note_with_another_field_still_stops(rpc, tmp_path):
    """Only the one retired field is read past: any other field this SDK did not write stops it,
    as before."""
    path = tmp_path / "note.json"
    note = _old_note(path)
    note["something_else"] = []
    path.write_text(json.dumps(note), "ascii")
    with pytest.raises(RuntimeError, match="holds fields this SDK did not write"):
        _submit(_api(upgrade_state(), pin_file=str(path)))
    assert not rpc.raw


def test_the_competitions_new_errors_are_named():
    """A refusal by the competition is named from its interface at 3214122: the two errors
    added are known, the two removed are not."""
    names = set(client.Competition(
        __import__("web3").Web3(), COMPETITION)._errors.values())
    assert {"AllEvaluated", "NotChallengeParticipant", "NoLockedStake"} <= names
    assert not names & {"AlreadySettledInBatch", "NotStakerOrOperator"}
