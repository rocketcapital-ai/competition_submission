"""The delegate's part of the registry's subaccount additions (contracts 656e6f6), against the
scripted RPC: a subaccount created for its owner, free balance moved between the owner's
subaccounts, and the cap shown; each with the owner held to the SDK's note, checked on chain, and
refused before anything is sent when it cannot go through."""
# pylint: disable=protected-access
from decimal import Decimal

import pytest
from eth_abi import decode, encode
from eth_utils import keccak

import scripted  # pylint: disable=import-error
from scripted import (  # pylint: disable=import-error,unused-import
    COMPETITION, DELEGATE_KEY, OTHER_OWNER, OTHER_OWNERS_SUB, OWNER, REGISTRY, SUB1, SUB2,
    decoded, rpc_fixture, upgrade_state,
)
from web3.exceptions import Web3ValidationError

from yiedl.v3 import (
    LocalKeySigner, NotLinked, OwnerChanged, SigningRefused, SubaccountRefused, UpgradeChanged,
    YiedlAPI, client, deployments, upgrades,
)
from yiedl.v3 import api as api_module


def _api(**more) -> YiedlAPI:
    more.setdefault("registry_address", REGISTRY)
    return YiedlAPI("http://127.0.0.1:1", COMPETITION, signer=LocalKeySigner(DELEGATE_KEY),
                    token_decimals=6, **more)


def _sent(rpc) -> list:
    """Each broadcast: its recipient and call data."""
    return [(to, bytes(fields["data"])) for _, _, _, to, fields in map(decoded, rpc.raw)]


# ── The cap, shown ────────────────────────────────────────────────────────────────────────────

def test_the_status_and_the_list_show_the_cap_and_how_many_exist(rpc):
    """``status()`` and ``get_subaccounts()`` give how many subaccounts the owner has and the
    registry's cap, from the same one block; ``get_subaccounts`` stays a list."""
    status = _api().status()
    assert (status["subaccounts_created"], status["max_subaccounts"]) == (2, 20)
    listed = _api().get_subaccounts()
    assert isinstance(listed, list) and [s["number"] for s in listed] == [1, 2]
    assert (listed.created, listed.max_subaccounts) == (2, 20)
    assert rpc.multicalls == 2


def test_a_registry_whose_program_predates_the_cap_still_shows_everything_else(rpc):
    """Staging3 runs the earlier program: ``maxSubaccounts`` reverts (with no data, as there).
    The status and the list go on, with the cap ``None``; creating and moving are refused
    before anything is sent."""
    rpc.max_subaccounts = None
    status = _api().status()
    assert (status["subaccounts_created"], status["max_subaccounts"]) == (2, None)
    assert _api().get_subaccounts().max_subaccounts is None
    with pytest.raises(SubaccountRefused, match="predates createSubaccountFor"):
        _api().create_subaccount()
    with pytest.raises(SubaccountRefused, match="predates moveBalances"):
        _api().move(1, 2, 1)
    assert not rpc.raw


# ── A subaccount created by the delegate ──────────────────────────────────────────────────────

def test_the_delegate_creates_a_subaccount_for_its_owner(rpc):
    """Exactly ``createSubaccountFor(owner's number)`` to the registry, with no value; the new
    subaccount is the owner's last, by number and address."""
    api = _api(subaccount=1)
    created = api.create_subaccount()
    assert (created["number"], created["address"]) == (3, rpc.owners[OWNER][-1])
    assert _sent(rpc) == [(REGISTRY, keccak(text="createSubaccountFor(uint32)")[:4]
                           + (1).to_bytes(32, "big"))]
    assert created["transaction"] == "0x" + keccak(hexstr=rpc.raw[0]).hex()
    assert [s["number"] for s in api.get_subaccounts()] == [1, 2, 3]


def test_creation_is_refused_at_the_cap_and_when_not_linked(rpc):
    """At the cap (the owner's whole list counted), and for a key that is not linked: refused,
    nothing sent."""
    rpc.max_subaccounts = 2
    with pytest.raises(SubaccountRefused, match="owner 1 has 2 subaccounts in the .* the most the "
                                                "registry allows \\(2\\); nothing was sent"):
        _api().create_subaccount()
    rpc.max_subaccounts = 3
    _api().create_subaccount()
    with pytest.raises(SubaccountRefused, match="has 3 subaccounts"):
        _api().create_subaccount()
    rpc.delegates = {}
    with pytest.raises(NotLinked):
        _api().create_subaccount()
    assert len(rpc.raw) == 1


def test_the_owner_number_sent_is_the_one_in_the_note(rpc):
    """A node that names another owner for the key once one is recorded: ``OwnerChanged``, and
    nothing is created or moved for that owner."""
    _api().status()  # recorded: owner 1
    rpc.owner_lie = (2, OTHER_OWNER)
    for action in (_api().create_subaccount, lambda: _api().move(1, 2, 1)):
        with pytest.raises(OwnerChanged):
            action()
    assert not rpc.raw


def test_a_changed_registry_program_stops_a_creation_and_a_move(rpc):
    """The upgrade checks run before either is signed, as before a submission."""
    rpc.slots[(REGISTRY, upgrades.IMPLEMENTATION_SLOT)] = scripted.NEW_PROGRAM
    api = _api(upgrade_state=upgrade_state())
    for action in (api.create_subaccount, lambda: api.move(1, 2, 1)):
        with pytest.raises(UpgradeChanged, match="Nothing was signed"):
            action()
    assert not rpc.raw


# ── Free balance moved between the owner's subaccounts ────────────────────────────────────────

def test_a_move_between_two_of_the_owners_subaccounts(rpc):
    """``move(1, 2, 3)``: exactly ``moveBalances([SUB1], [SUB2], [3 tokens])`` to the registry;
    the free balances after, by number. ``max_stake`` does not apply."""
    moved = _api(max_stake=1).move(1, 2, 3)
    expected = keccak(text=client.MOVE_BALANCES[0])[:4] + encode(
        client.MOVE_BALANCES[1], [[SUB1], [SUB2], [3 * 10**6]])
    assert _sent(rpc) == [(REGISTRY, expected)]
    assert moved["free"] == {1: Decimal(7), 2: Decimal(23)}


def test_several_moves_in_one_transaction_in_order(rpc):
    """The list form: in order, with running balances, as the contract makes them: subaccount 2
    may pass on what it was just given."""
    moved = _api().move_many([(1, 2, 10), (2, 1, "25.5")])
    assert len(rpc.raw) == 1
    assert moved["free"] == {1: Decimal("25.5"), 2: Decimal("4.5")}
    _, data = _sent(rpc)[0]
    sources, targets, amounts = decode(client.MOVE_BALANCES[1], data[4:])
    assert (list(sources), list(targets), list(amounts)) == (
        [str(SUB1).lower(), str(SUB2).lower()], [str(SUB2).lower(), str(SUB1).lower()],
        [10 * 10**6, 25_500_000])


@pytest.mark.parametrize("moves, error, words", [
    ([(1, 2, "10.000001")], SubaccountRefused, "subaccount 1 has 10 free at that point, less than"),
    ([(1, 2, 5), (1, 2, 6)], SubaccountRefused, "subaccount 1 has 5 free at that point"),
    ([(1, 1, 1)], ValueError, "from subaccount 1 to itself"),
    ([(1, 3, 1)], SubaccountRefused, "there is no subaccount 3: owner 1 has 2"),
    ([(0, 2, 1)], ValueError, "numbers start at 1"),
    ([(SUB1, 2, 1)], ValueError, "not '0x"),
    ([(1, 2, 0)], ValueError, "not a valid token amount"),
    ([(1, 2, -1)], ValueError, "not a valid token amount"),
    ([(1, 2, "0.0000001")], ValueError, "not a valid token amount"),
    ([(1, 2)], ValueError, "is not a move"),
    ([], ValueError, "no move given"),
])
def test_a_move_that_cannot_go_through_is_refused_before_sending(rpc, moves, error, words):
    """More than the source's free balance (counted in order), the same subaccount, a number
    that is not one of the owner's, an address instead of a number, an amount not above zero or
    with too many decimals: refused, nothing sent."""
    with pytest.raises(error, match=words):
        _api().move_many(moves)
    assert not rpc.raw


def test_a_list_naming_another_owners_subaccount_is_refused(rpc):
    """A node that lists another owner's subaccount as this owner's: the chain's own record of
    its owner refuses it before anything is signed."""
    rpc.listed = {1: [SUB1, OTHER_OWNERS_SUB]}
    rpc.free[OTHER_OWNERS_SUB] = 50 * 10**6
    with pytest.raises(SubaccountRefused, match=f"{OTHER_OWNERS_SUB} is not a subaccount of "
                                                "owner 1; nothing was signed"):
        _api().move(2, 1, 5)
    assert not rpc.raw


# ── A lying node ──────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("lie", [
    {"chain": 1}, {"tip": 10**15}, {"base": 10**14}, {"gas": 10**9}, {"gas": 0},
])
def test_a_lying_rpc_gets_no_creation_or_move_signed(rpc, lie):
    """Another chain, a huge tip or base fee, a huge or zero gas estimate: nothing is
    broadcast, as for a submission."""
    rpc.__dict__.update(lie)
    for action in (_api().create_subaccount, lambda: _api().move(1, 2, 1)):
        with pytest.raises((RuntimeError, Web3ValidationError),
                           match="nothing was signed|chain ID"):
            action()
    assert not rpc.raw


@pytest.mark.parametrize("field, word", [("engine", "scoring engine"), ("oracle", "price oracle")])
def test_another_scoring_engine_or_oracle_stops_a_creation_and_a_move(rpc, monkeypatch, field,
                                                                      word):
    """For a built-in competition, as before a submission: nothing is signed."""
    monkeypatch.setattr(deployments, "BUILT_IN", {999: {"updown": deployments.Deployment(
        COMPETITION, REGISTRY, scripted.TOKEN, 6, scripted.ENGINE, scripted.ORACLE)}})
    monkeypatch.setattr(deployments, "UPGRADES", {999: upgrade_state()})
    api = YiedlAPI("http://127.0.0.1:1", competition_type="updown",
                   signer=LocalKeySigner(DELEGATE_KEY))
    setattr(rpc, field, scripted.WALLET)
    for action in (api.create_subaccount, lambda: api.move(1, 2, 1)):
        with pytest.raises(SigningRefused, match=f"competition's {word} is now"):
            action()
    assert not rpc.raw


def test_a_node_behind_after_the_send_is_reported_not_raised(rpc, monkeypatch):
    """The transaction went through, but the node answers from before it: the creation gives
    its transaction and says the list has not grown yet; the move says the balances read are not
    the ones it makes. Neither raises after a send that succeeded."""
    monkeypatch.setattr(rpc, "_sent", lambda raw: None)  # the chain answers as before the send
    created = _api().create_subaccount()
    assert created["number"] is None and "did not grow by exactly one yet" in created["message"]
    moved = _api().move(1, 2, 3)
    assert moved["free"] == {1: Decimal(10), 2: Decimal(20)} and "node may be behind" in moved[
        "message"]
    assert len(rpc.raw) == 2


# ── Long lists of moves ───────────────────────────────────────────────────────────────────────

def test_a_long_list_is_split_into_transactions_of_at_most_15_said_before_sending(rpc, capsys):
    """31 moves: three transactions (15, 15, 1), in order, announced before the first is sent;
    the running balances are checked over the whole list first."""
    moves = [(1, 2, "0.1"), (2, 1, "0.1")] * 15 + [(1, 2, 1)]
    moved = _api().move_many(moves)
    assert "31 moves: 3 transactions of at most 15 moves" in capsys.readouterr().err
    assert len(rpc.raw) == 3 and moved["transactions"] == [
        "0x" + keccak(hexstr=raw).hex() for raw in rpc.raw]
    sizes = [len(decode(client.MOVE_BALANCES[1], data[4:])[0]) for _, data in _sent(rpc)]
    assert sizes == [15, 15, 1]
    assert moved["free"] == {1: Decimal(9), 2: Decimal(21)}
    assert api_module.MAX_MOVES_PER_TRANSACTION == 15


def test_a_transaction_refused_after_others_were_sent_names_them(rpc, monkeypatch):
    """The second transaction refused (a node lying about gas, say): the error says the first
    went through, by its hash."""
    real = rpc.__call__

    def second_refused(provider, method, params):
        if method == "eth_estimateGas" and rpc.raw:
            rpc.gas = 10**9
        return real(provider, method, params)

    monkeypatch.setattr(scripted.ScriptedRPC, "__call__", lambda self, *a: second_refused(*a))
    with pytest.raises(SigningRefused) as refused:
        _api().move_many([(1, 2, "0.1")] * 16)
    first = "0x" + keccak(hexstr=rpc.raw[0]).hex()
    assert len(rpc.raw) == 1
    assert f"1 of the 2 transactions were sent before this one: {first}" in refused.value.__notes__
