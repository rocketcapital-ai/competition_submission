"""A round the operator never finishes: the owner cancels it through its subaccount, and the stake
comes back, released by any key.

On the operations repository's local chain, as ``test_local_chain.py`` (skipped without
``YIEDL_V3_OPERATIONS_REPO``). The operator's side does nothing here: the clock is moved past the
round's evaluation deadline, which on this chain is anvil's to move. Aborting is the owner's,
through its subaccount, and is done by the test itself, as the website would. The round is aborted
while still open: an abort after some settlements were applied, which stand, is not covered here.
"""
import os

import pytest

from yiedl.v3 import ContractRefused

pytestmark = pytest.mark.skipif(
    not os.environ.get("YIEDL_V3_OPERATIONS_REPO"), reason="set YIEDL_V3_OPERATIONS_REPO to run"
)


def _refused(call) -> str:
    """The contract's name for why it refuses ``call``."""
    with pytest.raises(ContractRefused) as refused:
        call()
    return refused.value.error


def test_a_stuck_round_is_aborted_by_its_owner_and_the_stake_released_by_any_key(chain):
    """Too early and twice, each refused; in between, the way out."""
    alices, bobs = chain.create_subaccount("alice"), chain.create_subaccount("bob")
    chain.fund("alice", alices, 500)
    chain.fund("bob", bobs, 500)
    chain.link("alice", "charlie")
    chain.link("bob", "dave")
    charlie, dave = chain.api("charlie"), chain.api("dave")
    round_num = charlie.get_current_round()
    symbols = charlie.round_details(round_num).symbols
    for api in (charlie, dave):
        api.upload_predictions(predictions={symbols[0]: 0.2, symbols[1]: -0.1}, stake=200)

    # Before the abort nothing is released from a live round.
    assert _refused(lambda: charlie.release_stake(round_num)) == "NotAbortedPhase"

    w3 = chain.w3
    deadline = charlie.round_details(round_num).evaluation_deadline
    w3.provider.make_request("evm_setNextBlockTimestamp", [deadline + 1])
    w3.provider.make_request("evm_mine", [])
    chain.send("alice", chain.subaccount(alices).functions.abortChallenge(round_num))
    assert charlie.round_details(round_num).phase == "Aborted"
    assert charlie.get_current_round() is None  # an aborted round takes no submissions

    # The abort alone moves no stake. Each subaccount's comes back whole, to its free balance.
    assert charlie.get_balance() == {"free": 300, "locked": 200}
    tx = charlie.release_stake(round_num)
    assert w3.eth.get_transaction(tx)["to"] == chain.info["competition"]
    assert charlie.get_balance() == {"free": 500, "locked": 0}
    # A second release would be accepted by the contract and do nothing: the SDK sends none.
    sent = w3.eth.get_transaction_count(chain.address("charlie"))
    with pytest.raises(RuntimeError, match="has nothing locked in round"):
        charlie.release_stake(round_num)
    assert w3.eth.get_transaction_count(chain.address("charlie")) == sent
    assert dave.get_balance() == {"free": 300, "locked": 200}  # Alice's was hers only

    # Any key may send a release, straight to the competition: here Charlie's, for Bob's.
    tx = charlie.competition.release_aborted_stakes(round_num, [bobs])
    assert w3.eth.get_transaction(tx)["from"] == chain.address("charlie")
    assert dave.get_balance() == {"free": 500, "locked": 0}

    # Nothing was scored, and the owner can take all of it back.
    status = charlie.submission_status(round_num)
    assert (status["evaluated"], status["settled"]) == (False, False)
    before = chain.wallet_tokens("alice")
    chain.send("alice", chain.subaccount(alices).functions.withdraw(500 * 10**6))
    assert chain.wallet_tokens("alice") == before + 500
