"""What ``verify_round`` says about an invalidated submission and about a wrong published key,
on a chain made of plain objects: no node, no network."""
import json
from dataclasses import replace
from decimal import Decimal
from importlib import resources
from types import SimpleNamespace

import pytest
from eth_keys import keys
from web3.exceptions import BadResponseFormat, BlockNotFound, Web3RPCError, Web3ValidationError

from yiedl.v3 import RPCUnavailable, YiedlAPI, payload
from yiedl.v3.client import Round, SubmissionInfo
from yiedl.v3.crypto import OpenError, is_key_pair, seal

STAKER = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
OTHER_STAKER = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
ROUND = 7
SYMBOLS = ["BTC", "ETH", "SOL"]
SENT = {"BTC": 0.6, "ETH": -0.4}
ROUND_KEY = bytes([7]) * 32
OTHER_KEY = bytes([9]) * 32
# Block n is at time 1,000 + n. The submission is in block 100 and the deadline falls in block
# 200; the key is published in block ``key_block``, 20 blocks after the price window ends.
SENT_BLOCK, DEADLINE_BLOCK, KEY_BLOCK = 100, 200, 320
ZERO = {"score": 0}


def public(private_key: bytes) -> bytes:
    """The compressed public key, as the contract holds a round's."""
    return keys.PrivateKey(private_key).public_key.to_compressed_bytes()


def log(block: int, staker: str = STAKER, challenge: int = ROUND, **args) -> dict:
    """A log of ``staker``'s in ``challenge``, as web3 gives it."""
    return {"blockNumber": block, "args": {"challengeId": challenge, "staker": staker, **args}}


class Logs:
    """One event's logs, answering as web3's ``contract.events.X().get_logs`` does."""

    def __init__(self, entries=(), error=None):
        self.entries, self.error, self.queries = list(entries), error, []

    def __call__(self):
        return self

    def get_logs(self, from_block, to_block, argument_filters):
        """The entries in the block range that match the filters."""
        assert 0 <= from_block <= to_block and to_block - from_block < 1_000
        self.queries.append((from_block, to_block))
        if self.error is not None:
            raise self.error
        return [
            entry for entry in self.entries
            if from_block <= entry["blockNumber"] <= to_block
            and all(entry["args"][name] == value for name, value in argument_filters.items())
        ]


def make(  # pylint: disable=too-many-arguments,too-many-locals
    *, score=5 * 10**17, evaluated=True, phase="Settled", published=ROUND_KEY,
    sealed_to=ROUND_KEY, round_public=None, key_block=KEY_BLOCK, latest=5_000,
    invalidated=(), scored=(), times=None, invalidated_error=None, scored_error=None,
    tamper=None, blocks_fail_in_search=False,
):
    """The SDK over a round holding one submission from ``STAKER``. ``invalidated`` and
    ``scored`` are the ``SubmissionInvalidated`` and ``ParticipantScored`` logs on the chain;
    ``times`` gives some blocks another time than 1,000 + their number. ``tamper`` breaks the
    submission after its sealed key: its ``payload`` no longer decrypts, or its ``commitment``
    is another prediction's."""
    sealed = seal(STAKER, ROUND, payload.build(SENT, SYMBOLS), public(sealed_to),
                  assets=len(SYMBOLS))
    if tamper == "payload":
        broken = bytearray(sealed.encrypted_prediction)
        broken[30] ^= 1
        sealed = replace(sealed, encrypted_prediction=bytes(broken))
    elif tamper == "commitment":
        sealed = replace(sealed, submission_hash=bytes(31) + b"\x01")
    details = Round(
        id=ROUND, phase=phase, asset_ids=[0, 1, 2], symbols=SYMBOLS,
        public_key=public(ROUND_KEY) if round_public is None else round_public,
        submission_deadline=1_000 + DEADLINE_BLOCK, price_reference_start=1_000,
        price_reference_end=1_000 + key_block - 20, evaluation_deadline=1_000 + key_block + 900,
        submitters=1,
    )
    held = SubmissionInfo(
        submission_hash=sealed.submission_hash, request_id=sealed.request_id,
        stake=200 * 10**6, locked_stake=0, score=score, settlement=0,
        evaluated=evaluated, settled=evaluated and phase == "Settled",
    )
    events = SimpleNamespace(
        Submission=Logs([log(
            SENT_BLOCK, submissionHash=sealed.submission_hash,
            encryptedSymmetricKey=sealed.sealed_key,
            encryptedPayload=sealed.encrypted_prediction, requestId=sealed.request_id,
        )]),
        AdminPrivateKeyRevealed=Logs([{"blockNumber": key_block, "args": {
            "challengeId": ROUND, "adminPrivateKey": published,
        }}]),
        SubmissionInvalidated=Logs(invalidated, invalidated_error),
        ParticipantScored=Logs(scored, scored_error),
    )

    def get_block(number: int) -> dict:
        assert number >= 0
        if blocks_fail_in_search and scans(events):
            raise BlockNotFound(f"Block with id: {number} not found.")
        return {"timestamp": (times or {}).get(number, 1_000 + number)}

    eth = SimpleNamespace(block_number=latest, get_block=get_block)
    api = YiedlAPI.__new__(YiedlAPI)
    api._address = STAKER  # pylint: disable=protected-access  # the subaccount, as chosen
    api._decimals = 6  # pylint: disable=protected-access
    api.competition = SimpleNamespace(
        contract=SimpleNamespace(events=events), w3=SimpleNamespace(eth=eth),
        round=lambda _round: details, submission=lambda _round, _staker: held,
    )
    return api, events


def scans(events) -> int:
    """How many log queries looked for how the submission was evaluated."""
    return len(events.SubmissionInvalidated.queries) + len(events.ParticipantScored.queries)


# ── Invalidation ───────────────────────────────────────────────────────────────────────────────

def test_a_scored_submission_opens_and_was_not_invalidated():
    """The ordinary case reads no further logs: a score that is not 0 says enough."""
    api, events = make()
    result = api.verify_round(ROUND)
    assert result["opens"] is True
    assert result["predictions"] == {"BTC": Decimal("0.6"), "ETH": Decimal("-0.4"), "SOL": 0}
    assert result["published_key_is_the_rounds"] is True
    assert result["invalidated"] is False and "note" not in result
    assert (result["score"], result["stake"]) == (Decimal("0.5"), 200)
    assert scans(events) == 0 and "invalidated_unknown" not in result


def test_a_losing_score_was_not_invalidated_either():
    """Below 0 is as far from an invalidation's exact 0 as above it."""
    api, events = make(score=-3 * 10**17)
    result = api.verify_round(ROUND)
    assert result["score"] == Decimal("-0.3") and result["invalidated"] is False
    assert scans(events) == 0


def test_a_sound_submission_the_operator_invalidated_is_flagged():
    """It opens and matches its commitment, and was invalidated all the same: said in words,
    not left looking like a score of 0."""
    api, _ = make(**ZERO, invalidated=[log(KEY_BLOCK + 10, reason=1)])
    result = api.verify_round(ROUND)
    assert result["opens"] is True and result["score"] == 0
    assert result["invalidated"] is True
    assert result["invalidation_reason"] == OpenError.REASONS[1]
    assert "although it opens" in result["note"]


def test_a_submission_that_does_not_open_and_was_invalidated_for_that_needs_no_note():
    """The ordinary, rightful invalidation: both say the same thing."""
    api, _ = make(**ZERO, sealed_to=OTHER_KEY, invalidated=[log(KEY_BLOCK + 1, reason=0)])
    result = api.verify_round(ROUND)
    assert result["opens"] is False and result["reason"] == OpenError.REASONS[0]
    assert result["published_key_is_the_rounds"] is True
    assert result["invalidated"] is True
    assert result["invalidation_reason"] == OpenError.REASONS[0] and "note" not in result


def test_an_invalidation_for_another_reason_than_the_check_finds_is_noted():
    """The submission fails on its sealed key here; the operator said its commitment."""
    api, _ = make(**ZERO, sealed_to=OTHER_KEY, invalidated=[log(KEY_BLOCK + 1, reason=2)])
    result = api.verify_round(ROUND)
    assert result["reason"] == OpenError.REASONS[0]
    assert result["invalidation_reason"] == OpenError.REASONS[2]
    assert "not the one this check finds" in result["note"]


def test_a_reason_the_sdk_does_not_know_is_given_by_number():
    """A later operator may use a reason this SDK has no words for."""
    api, _ = make(**ZERO, invalidated=[log(KEY_BLOCK, reason=9)])
    assert api.verify_round(ROUND)["invalidation_reason"] == "reason 9"


def test_a_true_score_of_zero_is_told_by_the_record_of_scoring_it():
    """``ParticipantScored`` right after the key: "not invalidated", on evidence, in one page,
    however long ago the round was and however far its key is from its deadline."""
    api, events = make(**ZERO, key_block=600_000, latest=3_000_000,
                       scored=[log(600_003, score=0)])
    result = api.verify_round(ROUND)
    assert result["opens"] is True and result["invalidated"] is False and "note" not in result
    assert scans(events) == 2


def test_no_record_found_is_unknown_never_no():
    """A provider that is behind, or has dropped the logs, shows neither record. Every block
    was read, and still the answer is "cannot tell"."""
    api, events = make(**ZERO)
    result = api.verify_round(ROUND)
    assert result["opens"] is True and result["invalidated"] is None and "note" not in result
    assert result["invalidated_unknown"].startswith("the RPC shows no record of it")
    assert api.verify_round(ROUND, max_pages=10_000)["invalidated"] is None  # more cannot help
    read = events.SubmissionInvalidated.queries
    assert max(high for _, high in read) == 5_000 and min(low for low, _ in read) == DEADLINE_BLOCK


@pytest.mark.parametrize("record, verdict", [("scored", False), ("invalidated", True)])
def test_the_search_stops_at_max_pages_and_says_unknown(record, verdict):
    """The last block of the last page is read; the one after it is not."""
    inside, outside = KEY_BLOCK + 2 * 1_000 - 1, KEY_BLOCK + 2 * 1_000
    api, _ = make(**ZERO, latest=KEY_BLOCK + 9_000, **{record: [log(inside, reason=1)]})
    assert api.verify_round(ROUND, max_pages=2)["invalidated"] is verdict
    api, _ = make(**ZERO, latest=KEY_BLOCK + 9_000, **{record: [log(outside, reason=1)]})
    short = api.verify_round(ROUND, max_pages=2)
    assert short["invalidated"] is None
    assert short["invalidated_unknown"] == "no record of it found within max_pages"
    assert api.verify_round(ROUND, max_pages=3)["invalidated"] is verdict


def test_an_invalidation_sent_before_the_key_is_found_too():
    """The contract allows one from the deadline on, so the search also goes back from the key:
    to the deadline's own block, and no further than ``max_pages`` reach."""
    for block in (KEY_BLOCK - 1, DEADLINE_BLOCK + 5, DEADLINE_BLOCK):
        api, _ = make(**ZERO, invalidated=[log(block, reason=0)])
        assert api.verify_round(ROUND)["invalidated"] is True, block
    far, _ = make(**ZERO, key_block=600_000, latest=600_100,
                  invalidated=[log(DEADLINE_BLOCK + 5, reason=0)])
    unreached = far.verify_round(ROUND)
    assert unreached["invalidated"] is None
    assert unreached["invalidated_unknown"] == "no record of it found within max_pages"
    # The pages forwards run out before the latest block: the search still goes back.
    api, _ = make(**ZERO, latest=KEY_BLOCK + 50_000, invalidated=[log(KEY_BLOCK - 5, reason=0)])
    assert api.verify_round(ROUND, max_pages=2)["invalidated"] is True
    # The key in the very next block after the deadline's: one block to read back, and it is.
    api, _ = make(**ZERO, key_block=DEADLINE_BLOCK + 1,
                  invalidated=[log(DEADLINE_BLOCK, reason=0)])
    assert api.verify_round(ROUND)["invalidated"] is True
    # Somebody else's scoring after the key is not this staker's: the search goes on back.
    api, _ = make(**ZERO, invalidated=[log(KEY_BLOCK - 5, reason=0)],
                  scored=[log(KEY_BLOCK + 1, staker=OTHER_STAKER, score=0)])
    assert api.verify_round(ROUND)["invalidated"] is True


def test_the_walk_back_over_blocks_of_one_second_stops_at_block_0():
    """Every block from 0 is at the deadline's second: block 0 it is, and nothing below."""
    api, _ = make(times={0: 5, 1: 5, 2: 5, 3: 5})
    assert api._first_block_at(5, 3) == 0  # pylint: disable=protected-access
    assert api._first_block_at(6, 3) == 3  # pylint: disable=protected-access


def test_an_invalidation_in_an_earlier_block_at_the_deadlines_own_second_is_found():
    """Two blocks share the deadline's time: the round can be closed, and a submission
    invalidated, in the first of them."""
    api, _ = make(**ZERO, times={DEADLINE_BLOCK - 1: 1_000 + DEADLINE_BLOCK},
                  invalidated=[log(DEADLINE_BLOCK - 1, reason=0)])
    assert api.verify_round(ROUND)["invalidated"] is True


def test_other_stakers_and_other_rounds_records_are_not_this_submissions():
    """Their logs sit in the same blocks and change nothing."""
    api, _ = make(**ZERO, scored=[log(KEY_BLOCK + 2, score=0)], invalidated=[
        log(KEY_BLOCK + 1, staker=OTHER_STAKER, reason=1),
        log(KEY_BLOCK + 1, challenge=ROUND + 1, reason=1),
    ])
    assert api.verify_round(ROUND)["invalidated"] is False
    api, _ = make(**ZERO, invalidated=[log(KEY_BLOCK + 2, reason=1)], scored=[
        log(KEY_BLOCK + 1, staker=OTHER_STAKER, score=0),
        log(KEY_BLOCK + 1, challenge=ROUND + 1, score=0),
    ])
    assert api.verify_round(ROUND)["invalidated"] is True
    # The staker's own scoring in another round, a page before this round's invalidation.
    api, _ = make(**ZERO, latest=9_000, scored=[log(KEY_BLOCK + 5, challenge=ROUND + 1, score=0)],
                  invalidated=[log(KEY_BLOCK + 1_500, reason=1)])
    assert api.verify_round(ROUND)["invalidated"] is True
    # Before the key, too: another staker's invalidation, and this staker's in another round.
    for foreign in (log(KEY_BLOCK - 5, staker=OTHER_STAKER, reason=0),
                    log(KEY_BLOCK - 6, challenge=ROUND - 1, reason=0)):
        api, _ = make(**ZERO, invalidated=[foreign])
        assert api.verify_round(ROUND)["invalidated"] is None, foreign


def test_an_invalidated_submission_in_an_aborted_round_is_still_invalidated():
    """Aborted only settles the question for a submission that was never evaluated."""
    api, _ = make(**ZERO, phase="Aborted", invalidated=[log(KEY_BLOCK + 1, reason=1)])
    assert api.verify_round(ROUND)["invalidated"] is True


def test_a_submission_not_yet_evaluated_may_still_be_invalidated():
    """While the round is being evaluated the answer is "cannot tell yet"; once it was aborted
    unevaluated, the contract can no longer invalidate it."""
    api, events = make(**ZERO, evaluated=False, phase="Evaluating", sealed_to=OTHER_KEY)
    result = api.verify_round(ROUND)
    assert result["opens"] is False and result["invalidated"] is None
    assert result["invalidated_unknown"] == "not evaluated yet"
    api, aborted = make(**ZERO, evaluated=False, phase="Aborted")
    result = api.verify_round(ROUND)
    assert result["invalidated"] is False and result["score"] is None
    assert "invalidated_unknown" not in result
    assert scans(events) == scans(aborted) == 0


def test_a_failed_search_keeps_what_was_opened():
    """The RPC refuses the extra log queries: the predictions and score still come back."""
    refusals = [
        {"invalidated_error": RPCUnavailable("the RPC did not answer eth_getLogs: HTTP 429")},
        {"scored_error": Web3RPCError("query returned more than 10000 results")},
        {"scored_error": BadResponseFormat("the response was not a JSON-RPC answer")},
        {"blocks_fail_in_search": True},
    ]
    for refusal in refusals:
        api, _ = make(**ZERO, **refusal)
        result = api.verify_round(ROUND)
        assert result["opens"] is True and result["predictions"]["BTC"] == Decimal("0.6")
        assert result["invalidated"] is None and "note" not in result
        assert result["invalidated_unknown"] == "the RPC refused the search", refusal


def test_a_mistake_in_the_search_itself_is_not_passed_off_as_unknown():
    """A wrong event or argument name is web3's validation error, not the RPC's refusal: it
    must come out, or the answer would be "cannot tell" for ever."""
    api, _ = make(**ZERO, scored_error=Web3ValidationError("no such argument"))
    with pytest.raises(Web3ValidationError):
        api.verify_round(ROUND)


def test_the_packaged_abi_has_the_events_and_arguments_the_search_names():
    """The other tests use made-up events; this holds their names to the contract's."""
    path = resources.files("yiedl").joinpath("json_interfaces/v3/YiedlCompetition.json")
    abi = json.loads(path.read_text())
    abi = abi["abi"] if isinstance(abi, dict) else abi
    events = {entry["name"]: entry["inputs"] for entry in abi if entry["type"] == "event"}
    for name in ("SubmissionInvalidated", "ParticipantScored"):
        indexed = {arg["name"] for arg in events[name] if arg["indexed"]}
        assert indexed == {"challengeId", "staker"}, name
    assert "reason" in {arg["name"] for arg in events["SubmissionInvalidated"]}


# ── The published key ──────────────────────────────────────────────────────────────────────────

def test_a_wrong_published_key_is_not_the_submissions_fault():
    """The key published is not the round's, and nothing sealed to the round opens with it."""
    api, _ = make(published=OTHER_KEY)
    result = api.verify_round(ROUND)
    assert result["opens"] is False
    assert result["published_key_is_the_rounds"] is False
    assert "If that public key is right, the operator published the wrong key" in result["reason"]
    assert "fault" not in result["reason"]  # nothing here shows the submission itself is sound
    assert result["invalidated"] is False and "note" not in result


@pytest.mark.parametrize("tamper, reason", [("payload", 1), ("commitment", 2)])
def test_a_submission_broken_past_its_sealed_key_is_never_laid_at_the_keys_door(tamper, reason):
    """The sealed key opens with the published key; what fails is the submission's own. The
    public key the RPC gives not fitting does not change whose fault that is."""
    api, _ = make(**ZERO, tamper=tamper, round_public=public(OTHER_KEY),
                  invalidated=[log(KEY_BLOCK + 1, reason=reason)])
    result = api.verify_round(ROUND)
    assert result["opens"] is False and result["reason"] == OpenError.REASONS[reason]
    assert result["published_key_is_the_rounds"] is False
    assert result["invalidation_reason"] == OpenError.REASONS[reason]
    assert result["note"] == "it was invalidated, and the published key is not the round's"


def test_an_unusable_round_public_key_blames_no_key_when_the_submission_does_not_open():
    """Whether the published key is the round's cannot be told, so nothing is said of it."""
    api, _ = make(sealed_to=OTHER_KEY, round_public=b"\x02" + bytes(32))
    result = api.verify_round(ROUND)
    assert result["published_key_is_the_rounds"] is None
    assert result["opens"] is False and result["reason"] == OpenError.REASONS[0]


def test_every_note_that_applies_is_given():
    """Opens, invalidated, and the public key does not fit: three things to raise."""
    api, _ = make(**ZERO, round_public=public(OTHER_KEY),
                  invalidated=[log(KEY_BLOCK + 1, reason=1)])
    result = api.verify_round(ROUND)
    assert result["opens"] is True and result["invalidated"] is True
    for part in ("opens with the published key, but", "although it opens",
                 "invalidated, and the published key is not the round's"):
        assert part in result["note"], part


def test_a_wrong_published_key_with_an_invalidation_is_noted():
    """Invalidated under a key that is not the round's: the clearest case to raise."""
    api, _ = make(**ZERO, published=OTHER_KEY, invalidated=[log(KEY_BLOCK + 1, reason=0)])
    result = api.verify_round(ROUND)
    assert result["opens"] is False and result["invalidated"] is True
    assert "invalidated, and the published key is not the round's" in result["note"]


def test_a_public_key_that_does_not_fit_a_submission_that_opens_blames_nobody():
    """The RPC now gives another public key for the round, yet the submission opens with the
    published key and matches its commitment: it is reported as open, with a note."""
    api, _ = make(round_public=public(OTHER_KEY))
    result = api.verify_round(ROUND)
    assert result["opens"] is True and result["predictions"]["ETH"] == Decimal("-0.4")
    assert result["published_key_is_the_rounds"] is False
    assert "opens with the published key" in result["note"]


def test_a_submission_sealed_to_another_key_is_the_submissions_fault():
    """The published key is the round's, and the submission was sealed to some other key."""
    api, _ = make(sealed_to=OTHER_KEY)
    result = api.verify_round(ROUND)
    assert result["opens"] is False
    assert result["published_key_is_the_rounds"] is True
    assert result["reason"] == OpenError.REASONS[0] and "note" not in result


def test_an_unusable_round_public_key_is_reported_as_unknown():
    """If what the RPC gives as the round's public key is no key, the check cannot be made;
    the submission is still opened with the published key."""
    api, _ = make(round_public=b"\x02" + bytes(32))
    result = api.verify_round(ROUND)
    assert result["published_key_is_the_rounds"] is None
    assert result["opens"] is True and "note" not in result


def test_is_key_pair():
    """True only for the private half; a malformed private key is simply not it."""
    assert is_key_pair(ROUND_KEY, public(ROUND_KEY)) is True
    assert is_key_pair(OTHER_KEY, public(ROUND_KEY)) is False
    for bad in (b"", bytes(31), bytes(32), b"\xff" * 32, bytes(64)):
        assert is_key_pair(bad, public(ROUND_KEY)) is False
    with pytest.raises(ValueError):
        is_key_pair(ROUND_KEY, b"\x02" + bytes(32))
