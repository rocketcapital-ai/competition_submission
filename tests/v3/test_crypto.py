"""Sealing and opening submissions in the compact format, checked against the vectors sealed by
the operator's code (``sealed_by_operator.json``, a byte-identical copy of the operator's) and by
this SDK for it (``sealed_by_sdk.json``, written by ``make_vectors.py``)."""
import json
from pathlib import Path

import pytest
from Crypto.Cipher import ChaCha20_Poly1305
from make_vectors import entries_plain, old_format, seal_plain  # pylint: disable=import-error
from eth_utils import keccak

from yiedl.v3 import crypto
from yiedl.v3.crypto import (
    INT128_MAX,
    INT128_MIN,
    SEALED_KEY_LEN,
    OpenError,
    SealCheckFailed,
    SealedSubmission,
    check_before_sending,
    MISSING,
    decrypt_prediction,
    encrypted_length,
    expand,
    held_assets,
    held_entries,
    held_in,
    open_sealed,
    seal,
    sealed_key_problem,
    submission_hash,
)


_VECTORS = Path(__file__).parent / "vectors"
OPERATOR = json.loads((_VECTORS / "sealed_by_operator.json").read_text(encoding="utf-8"))
SDK = json.loads((_VECTORS / "sealed_by_sdk.json").read_text(encoding="utf-8"))
PRIVATE = bytes.fromhex(OPERATOR["challenge_private_key"][2:])
PUBLIC = bytes.fromhex(OPERATOR["challenge_public_key"][2:])
STAKER = "0x" + "11" * 20
E18 = 10**18


def _unhex(text: str) -> bytes:
    return bytes.fromhex(text[2:])


def _sealed(case) -> SealedSubmission:
    return SealedSubmission(
        submission_hash=_unhex(case["submission_hash"]),
        sealed_key=_unhex(case["sealed_key"]),
        encrypted_prediction=_unhex(case["encrypted_prediction"]),
        request_id=_unhex(case["request_id"]),
    )


def _gives_what_it_expects(case):
    """A case of either file opens, or fails with its reason, as its ``expect`` says."""
    sealed = _sealed(case)
    assert len(sealed.encrypted_prediction) == encrypted_length(case["entry_count"])
    entries = [(position, int(value)) for position, value in case["entries"]]
    assert len(entries) == case["entry_count"]
    opening = (PRIVATE, case["staker"], case["challenge_id"], sealed, case["assets"])
    if case["expect"] == "opens":
        prediction = [int(v) for v in case["prediction"]]
        assert len(prediction) == case["assets"]
        assert open_sealed(*opening) == prediction
        assert expand(entries, case["assets"]) == prediction
    else:
        assert case["expect"].startswith("invalid: reason ") and case["prediction"] is None
        with pytest.raises(OpenError) as failed:
            open_sealed(*opening)
        assert failed.value.reason == int(case["expect"].rsplit(" ", 1)[1])


def test_both_vector_files_share_the_key_and_the_rules():
    """The operator's file and the SDK's are made with the same challenge key and rules."""
    for key in ("format", "rules", "challenge_private_key", "challenge_public_key"):
        assert SDK[key] == OPERATOR[key]


@pytest.mark.parametrize("case", OPERATOR["submissions"], ids=lambda c: c["name"])
def test_opens_what_the_operator_sealed(case):
    """Each case sealed by the operator's code opens here to its full list, or fails with the
    operator's reason."""
    _gives_what_it_expects(case)


def test_the_operators_cases_are_all_there():
    """Eight open; the rest fail with reasons 1, 1, 1, 1, 1, 2, 0, in that order."""
    expects = [c["expect"] for c in OPERATOR["submissions"]]
    assert expects.count("opens") == 8 and len(expects) == 15
    assert [int(e[-1]) for e in expects if e != "opens"] == [1, 1, 1, 1, 1, 2, 0]


@pytest.mark.parametrize("case", SDK["submissions"], ids=lambda c: c["name"])
def test_our_vectors_give_what_they_say(case):
    """The vectors handed to the operator open, or fail, as they say the operator's code must; the
    ones ``seal`` wrote list only the held assets, in increasing position."""
    _gives_what_it_expects(case)
    if not case["name"].startswith(("valid:", "invalid:")):
        prediction = [int(v) for v in case["prediction"]]
        assert [tuple(e) for e in case["entries"]] == [
            (p, str(v)) for p, v in held_entries(prediction)]


def test_seal_then_open():
    """What is sealed opens to the same values, extremes included; only the held assets are
    written."""
    prediction = [E18 // 2, -E18 // 3, 0, INT128_MAX, INT128_MIN]
    sealed = seal(STAKER, 7, prediction, PUBLIC, assets=len(prediction))
    assert open_sealed(PRIVATE, STAKER, 7, sealed, 5) == prediction
    assert len(sealed.encrypted_prediction) == 18 * 4 + 28


def test_two_seals_of_one_prediction_differ():
    """Each seal uses a fresh key and nonce; only the commitment repeats."""
    first, second = seal(STAKER, 7, [1, 2, 3], PUBLIC, assets=3), seal(STAKER, 7, [1, 2, 3], PUBLIC, assets=3)
    assert first.submission_hash == second.submission_hash
    assert first.sealed_key != second.sealed_key
    assert first.encrypted_prediction != second.encrypted_prediction


def test_commitment_is_the_contracts_packed_encoding():
    """keccak256(abi.encodePacked(staker, challengeId, requestId, int128[])): array elements are
    padded to 32 bytes, negative ones sign-extended."""
    request = bytes(range(32))
    packed = bytes.fromhex("11" * 20) + (5).to_bytes(4, "big") + request
    packed += (3).to_bytes(32, "big") + (2**256 - 2).to_bytes(32, "big")
    assert submission_hash(STAKER, 5, request, [3, -2]) == keccak(packed)


def test_commitment_binds_staker_round_and_request():
    """A sealed submission is of no use to another staker, round or request."""
    base = submission_hash(STAKER, 5, bytes(32), [1, 2])
    assert submission_hash("0x" + "22" * 20, 5, bytes(32), [1, 2]) != base
    assert submission_hash(STAKER, 6, bytes(32), [1, 2]) != base
    assert submission_hash(STAKER, 5, bytes([1]) * 32, [1, 2]) != base
    assert submission_hash(STAKER, 5, bytes(32), [2, 1]) != base


def _changed(data: bytes, index: int) -> bytes:
    return data[:index] + bytes([data[index] ^ 1]) + data[index + 1:]


def test_each_failure_has_the_operators_reason():
    """The three ways a submission fails to open carry the contract's invalidation reasons."""
    sealed = seal(STAKER, 7, [1, 2, 3], PUBLIC, assets=3)

    def with_(**changes):
        fields = {
            "submission_hash": sealed.submission_hash,
            "sealed_key": sealed.sealed_key,
            "encrypted_prediction": sealed.encrypted_prediction,
        }
        return SealedSubmission(**{**fields, **changes})

    with pytest.raises(OpenError) as bad_key:
        open_sealed(PRIVATE, STAKER, 7, with_(sealed_key=_changed(sealed.sealed_key, 70)), 3)
    assert bad_key.value.reason == 0
    with pytest.raises(OpenError) as bad_payload:
        changed = _changed(sealed.encrypted_prediction, 20)
        open_sealed(PRIVATE, STAKER, 7, with_(encrypted_prediction=changed), 3)
    assert bad_payload.value.reason == 1
    with pytest.raises(OpenError) as bad_commitment:
        open_sealed(PRIVATE, STAKER, 8, sealed, 3)
    assert bad_commitment.value.reason == 2
    for broken in (_changed(sealed.sealed_key, 5), sealed.sealed_key[:10], b""):
        with pytest.raises(OpenError) as bad_key:
            open_sealed(PRIVATE, STAKER, 7, with_(sealed_key=broken), 3)
        assert bad_key.value.reason == 0
    with pytest.raises(OpenError) as wrong_challenge_key:
        open_sealed(bytes([9]) * 32, STAKER, 7, sealed, 3)
    assert wrong_challenge_key.value.reason == 0


def test_values_outside_int128_are_refused():
    """Nothing that cannot be an int128 is sealed."""
    with pytest.raises(ValueError):
        seal(STAKER, 7, [INT128_MAX + 1], PUBLIC, assets=1)
    with pytest.raises(TypeError):
        seal(STAKER, 7, [0.5], PUBLIC, assets=1)
    with pytest.raises(TypeError):
        seal(STAKER, 7, [True], PUBLIC, assets=1)


def test_sealed_keys_have_the_operators_length():
    """Every sealed key, ours and the operator's, is the 137 bytes the operator checks."""
    assert SEALED_KEY_LEN == 137
    assert len(seal(STAKER, 7, [1, 2, 3], PUBLIC, assets=3).sealed_key) == SEALED_KEY_LEN
    for case in OPERATOR["submissions"] + SDK["submissions"]:
        assert sealed_key_problem(_unhex(case["sealed_key"])) is None


def test_sealed_key_problems_are_seen_before_sending():
    """A sealed key of the wrong length, or not starting with a curve point, will not open: it is
    reason 0 before sending, and the operator's opening agrees."""
    sealed = seal(STAKER, 7, [1, 2, 3], PUBLIC, assets=3)
    not_a_point = b"\x04" + b"\xff" * 64 + sealed.sealed_key[65:]
    for broken in (sealed.sealed_key[:-1], sealed.sealed_key + b"\0", b"", not_a_point):
        assert sealed_key_problem(broken)
        with pytest.raises(OpenError) as opened:
            open_sealed(PRIVATE, STAKER, 7, SealedSubmission(
                sealed.submission_hash, broken, sealed.encrypted_prediction), 3)
        assert opened.value.reason == 0


def _sealed_with_key(prediction, staker=STAKER, challenge=7):
    """A sealed submission and its payload key, as ``seal`` makes them inside."""
    key = bytes(range(32))
    return SealedSubmission(
        submission_hash=submission_hash(staker, challenge, bytes(32), prediction),
        sealed_key=seal(staker, challenge, prediction, PUBLIC,
                        assets=len(prediction)).sealed_key,
        encrypted_prediction=crypto.encrypt_prediction(prediction, key),
    ), key


def test_the_check_before_sending_gives_the_operators_reason():
    """What would fail the operator's opening fails here first, with the same reason; what passes
    here opens there."""
    prediction = [E18 // 2, -E18 // 2, 0]
    good, key = _sealed_with_key(prediction)
    check_before_sending(good, key, STAKER, 7, prediction)

    cases = [
        (SealedSubmission(good.submission_hash, good.sealed_key[:100],
                          good.encrypted_prediction), key, STAKER, 7, prediction, 0),
        (SealedSubmission(good.submission_hash, good.sealed_key,
                          _changed(good.encrypted_prediction, 20)), key, STAKER, 7, prediction, 1),
        (good, bytes(32), STAKER, 7, prediction, 1),
        (good, key, STAKER, 7, [1, 2, 3], 2),
        (good, key, STAKER, 8, prediction, 2),
        (good, key, "0x" + "22" * 20, 7, prediction, 2),
        (SealedSubmission(bytes(32), good.sealed_key, good.encrypted_prediction),
         key, STAKER, 7, prediction, 2),
    ]
    for sealed, payload_key, staker, challenge, values, reason in cases:
        with pytest.raises(SealCheckFailed) as failed:
            check_before_sending(sealed, payload_key, staker, challenge, values)
        assert failed.value.reason == reason
        assert isinstance(failed.value, OpenError) and "nothing was sent" in str(failed.value)


def test_seal_refuses_what_it_did_not_seal_right(monkeypatch):
    """If encryption went wrong inside ``seal``, nothing is returned to be sent."""
    real = crypto.encrypt_prediction
    monkeypatch.setattr(crypto, "encrypt_prediction",
                        lambda prediction, key: _changed(real(prediction, key), 13))
    with pytest.raises(SealCheckFailed) as failed:
        seal(STAKER, 7, [1, 2, 3], PUBLIC, assets=3)
    assert failed.value.reason == 1
    monkeypatch.setattr(crypto, "encrypt_prediction",
                        lambda prediction, key: real([v + 1 for v in prediction], key))
    with pytest.raises(SealCheckFailed) as failed:
        seal(STAKER, 7, [1, 2, 3], PUBLIC, assets=3)
    assert failed.value.reason == 2


# ── The compact format ──────────────────────────────────────────────────────────────────────────

def _encrypted(plain: bytes, key: bytes) -> bytes:
    nonce = bytes(12)
    ciphertext, tag = ChaCha20_Poly1305.new(key=key, nonce=nonce).encrypt_and_digest(plain)
    return nonce + ciphertext + tag


def _written(plain: bytes, prediction, key=bytes(range(32))):
    """A submission with this plaintext, its commitment that of ``prediction``, and its key."""
    good, _ = _sealed_with_key([1] * len(prediction))
    return SealedSubmission(submission_hash(STAKER, 7, bytes(32), prediction), good.sealed_key,
                            _encrypted(plain, key)), key


def test_the_length_rule_is_the_contracts():
    """18 bytes per held asset plus 28, with at least one held: the contract's rule at submit."""
    assert [held_in(n) for n in (0, 28, 45, 46, 47, 63, 64, 18 * 200 + 28)] == [
        None, None, None, 1, None, None, 2, 200]
    assert encrypted_length(1) == 46 and encrypted_length(20) == 388


def test_only_the_held_assets_are_written_in_increasing_position():
    """Zeros are left out; everything else, MISSING and the extremes included, is written."""
    prediction = [0, E18, 0, MISSING, INT128_MAX, 0, INT128_MIN, -1]
    assert held_entries(prediction) == [(1, E18), (3, MISSING), (4, INT128_MAX),
                                        (6, INT128_MIN), (7, -1)]
    sealed = seal(STAKER, 7, prediction, PUBLIC, assets=len(prediction))
    assert len(sealed.encrypted_prediction) == 18 * 5 + 28
    assert open_sealed(PRIVATE, STAKER, 7, sealed, 8) == prediction


def test_nothing_held_is_position_zero_value_zero():
    """The contract refuses an empty prediction, so holding nothing is one entry: position 0,
    value 0. It opens to all zeros."""
    for assets in (1, 3, 200):
        prediction = [0] * assets
        assert held_entries(prediction) == [(0, 0)] and held_assets(prediction) == 1
        sealed = seal(STAKER, 7, prediction, PUBLIC, assets=len(prediction))
        assert len(sealed.encrypted_prediction) == 46
        assert open_sealed(PRIVATE, STAKER, 7, sealed, assets) == prediction


@pytest.mark.parametrize("assets", [9, 18, 27])
def test_rounds_whose_old_length_is_legal_never_get_the_old_format(assets):
    """With 9 assets (or any multiple of 9), the old format's 16 bytes per asset plus 28 is also a
    legal compact length, so the contract would take it: the SDK never writes it, and if it were
    written the check before sending and the operator both refuse it."""
    prediction = [(-1) ** i * E18 // assets for i in range(assets)]
    old = 16 * assets + 28
    assert held_in(old) == assets * 8 // 9  # the contract's length rule takes it
    sealed = seal(STAKER, 7, prediction, PUBLIC, assets=len(prediction))
    assert len(sealed.encrypted_prediction) == 18 * assets + 28 != old
    assert open_sealed(PRIVATE, STAKER, 7, sealed, assets) == prediction

    written, key = _written(old_format(prediction), prediction)
    assert len(written.encrypted_prediction) == old
    with pytest.raises(SealCheckFailed) as failed:
        check_before_sending(written, key, STAKER, 7, prediction)
    assert failed.value.reason == 1
    with pytest.raises(ValueError):
        decrypt_prediction(written.encrypted_prediction, key, assets)


@pytest.mark.parametrize("entries, assets, problem", [
    ([(1, 5), (1, 5)], 3, "listed twice"),
    ([(1, 5), (2, 6), (1, 7)], 3, "listed twice"),
    ([(3, 5)], 3, "outside"),
    ([(0, 5), (65535, 1)], 3, "outside"),
])
def test_repeated_or_outside_positions_are_reason_1(entries, assets, problem):
    """What the operator cannot expand it invalidates with reason 1; the check before sending says
    so first."""
    with pytest.raises(ValueError, match=problem):
        expand(entries, assets)
    prediction = [5] * assets
    written, key = _written(entries_plain(entries), prediction)
    with pytest.raises(SealCheckFailed, match=problem) as failed:
        check_before_sending(written, key, STAKER, 7, prediction)
    assert failed.value.reason == 1
    with pytest.raises(ValueError):
        decrypt_prediction(written.encrypted_prediction, key, assets)


@pytest.mark.parametrize("entries, prediction", [
    ([(2, 5), (0, -5)], [-5, 0, 5]),  # out of order
    ([(0, 0), (1, 7)], [0, 7, 0]),  # a zero listed
    ([(0, 0), (2, 0)], [0, 0, 0]),  # nothing held, with a second zero listed
])
def test_entries_the_operator_takes_but_this_sdk_never_writes(entries, prediction):
    """The operator expands entries in any order, and takes a listed zero; this SDK writes neither,
    and refuses to send them, without calling it an invalidation."""
    written, key = _written(entries_plain(entries), prediction)
    assert decrypt_prediction(written.encrypted_prediction, key, len(prediction)) == prediction
    with pytest.raises(ValueError, match="not written as this SDK writes it") as refused:
        check_before_sending(written, key, STAKER, 7, prediction)
    assert not isinstance(refused.value, OpenError)


def test_a_partial_entry_does_not_decrypt():
    """A plaintext that is not whole entries does not open (reason 1)."""
    written, key = _written(entries_plain([(0, 5)]) + b"\0", [5])
    with pytest.raises(SealCheckFailed) as failed:
        check_before_sending(written, key, STAKER, 7, [5])
    assert failed.value.reason == 1


def test_a_prediction_with_no_assets_or_too_many_is_refused():
    """Every challenge has at least one asset, and positions are 2 bytes."""
    with pytest.raises(ValueError, match="has none"):
        seal(STAKER, 7, [], PUBLIC, assets=0)
    with pytest.raises(ValueError, match="at most 65536"):
        held_entries([0] * (2**16 + 1))
    assert held_entries([0] * (2**16 - 1) + [1]) == [(2**16 - 1, 1)]


def test_the_edge_case_vectors_are_sealed_as_they_say():
    """seal_plain, used for the edge cases, seals exactly the plaintext given."""
    sealed = seal_plain(STAKER, 7, bytes(32), entries_plain([(1, 9)]), PUBLIC, [0, 9])
    assert open_sealed(PRIVATE, STAKER, 7, sealed, 2) == [0, 9]


@pytest.mark.parametrize("assets", [3, 1, 0, -1])
def test_no_entry_or_no_asset_is_reason_1(assets):
    """An empty plaintext, or a challenge of fewer than one asset, opens to nothing: reason 1, as
    the operator gives it. Before sending, an empty plaintext is refused too."""
    written, key = _written(b"", [0, 0, 0])
    with pytest.raises(ValueError):
        decrypt_prediction(written.encrypted_prediction, key, assets)
    sealed = seal_plain(STAKER, 7, bytes(32), b"", PUBLIC, [0, 0, 0])
    with pytest.raises(OpenError) as failed:
        open_sealed(PRIVATE, STAKER, 7, sealed, assets)
    assert failed.value.reason == 1
    with pytest.raises(SealCheckFailed) as refused:
        check_before_sending(written, key, STAKER, 7, [0, 0, 0])
    assert refused.value.reason == 1
    good = seal(STAKER, 7, [5], PUBLIC, assets=1)
    with pytest.raises(OpenError) as no_asset:
        open_sealed(PRIVATE, STAKER, 7, good, 0)
    assert no_asset.value.reason == 1


@pytest.mark.parametrize("prediction", [
    [1, 0, -1, 0],  # 4 values for 5 assets: 64 bytes, the operator's reason 2
    [1, 0, -1, 0, 0, 0],  # 6 values: 64 bytes, reason 2
    [1, 0, -1, 0, 0, 9],  # 6 values, the last held: 82 bytes, position 5 is outside, reason 1
])
def test_a_list_of_another_length_than_the_round_is_not_sealed(prediction):
    """Sealed for a round of 5 assets, each of these would pass the contract's length rule and be
    invalidated after the deadline: ``seal``, told the round's number of assets, refuses them."""
    with pytest.raises(ValueError, match=f"has {len(prediction)} values, but the challenge has 5"):
        seal(STAKER, 7, prediction, PUBLIC, assets=5)
    # Without that check, this is what the operator would find.
    loose = seal(STAKER, 7, prediction, PUBLIC, assets=len(prediction))
    with pytest.raises(OpenError) as failed:
        open_sealed(PRIVATE, STAKER, 7, loose, 5)
    assert failed.value.reason == (1 if prediction[-1] and len(prediction) > 5 else 2)
