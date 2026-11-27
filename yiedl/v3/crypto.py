"""Sealing a prediction for a v3 challenge, and opening one.

The format is the one the competition contract and the operator expect:

- the prediction is a list of signed 128-bit integers, one per asset of the challenge;
- only its held assets (the values that are not zero) are written, in increasing position, each as
  its 2-byte big-endian position in the challenge's asset list and its 16-byte big-endian value; a
  prediction holding nothing is written as the single entry position 0, value 0. An asset that is
  not written is zero. ``MISSING`` is not zero, so an asset given as ``MISSING`` is written, and
  keeps its meaning;
- that is encrypted with ChaCha20-Poly1305 under a fresh random 32-byte key, as a 12-byte nonce,
  the ciphertext, and the 16-byte tag: ``18 * held + 28`` bytes. The contract accepts 1 to
  ``maxHeldAssets`` held assets, a cap its manager sets;
- that key is sealed for the challenge's public key with standard ECIES (secp256k1, HKDF-SHA256,
  XChaCha20-Poly1305), through the ``eciespy`` library;
- the commitment is ``keccak256(abi.encodePacked(staker, challengeId, requestId, prediction))`` on
  the full list, in which each element takes a full 32-byte word, sign-extended.

After the deadline the operator opens every submission and invalidates one that fails in any of
three ways (``OpenError.REASONS``). ``seal`` checks what can be checked of those before anything is
sent: the sealed key's shape (it cannot be opened without the challenge's private key, which is
published only after the deadline), the encrypted prediction decrypting, its entries expanding to
the full prediction as the operator expands them (no position repeated or outside the list), and the
commitment matching it. A failure raises ``SealCheckFailed``.

Nothing here is custom cryptography: the ciphers come from ``pycryptodome`` and ``eciespy``.
"""
from __future__ import annotations

import os
from dataclasses import dataclass

from Crypto.Cipher import ChaCha20_Poly1305
from ecies import decrypt as _ecies_decrypt
from ecies import encrypt as _ecies_encrypt
from ecies.config import Config
from ecies.keys import PublicKey as _EciesPublicKey
from eth_utils import keccak, to_canonical_address

INT128_MIN = -(2**127)
INT128_MAX = 2**127 - 1
#: The contract's value for "no prediction for this asset".
MISSING = INT128_MIN

_NONCE_LEN = 12
_TAG_LEN = 16
#: One held asset: its 2-byte position and its 16-byte value.
ENTRY_LEN = 18
#: Positions are 2 bytes.
MAX_ASSETS = 2**16
_ECIES = Config(symmetric_algorithm="xchacha20")
#: The length of a sealed key, as the operator checks it: a 65-byte one-time public key, a 24-byte
#: nonce, a 16-byte tag and the encrypted 32-byte key.
SEALED_KEY_LEN = 65 + 24 + 16 + 32


@dataclass(frozen=True)
class SealedSubmission:
    """What ``submit`` puts on-chain."""

    submission_hash: bytes
    sealed_key: bytes
    encrypted_prediction: bytes
    request_id: bytes = bytes(32)


class OpenError(Exception):
    """A submission could not be opened. ``reason`` is the contract's invalidation reason."""

    REASONS = {
        0: "the sealed key does not open with the challenge key",
        1: "the encrypted prediction does not decrypt",
        2: "the prediction does not match its commitment",
    }

    def __init__(self, reason: int):
        super().__init__(self.REASONS[reason])
        self.reason = reason


class SealCheckFailed(OpenError):
    """A sealed submission would be invalidated by the operator, for ``reason`` (its invalidation
    reason). Raised before anything is sent."""

    def __init__(self, reason: int, detail: str):
        super().__init__(reason)
        self.detail = detail
        self.args = (
            f"the operator would invalidate this submission ({self.REASONS[reason]}): {detail}; "
            "nothing was sent",
        )


def sealed_key_problem(sealed_key: bytes) -> str | None:
    """What is wrong with a sealed key that can be seen without the challenge's private key, as the
    operator checks it while submissions are open; ``None`` if nothing is. It is the same parser
    ``eciespy`` uses when it opens the key, so a key with a problem here will not open."""
    if len(sealed_key) != SEALED_KEY_LEN:
        return f"the sealed key is {len(sealed_key)} bytes, not {SEALED_KEY_LEN}"
    try:
        _EciesPublicKey(_ECIES.elliptic_curve, bytes(sealed_key[: _ECIES.ephemeral_key_size]))
    except ValueError:
        return "the sealed key does not start with a valid public key"
    return None


def check_before_sending(
    sealed: SealedSubmission,
    key: bytes,
    staker: str | bytes,
    challenge_id: int,
    prediction: list[int],
) -> None:
    """Checks a sealed submission as the operator will open it, as far as can be done with the
    payload ``key`` instead of the challenge's private key. Raises ``SealCheckFailed`` with the
    reason the operator would give."""
    problem = sealed_key_problem(sealed.sealed_key)
    if problem:
        raise SealCheckFailed(0, problem)
    try:
        entries = _decrypt_entries(sealed.encrypted_prediction, key)
    except ValueError as error:
        raise SealCheckFailed(1, "it does not decrypt with its own key") from error
    try:
        opened = expand(entries, len(prediction))
    except ValueError as error:
        raise SealCheckFailed(1, str(error)) from error
    if opened != list(prediction):
        raise SealCheckFailed(2, "it decrypts to other values than the prediction")
    if submission_hash(staker, challenge_id, sealed.request_id, opened) != sealed.submission_hash:
        raise SealCheckFailed(2, "the commitment is not the prediction's")
    if entries != held_entries(prediction):
        raise ValueError(
            "the encrypted prediction is not written as this SDK writes it (only the held assets, "
            "in increasing position); nothing was sent"
        )


def encrypted_length(held: int) -> int:
    """The length of an encrypted prediction of ``held`` held assets (at least 1)."""
    return ENTRY_LEN * held + _NONCE_LEN + _TAG_LEN


def held_in(encrypted_length_: int) -> int | None:
    """How many held assets an encrypted prediction of this length lists, by the contract's
    length rule; ``None`` if no number of held assets gives this length."""
    listed, rest = divmod(encrypted_length_ - _NONCE_LEN - _TAG_LEN, ENTRY_LEN)
    return listed if listed >= 1 and not rest else None


def held_entries(prediction: list[int]) -> list[tuple[int, int]]:
    """The entries written for ``prediction``: ``(position, value)`` of each value that is not
    zero, in increasing position; ``[(0, 0)]`` if every value is zero."""
    if not prediction:
        raise ValueError("a prediction has one value per asset of the challenge; this one has none")
    if len(prediction) > MAX_ASSETS:
        raise ValueError(f"a challenge has at most {MAX_ASSETS} assets")
    return [(i, v) for i, v in enumerate(prediction) if v != 0] or [(0, 0)]


def held_assets(prediction: list[int]) -> int:
    """How many entries ``prediction`` is written as: what the contract's ``maxHeldAssets`` caps."""
    return len(held_entries(prediction))


def expand(entries: list[tuple[int, int]], assets: int) -> list[int]:
    """The full prediction of a challenge of ``assets`` assets from its entries, zero for the
    assets not listed, as the operator expands it. Raises ``ValueError`` on no entry, a repeated
    position or one outside the list, or fewer than one asset, which the operator invalidates
    (reason 1)."""
    if assets < 1:
        raise ValueError(f"a challenge of {assets} assets cannot be opened")
    if not entries:
        raise ValueError("the prediction lists no entry")
    prediction, seen = [0] * assets, set()
    for position, value in entries:
        if position >= assets:
            raise ValueError(f"position {position} is outside the challenge's {assets} assets")
        if position in seen:
            raise ValueError(f"position {position} is listed twice")
        seen.add(position)
        prediction[position] = value
    return prediction


def _check_values(prediction: list[int]) -> None:
    for value in prediction:
        if not isinstance(value, int) or isinstance(value, bool):
            raise TypeError(
                "a prediction is a list of integers scaled by 1e18; yiedl.v3.payload builds one"
            )
        if not INT128_MIN <= value <= INT128_MAX:
            raise ValueError(f"{value} does not fit a signed 128-bit integer")


def submission_hash(
    staker: str | bytes, challenge_id: int, request_id: bytes, prediction: list[int]
) -> bytes:
    """The commitment the contract stores at ``submit`` and recomputes at evaluation."""
    _check_values(prediction)
    if len(request_id) != 32:
        raise ValueError("request_id must be 32 bytes")
    packed = (
        to_canonical_address(staker)
        + int(challenge_id).to_bytes(4, "big")
        + request_id
        + b"".join(value.to_bytes(32, "big", signed=True) for value in prediction)
    )
    return keccak(packed)


def encrypt_prediction(prediction: list[int], key: bytes) -> bytes:
    """``nonce || ciphertext || tag`` of the prediction's held assets (``held_entries``), each as
    its 2-byte position and its 16-byte value, big-endian."""
    _check_values(prediction)
    plain = b"".join(
        position.to_bytes(2, "big") + value.to_bytes(16, "big", signed=True)
        for position, value in held_entries(prediction)
    )
    nonce = os.urandom(_NONCE_LEN)
    ciphertext, tag = ChaCha20_Poly1305.new(key=key, nonce=nonce).encrypt_and_digest(plain)
    return nonce + ciphertext + tag


def _decrypt_entries(encrypted: bytes, key: bytes) -> list[tuple[int, int]]:
    """The entries as written, in their order. Raises ``ValueError`` if the bytes do not decrypt
    with this key, or not to whole entries."""
    if len(encrypted) < _NONCE_LEN + _TAG_LEN:
        raise ValueError("not an encrypted prediction")
    nonce, ciphertext = encrypted[:_NONCE_LEN], encrypted[_NONCE_LEN:-_TAG_LEN]
    tag = encrypted[-_TAG_LEN:]
    plain = ChaCha20_Poly1305.new(key=key, nonce=nonce).decrypt_and_verify(ciphertext, tag)
    if len(plain) % ENTRY_LEN:
        raise ValueError("the prediction does not decrypt to whole entries")
    return [
        (int.from_bytes(plain[i : i + 2], "big"),
         int.from_bytes(plain[i + 2 : i + ENTRY_LEN], "big", signed=True))
        for i in range(0, len(plain), ENTRY_LEN)
    ]


def decrypt_prediction(encrypted: bytes, key: bytes, assets: int) -> list[int]:
    """The full prediction of a challenge of ``assets`` assets, as the operator opens it: entries
    in any order, zero for the assets not listed. Raises ``ValueError`` if the bytes do not decrypt
    with this key, not to whole entries, or an entry repeats a position or names one outside the
    list."""
    return expand(_decrypt_entries(encrypted, key), assets)


def seal(
    staker: str | bytes,
    challenge_id: int,
    prediction: list[int],
    challenge_public_key: bytes,
    request_id: bytes = bytes(32),
    *,
    assets: int,
) -> SealedSubmission:
    """Seals ``prediction``, the full list with one value per asset of the challenge, as
    ``staker``'s submission, and checks the result (``check_before_sending``):
    ``SealCheckFailed`` if the operator would invalidate it. Only the held assets are written.

    ``assets`` is the challenge's number of assets (``Round.asset_ids``): a list of another length
    is refused (``ValueError``), since the operator would open it to a list of ``assets`` values
    that does not match its commitment, or names a position outside the list.

    The commitment includes the staker's address and the challenge, so a sealed submission is of no
    use to anyone else or in any other challenge.
    """
    if len(prediction) != assets:
        raise ValueError(
            f"the prediction has {len(prediction)} values, but the challenge has {assets} assets: "
            "one value per asset, in the challenge's order; nothing was sealed"
        )
    held_entries(prediction)  # at least one asset, and not more than positions can name
    key = os.urandom(32)
    sealed = SealedSubmission(
        submission_hash=submission_hash(staker, challenge_id, request_id, prediction),
        sealed_key=_ecies_encrypt(bytes(challenge_public_key), key, config=_ECIES),
        encrypted_prediction=encrypt_prediction(prediction, key),
        request_id=bytes(request_id),
    )
    check_before_sending(sealed, key, staker, challenge_id, prediction)
    return sealed


def is_key_pair(private_key: bytes, public_key: bytes) -> bool:
    """Whether ``private_key`` is the private half of ``public_key``: whether what is sealed to the
    public key opens with it. Raises ``ValueError`` if ``public_key`` itself is not a usable key."""
    probe = os.urandom(32)
    box = _ecies_encrypt(bytes(public_key), probe, config=_ECIES)
    try:
        return _ecies_decrypt(bytes(private_key), box, config=_ECIES) == probe
    except ValueError:
        return False


def open_sealed(
    challenge_private_key: bytes,
    staker: str | bytes,
    challenge_id: int,
    sealed: SealedSubmission,
    assets: int,
) -> list[int]:
    """Opens a sealed submission to a challenge of ``assets`` assets with the challenge's private
    key, which the contract publishes when evaluation starts, expands it to the full list and checks
    it against its commitment. Raises ``OpenError`` with the same reason the operator would give the
    contract."""
    try:
        key = _ecies_decrypt(bytes(challenge_private_key), sealed.sealed_key, config=_ECIES)
        if len(key) != 32:
            raise ValueError("the sealed key is not 32 bytes")
    except ValueError as error:
        raise OpenError(0) from error
    try:
        prediction = decrypt_prediction(sealed.encrypted_prediction, key, assets)
    except ValueError as error:
        raise OpenError(1) from error
    ours = submission_hash(staker, challenge_id, sealed.request_id, prediction)
    if ours != sealed.submission_hash:
        raise OpenError(2)
    return prediction
