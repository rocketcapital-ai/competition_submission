"""Writes submissions sealed by this SDK as JSON, for the operator's code to open.

    python tests/v3/make_vectors.py > tests/v3/vectors/sealed_by_sdk.json

The layout is the operator's (``vectors/README.md`` in competition-v3-operations), the same as its
``sealed_by_operator.json``, whose fixed challenge key and rules are used: one ``submissions``
list, each case with its ``name``, ``assets``, ``entry_count``, ``entries`` (each
``[position, "value"]``, as sealed, in the order sealed), ``expect`` (``opens``, to
``prediction``, the full list; or ``invalid: reason N``, with ``prediction`` null) and the sealed
bytes. The payload keys and nonces are
random, so a regenerated file differs in its sealed bytes: the file handed over is the one kept.

The first cases are written by ``seal``, as a participant's are: only the held assets, in increasing
position; the entry position 0, value 0 when nothing is held. The others are written entry by entry,
as no SDK writes them; each one's outcome is stated here and checked as the file is written.
"""
import json
import os
import sys
from pathlib import Path

from Crypto.Cipher import ChaCha20_Poly1305
from coincurve import PrivateKey
from ecies import encrypt as ecies_encrypt

from yiedl.v3 import crypto
from yiedl.v3.crypto import INT128_MAX, INT128_MIN, MISSING, OpenError, SealedSubmission, seal

E18 = 10**18
OPERATOR = Path(__file__).parent / "vectors" / "sealed_by_operator.json"

# (name, staker byte, challenge, request byte, the full prediction), sealed by ``seal``
SEALED = [
    ("MISSING held among zeros, six assets", 0x11, 1, 0x00,
     [E18 // 2, 0, -3 * E18 // 10, MISSING, 0, -1]),
    ("extremes and a zero", 0xAB, 42, 0x42, [0, 1, -1, INT128_MAX, INT128_MIN]),
    ("twenty held of 200", 0xFF, 2**32 - 1, 0xFF,
     [(i - 100) * E18 // 1000 if i % 10 == 3 else 0 for i in range(200)]),
    ("nothing held: the single entry (0, 0)", 0x01, 7, 0x00, [0, 0, 0]),
    ("nine held of nine: the old format's length is legal too", 0x02, 8, 0x00, [E18 // 9] * 9),
    ("eighteen held of eighteen: the same", 0x03, 9, 0x00,
     [(-1) ** i * E18 // 18 for i in range(18)]),
    ("only the last of 300: a position above 255", 0x04, 10, 0x00, [0] * 299 + [E18]),
]


def entries_plain(entries) -> bytes:
    """Entries as written, in the order given."""
    return b"".join(p.to_bytes(2, "big") + v.to_bytes(16, "big", signed=True) for p, v in entries)


def as_entries(plain: bytes):
    """A plaintext read as 18-byte entries."""
    return [(int.from_bytes(plain[i:i + 2], "big"),
             int.from_bytes(plain[i + 2:i + 18], "big", signed=True))
            for i in range(0, len(plain), 18)]


def old_format(prediction) -> bytes:
    """The plaintext of the format before the compact one: every value, 16 bytes each."""
    return b"".join(v.to_bytes(16, "big", signed=True) for v in prediction)


def seal_plain(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    staker, challenge_id, request_id, plain: bytes, public: bytes, prediction
):
    """A submission whose plaintext is ``plain``, sealed to ``public`` as ``seal`` seals,
    committing to ``prediction``."""
    key, nonce = os.urandom(32), os.urandom(12)
    ciphertext, tag = ChaCha20_Poly1305.new(key=key, nonce=nonce).encrypt_and_digest(plain)
    return SealedSubmission(
        submission_hash=crypto.submission_hash(staker, challenge_id, request_id, prediction),
        sealed_key=ecies_encrypt(public, key, config=crypto._ECIES),  # pylint: disable=protected-access
        encrypted_prediction=nonce + ciphertext + tag,
        request_id=request_id,
    )


ANOTHER_KEY = PrivateKey(bytes([7]) * 32).public_key.format(compressed=True)
NINE, EIGHTEEN = [E18 // 9] * 9, [E18 // 18] * 18
# (name, staker byte, challenge, assets, plaintext, the list committed to, sealed to another key,
#  what opening gives: the full list, or the operator's reason)
WRITTEN = [
    ("valid: unsorted", 0x31, 101, 5, entries_plain([(4, -5), (2, 5)]), [0, 0, 5, 0, -5], False,
     [0, 0, 5, 0, -5]),
    ("valid: a listed zero", 0x32, 102, 3, entries_plain([(0, 0), (1, 7)]), [0, 7, 0], False,
     [0, 7, 0]),
    ("invalid: a repeated position", 0x33, 103, 3, entries_plain([(1, 5), (1, 5)]), [0, 5, 0],
     False, 1),
    ("invalid: the position equal to the number of assets", 0x34, 104, 3,
     entries_plain([(3, 5)]), [0, 0, 5], False, 1),
    ("invalid: no entry", 0x35, 105, 3, b"", [0, 0, 0], False, 1),
    ("invalid: the old format's bytes, 9 assets", 0x36, 106, 9, old_format(NINE), NINE, False, 1),
    ("invalid: the old format's bytes, 18 assets", 0x37, 107, 18, old_format(EIGHTEEN), EIGHTEEN,
     False, 1),
    ("invalid: the hash on a list of another length", 0x38, 108, 4, entries_plain([(0, 7)]),
     [7, 0, 0], False, 2),
    ("invalid: the key sealed to another challenge key", 0x39, 109, 3, entries_plain([(0, 7)]),
     [7, 0, 0], True, 0),
]


def _hex(data: bytes) -> str:
    return "0x" + data.hex()


def _case(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    name, staker, challenge_id, request_id, assets, entries, outcome, sealed
) -> dict:
    opens = isinstance(outcome, list)
    return {
        "name": name,
        "staker": staker,
        "challenge_id": challenge_id,
        "request_id": _hex(request_id),
        "assets": assets,
        "entry_count": len(entries),
        "entries": [[p, str(v)] for p, v in entries],
        "expect": "opens" if opens else f"invalid: reason {outcome}",
        "prediction": [str(v) for v in outcome] if opens else None,
        "submission_hash": _hex(sealed.submission_hash),
        "sealed_key": _hex(sealed.sealed_key),
        "encrypted_prediction": _hex(sealed.encrypted_prediction),
    }


def _outcome(private, staker, challenge_id, sealed, assets):
    try:
        return crypto.open_sealed(private, staker, challenge_id, sealed, assets)
    except OpenError as error:
        return error.reason


def vectors() -> dict:  # pylint: disable=too-many-locals
    """The vectors, sealed afresh."""
    operator = json.loads(OPERATOR.read_text(encoding="utf-8"))
    private = bytes.fromhex(operator["challenge_private_key"][2:])
    public = bytes.fromhex(operator["challenge_public_key"][2:])
    cases = []
    for name, who, challenge_id, request, prediction in SEALED:
        staker, request_id = "0x" + f"{who:02x}" * 20, bytes([request]) * 32
        sealed = seal(staker, challenge_id, prediction, public, request_id,
                      assets=len(prediction))
        if _outcome(private, staker, challenge_id, sealed, len(prediction)) != prediction:
            raise AssertionError(f"{name}: does not open to its prediction")
        cases.append(_case(name, staker, challenge_id, request_id, len(prediction),
                           crypto.held_entries(prediction), prediction, sealed))
    for name, who, challenge_id, assets, plain, committed, elsewhere, expected in WRITTEN:
        staker, request_id = "0x" + f"{who:02x}" * 20, bytes([who]) * 32
        sealed = seal_plain(staker, challenge_id, request_id, plain,
                            ANOTHER_KEY if elsewhere else public, committed)
        if _outcome(private, staker, challenge_id, sealed, assets) != expected:
            raise AssertionError(f"{name}: opening does not give {expected}")
        cases.append(_case(name, staker, challenge_id, request_id, assets, as_entries(plain),
                           expected, sealed))
    return {
        "format": operator["format"],
        "made_by": "yiedl.v3 (the SDK's code), tests/v3/make_vectors.py",
        "rules": operator["rules"],
        "challenge_private_key": operator["challenge_private_key"],
        "challenge_public_key": operator["challenge_public_key"],
        "submissions": cases,
    }


def dumps(data: dict) -> str:
    """As the operator's file is laid out: one field a line, lists on one line."""
    def field(key, value, indent):
        return f'{" " * indent}{json.dumps(key)}: {json.dumps(value)}'

    head = [field(k, v, 2) for k, v in data.items() if k != "submissions"]
    cases = ["    {\n" + ",\n".join(field(k, v, 6) for k, v in case.items()) + "\n    }"
             for case in data["submissions"]]
    return ("{\n" + ",\n".join(head) + ',\n  "submissions": [\n' + ",\n".join(cases)
            + "\n  ]\n}\n")


def main():
    """Prints the vectors."""
    sys.stdout.write(dumps(vectors()))


if __name__ == "__main__":
    main()
