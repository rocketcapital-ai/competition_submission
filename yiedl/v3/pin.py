"""The SDK's own record of which owner a key is linked to: a small note, never secret.

The first time the SDK finds that its key is linked to an owner (the registry's
``ownerOfDelegate``), it writes that owner's number down, per chain and registry. From then on,
every run compares what the chain says with the note and stops (``OwnerChanged``) if the chain
names another owner: the link string may have been used by someone else, or the key may have
leaked. Only an explicit ``forget_owner`` (``python -m yiedl.v3.link forget-owner``) clears it,
for a link made again on purpose. The note also keeps the highest link-statement nonce this SDK
signed, and until when its latest link string is valid, so that a revocation can be checked.
A note written by an earlier development version may also hold ``accepted_operations`` (upgrade
acceptances, no longer used): it is read past and left out the next time the note is written.

Where the note is:

- for a key unlocked from a keystore file, beside that file, with ``.owner.json`` added to its
  name;
- for a key given without a file (``YIEDL_PRIVATE_KEY``, or a signer object), in the folder
  ``~/.yiedl``, named after the key's address. A note kept only in memory would protect nothing
  across runs, which is what it is for; the address is public, so the file name gives nothing
  away. A server whose home folder does not survive a restart should keep the note elsewhere:
  ``pin_file=`` or ``YIEDL_PIN_FILE`` names it.

The note holds addresses, numbers and times: nothing secret. A note that cannot be read, or that
names another key, stops the SDK instead of being replaced.
"""
from __future__ import annotations

import json
import os
import sys

from eth_utils import is_checksum_address, to_checksum_address

from yiedl.v3.client import OwnerChanged, plain_int

NOTE_SUFFIX = ".owner.json"
_DEFAULT_FOLDER = "~/.yiedl"
_MAX_NOTE = 65_536  # bytes; a note is a few hundred
_VERSION = 1
_RETIRED = "accepted_operations"  # a field of earlier development versions, no longer used


def note_path(signer, explicit: str | None = None) -> str:
    """Where the note of ``signer``'s key is: ``explicit`` if given, beside its keystore file if
    it came from one, otherwise in ``~/.yiedl`` under the key's address."""
    if explicit:
        return os.path.expanduser(os.fspath(explicit))
    keystore_path = getattr(signer, "keystore_path", None)
    if keystore_path:
        return os.fspath(keystore_path) + NOTE_SUFFIX
    address = to_checksum_address(signer.address)
    return os.path.join(os.path.expanduser(_DEFAULT_FOLDER), f"delegate-{address}{NOTE_SUFFIX}")


class PinNote:
    """The note at ``path`` for the key ``key``."""

    def __init__(self, path: str, key: str):
        self.path = path
        self.key = to_checksum_address(key)

    # ── Reading and writing ──────────────────────────────────────────────────────────────────

    def _damaged(self, why: str) -> RuntimeError:
        return RuntimeError(
            f"the SDK's note {self.path} {why}: nothing was signed. Restore it; deleting it "
            "makes the SDK forget which owner this key belongs to"
        )

    def _read(self) -> dict:
        try:
            with open(self.path, "rb") as file:
                raw = file.read(_MAX_NOTE + 1)
        except FileNotFoundError:
            return {"version": _VERSION, "key": self.key, "competitions": {}}
        except OSError as error:
            raise self._damaged(f"cannot be read ({type(error).__name__})") from None
        try:
            note = json.loads(raw) if len(raw) <= _MAX_NOTE else None
        except (ValueError, RecursionError):
            note = None
        if not isinstance(note, dict) or note.get("version") != _VERSION or not isinstance(
                note.get("competitions"), dict):
            raise self._damaged("is not a note this SDK wrote")
        if note.get("key") != self.key:
            raise self._damaged(f"belongs to another key ({note.get('key')!r}), not {self.key}")
        for where, entry in note["competitions"].items():
            if not isinstance(entry, dict) or not _sound(entry):
                raise self._damaged(f"holds an entry for {where!r} this SDK did not write")
        # Upgrade acceptances, written by an earlier development version and no longer used:
        # read past, whatever they hold, and so left out when the note is next written.
        note.pop(_RETIRED, None)
        if set(note) - {"version", "key", "competitions"}:
            raise self._damaged("holds fields this SDK did not write")
        return note

    def _write(self, note: dict) -> None:
        folder = os.path.dirname(self.path) or "."
        if not os.path.isdir(folder):
            if os.path.dirname(os.path.abspath(self.path)) != os.path.abspath(
                    os.path.expanduser(_DEFAULT_FOLDER)):
                raise self._damaged("cannot be written: its folder does not exist")
            os.makedirs(folder, mode=0o700, exist_ok=True)
        temporary = f"{self.path}.{os.getpid()}.tmp"
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, "w", encoding="ascii") as file:
                json.dump(note, file, indent=1, sort_keys=True)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temporary, self.path)
        except BaseException:
            if os.path.lexists(temporary):
                os.unlink(temporary)
            raise

    @staticmethod
    def _where(chain_id: int, registry: str) -> str:
        return f"{chain_id}:{to_checksum_address(registry)}"

    # ── The owner ────────────────────────────────────────────────────────────────────────────

    def pinned(self, chain_id: int, registry: str) -> tuple[int, str] | None:
        """The owner's number and wallet recorded for this chain and registry, if any."""
        entry = self._read()["competitions"].get(self._where(chain_id, registry), {})
        if "owner_number" not in entry:
            return None
        return entry["owner_number"], entry["owner_wallet"]

    def check(self, chain_id: int, registry: str, owner_number: int, wallet: str) -> str | None:
        """Holds the chain's answer (``owner_number``, ``wallet``) to the note. Not linked (0):
        nothing is recorded or cleared. The first owner found is recorded, with a visible line
        naming its wallet. Another number than the one recorded raises ``OwnerChanged``. The
        same number with another wallet (an owner move) is recorded, with a visible notice.
        Returns the line shown, if any."""
        if owner_number == 0:
            return None
        wallet = to_checksum_address(wallet)
        note = self._read()
        where = self._where(chain_id, registry)
        entry = note["competitions"].setdefault(where, {})
        pinned = entry.get("owner_number")
        if pinned is not None and pinned != owner_number:
            raise OwnerChanged(
                f"this key ({self.key}) is now linked to owner {owner_number} (wallet {wallet}) "
                f"in the registry {to_checksum_address(registry)}, not to owner {pinned} (wallet "
                f"{entry['owner_wallet']}), recorded in {self.path}; nothing was signed. If you "
                "did not link it again yourself, the link string or the key may have been taken: "
                "remove this key as the delegate on the website's Daily page, or run python -m "
                "yiedl.v3.link leave. If you did, run python -m yiedl.v3.link forget-owner"
            )
        if pinned is None:
            line = (f"This key ({self.key}) is linked to owner {owner_number}, wallet {wallet}, "
                    f"in the registry {to_checksum_address(registry)}. Recorded in {self.path}: "
                    "from now on the SDK stops if this key is ever linked to another owner.")
        elif entry["owner_wallet"] != wallet:
            line = (f"Notice: owner {owner_number}'s wallet is now {wallet}, no longer "
                    f"{entry['owner_wallet']} (the owner moved to a new wallet on the website).")
        else:
            return None
        entry.update(owner_number=owner_number, owner_wallet=wallet)
        self._write(note)
        print(line, file=sys.stderr, flush=True)
        return line

    def forget(self, chain_id: int, registry: str) -> tuple[int, str] | None:
        """Clears the owner recorded for this chain and registry and returns it, if any; the
        record of signed link statements is kept."""
        note = self._read()
        entry = note["competitions"].get(self._where(chain_id, registry), {})
        if "owner_number" not in entry:
            return None
        forgotten = entry.pop("owner_number"), entry.pop("owner_wallet")
        self._write(note)
        return forgotten

    # ── Link statements signed ───────────────────────────────────────────────────────────────

    def record_signed(self, chain_id: int, registry: str, nonce: int, valid_until: int) -> None:
        """Records, before it is signed, a link statement at ``nonce`` valid until
        ``valid_until``: the highest nonce and the latest end are kept."""
        note = self._read()
        entry = note["competitions"].setdefault(self._where(chain_id, registry), {})
        entry["highest_nonce_signed"] = max(nonce, entry.get("highest_nonce_signed", nonce))
        entry["offers_valid_until"] = max(valid_until, entry.get("offers_valid_until", 0))
        self._write(note)

    def signed(self, chain_id: int, registry: str) -> tuple[int, int] | None:
        """The highest nonce this SDK signed a link statement at for this chain and registry,
        and the latest time any of them is valid until; ``None`` if it never signed one."""
        entry = self._read()["competitions"].get(self._where(chain_id, registry), {})
        if "highest_nonce_signed" not in entry:
            return None
        return entry["highest_nonce_signed"], entry["offers_valid_until"]


def _sound(entry: dict) -> bool:
    """Whether a note's entry holds only what this SDK writes, each of the right kind."""
    kinds = {"owner_number": "number", "owner_wallet": "address",
             "highest_nonce_signed": "number", "offers_valid_until": "number"}
    if set(entry) - set(kinds) or ("owner_number" in entry) != ("owner_wallet" in entry):
        return False
    if ("highest_nonce_signed" in entry) != ("offers_valid_until" in entry):
        return False
    for name, value in entry.items():
        if kinds[name] == "number" and not (plain_int(value) and 0 <= value < 2**256):
            return False
        if kinds[name] == "address" and not (isinstance(value, str)
                                             and is_checksum_address(value)):
            return False
    return "owner_number" not in entry or entry["owner_number"] > 0
