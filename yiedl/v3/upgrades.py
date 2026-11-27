"""The upgrade checks: what the SDK reads before every submission.

The competitions' programs can be upgraded. Yiedl's Safe, a shared wallet with several owners,
holds the six upgrade rights directly: for UpDown and Neutral, the competition's and the
registry's proxy administrators, and the subaccounts' beacon. An upgrade is one Safe transaction
and takes effect at once.

What this SDK carries for each network, built in (``yiedl.v3.deployments.UPGRADES``): the Safe,
the list of its owners and its two guards (none), and for each competition its two proxies, their
administrators, the programs behind them, the beacon and the subaccounts' program (once the rights
are given up: the zero address as the Safe, no owners, no guards). It is the same
record the website carries, in the same form (``parse_upgrade_state`` reads the website's line).

Before every submission it reads, directly and in one block where it can: each proxy's
administrator (from its proxy's admin storage slot) and the program behind each proxy (its
implementation slot), the owner of each of the six rights, the program each beacon points to,
each registry's beacon, the Safe's modules (none), its guards and its owners (compared as a set:
nothing else about them is read). Any difference stops the submission (``UpgradeChanged``) and
names what changed, until a release that carries the new values is installed.

Once the contracts are final, the Safe gives up the six rights for good (``renounceOwnership``):
their owner is then the zero address and no program can change any more. A release then carries
the zero address as the Safe, with no owners and no guards, and the reads change accordingly:
each of the six rights must be held by nobody (its owner the zero address), every program is
compared as before, and the Safe is not read at all, since it can no longer change anything.

Taking a submission back is never stopped: the same reads are made and any difference is
printed, but the withdrawal goes on, also when the reads fail.

What the SDK cannot see: a node that lies the same way on every read, and a change made between
these reads and the moment the transaction is mined.
"""
from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field

from eth_utils import is_checksum_address, keccak, to_checksum_address

from web3.exceptions import Web3Exception

from yiedl.v3.client import RPCUnavailable, Read, UpgradeChanged, one_block

# OpenZeppelin's ERC-1967 slots: a transparent proxy's administrator and its program.
ADMIN_SLOT = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
IMPLEMENTATION_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
# The Safe's (1.5.0) storage slots for its transaction guard and its module guard.
SAFE_GUARD_SLOT = "0x" + keccak(text="guard_manager.guard.address").hex()
SAFE_MODULE_GUARD_SLOT = "0x" + keccak(text="module_manager.module_guard.address").hex()
_SENTINEL = "0x0000000000000000000000000000000000000001"  # the start of the Safe's module list
_ZERO = "0x" + "00" * 20
TYPES = ("updown", "neutral")
_LABELS = {"updown": "UpDown", "neutral": "Neutral"}
# The version of the record's JSON form. Version 1 was the form with a timelock; it is refused.
RECORD_VERSION = 2


@dataclass(frozen=True)
class Programs:  # pylint: disable=too-many-instance-attributes
    """One competition's upgradeable parts: its two proxies, each proxy's administrator (fixed
    when the proxy was created), the program behind each, the subaccounts' beacon and the
    program it points to."""

    competition: str
    registry: str
    competition_admin: str
    registry_admin: str
    competition_implementation: str
    registry_implementation: str
    beacon: str
    subaccount_implementation: str


@dataclass(frozen=True)
class UpgradeState:
    """What the SDK carries about the upgrades of one network: the Safe that holds the six
    upgrade rights, its owners and guards, and each competition's upgradeable parts. Once the
    rights are given up for good, ``safe`` is the zero address, with no owners and zero guards
    (``renounced``)."""

    chain_id: int
    safe: str
    safe_owners: tuple[str, ...]
    safe_guard: str
    safe_module_guard: str
    competitions: dict[str, Programs] = field(hash=False)

    @property
    def renounced(self) -> bool:
        """The six upgrade rights were given up for good: nobody holds them."""
        return self.safe == _ZERO

    def programs_of(self, competition: str) -> tuple[str, Programs] | None:
        """The competition type and parts of the competition at ``competition``, if carried."""
        for kind, programs in self.competitions.items():
            if programs.competition == to_checksum_address(competition):
                return kind, programs
        return None


# ── The carried record, as JSON ────────────────────────────────────────────────────────────────

_PROGRAM_FIELDS = {
    "competition": "competition", "registry": "registry",
    "competitionAdmin": "competition_admin", "registryAdmin": "registry_admin",
    "competitionImplementation": "competition_implementation",
    "registryImplementation": "registry_implementation", "beacon": "beacon",
    "subaccountImplementation": "subaccount_implementation",
}
_FIELDS = {"version", "chainId", "safe", "safeOwners", "safeGuard", "safeModuleGuard",
           "competitions"}


def parse_upgrade_state(text: str) -> UpgradeState:
    """The carried record from its JSON, the website's form (its ``VITE_DAILY_UPGRADES`` line,
    version 2), read strictly: any problem is a ``ValueError`` naming the field::

        {"version": 2, "chainId": 999,
         "safe": "0x…", "safeOwners": ["0x…", …],
         "safeGuard": "0x00…00", "safeModuleGuard": "0x00…00",
         "competitions": {"updown": {"competition": "0x…", "registry": "0x…",
                                     "competitionAdmin": "0x…", "registryAdmin": "0x…",
                                     "competitionImplementation": "0x…",
                                     "registryImplementation": "0x…",
                                     "beacon": "0x…", "subaccountImplementation": "0x…"},
                          "neutral": {…}}}

    Every address is checksummed; only the Safe and the guards may be the zero address. The Safe
    as the zero address means the six upgrade rights were given up for good: the record then
    carries no owners (``"safeOwners": []``) and zero guards, and anything else is refused, as
    the website refuses it. A field this form does not have (such as the timelock's of version 1)
    is refused by name."""
    try:
        raw = json.loads(text)
    except (TypeError, ValueError):
        raise ValueError("the upgrade record is not JSON") from None

    def fail(name: str):
        raise ValueError(f"the upgrade record: bad or missing {name}")

    def address(value, name, zero=False):
        if not isinstance(value, str) or not is_checksum_address(value) or (
                value == _ZERO and not zero):
            fail(name)
        return value

    if not isinstance(raw, dict) or raw.get("version") != RECORD_VERSION:
        fail(f"version ({RECORD_VERSION})")
    unknown = sorted(set(raw) - _FIELDS)
    if unknown:
        raise ValueError("the upgrade record: fields this form does not have: "
                         + ", ".join(unknown))
    chain_id = raw.get("chainId")
    if type(chain_id) is not int or chain_id <= 0:  # pylint: disable=unidiomatic-typecheck
        fail("chainId")
    found = raw.get("competitions")
    if not isinstance(found, dict) or not found or set(found) - set(TYPES):
        fail("competitions (updown, neutral)")
    competitions = {}
    for kind, entry in found.items():
        if not isinstance(entry, dict) or set(entry) != set(_PROGRAM_FIELDS):
            fail(f"competitions.{kind}")
        competitions[kind] = Programs(**{
            ours: address(entry[theirs], f"competitions.{kind}.{theirs}")
            for theirs, ours in _PROGRAM_FIELDS.items()})
    safe = address(raw.get("safe"), "safe", zero=True)
    renounced = safe == _ZERO
    owners = raw.get("safeOwners")
    if not isinstance(owners, list) or (len(owners) != 0 if renounced else not owners):
        fail("safeOwners (empty once the rights are renounced)" if renounced else "safeOwners")
    owners = tuple(address(o, f"safeOwners[{i}]") for i, o in enumerate(owners))
    if len(set(owners)) != len(owners):
        fail("safeOwners (an owner twice)")
    guard = address(raw.get("safeGuard"), "safeGuard", zero=True)
    module_guard = address(raw.get("safeModuleGuard"), "safeModuleGuard", zero=True)
    if renounced and (guard != _ZERO or module_guard != _ZERO):
        fail("safeGuard and safeModuleGuard (zero once the rights are renounced)")
    return UpgradeState(
        chain_id=chain_id, safe=safe, safe_owners=owners, safe_guard=guard,
        safe_module_guard=module_guard, competitions=competitions,
    )


def problems(state: UpgradeState) -> list[str]:
    """What is wrong with a carried record for a release: both competitions, distinct parts."""
    found = []
    if sorted(state.competitions) != sorted(TYPES):
        found.append(f"the upgrade record needs exactly {TYPES}")
    parts = [a for p in state.competitions.values() for a in vars(p).values()]
    if len(set(parts)) != len(parts):
        found.append("the upgrade record names one address for two parts")
    if state.safe in parts:
        found.append("the Safe is also another part")
    if state.renounced and (state.safe_owners or {state.safe_guard, state.safe_module_guard}
                            != {_ZERO}):
        found.append("the upgrade rights are given up, yet the record carries the Safe's owners "
                     "or a guard")
    if not state.renounced and not state.safe_owners:
        found.append("the upgrade record carries no owner of the Safe")
    return found


# ── The direct reads ───────────────────────────────────────────────────────────────────────────

def _slot_address(word) -> str:
    return to_checksum_address(bytes(word).rjust(32, b"\0")[-20:])


def check(w3, state: UpgradeState) -> list[str]:  # pylint: disable=too-many-locals,too-many-branches
    """Reads the chain and compares it with ``state``; each difference, in words. The proxies'
    and the Safe's storage slots are read one by one (Multicall3 cannot read another contract's
    storage); everything else is one ``eth_call`` through Multicall3, so from one block. The
    Safe's threshold is never read. Once the rights are given up (``state.renounced``), each must
    be held by nobody and the Safe is not read at all."""
    renounced = state.renounced
    stops = []
    proxies = []
    for kind, p in state.competitions.items():
        label = _LABELS[kind]
        proxies += [(f"the {label} competition", p.competition, p.competition_admin,
                     p.competition_implementation),
                    (f"the {label} subaccount registry", p.registry, p.registry_admin,
                     p.registry_implementation)]
    admins = []
    for name, proxy, admin, program in proxies:
        found_admin = _slot_address(w3.eth.get_storage_at(proxy, ADMIN_SLOT))
        found_program = _slot_address(w3.eth.get_storage_at(proxy, IMPLEMENTATION_SLOT))
        if found_admin != admin:
            stops.append(f"{name}'s proxy administrator is now {found_admin}, not {admin}")
        if found_program != program:
            stops.append(f"{name}'s program is now {found_program}, not {program}")
        admins.append(found_admin)
    for name, slot, carried in () if renounced else (
            ("transaction guard", SAFE_GUARD_SLOT, state.safe_guard),
            ("module guard", SAFE_MODULE_GUARD_SLOT, state.safe_module_guard)):
        found = _slot_address(w3.eth.get_storage_at(state.safe, slot))
        if found != carried:
            stops.append(f"the Safe's {name} is now {found}, not {carried}")

    def text(to, signature, inputs=(), arguments=(), outputs=("address",), *, may_fail=False):
        return Read.text(to, signature, list(inputs), list(arguments), tuple(outputs),
                         may_fail=may_fail)

    kinds = list(state.competitions)
    reads = [
        *[text(a, "owner()", may_fail=True) for a in admins],
        *[text(state.competitions[k].beacon, "owner()", may_fail=True) for k in kinds],
        *[text(state.competitions[k].beacon, "implementation()", may_fail=True) for k in kinds],
        *[text(state.competitions[k].registry, "beacon()", may_fail=True) for k in kinds],
    ]
    if not renounced:
        reads += [text(state.safe, "getModulesPaginated(address,uint256)", ["address", "uint256"],
                       [_SENTINEL, 10], ["address[]", "address"]),
                  text(state.safe, "getOwners()", outputs=["address[]"])]
    answers = iter(one_block(w3, reads))
    rights = [name for name, *_ in proxies] + [
        f"the {_LABELS[k]} subaccounts (their beacon)" for k in kinds]
    holder = "nobody: the rights were given up" if renounced else f"the Safe {state.safe}"
    for name in rights:
        owner = next(answers)
        if owner is None:
            stops.append(f"who holds the right to upgrade {name} could not be read")
        elif to_checksum_address(owner) != state.safe:
            stops.append(f"the right to upgrade {name} is held by {to_checksum_address(owner)}, "
                         f"not {holder}")
    for k in kinds:
        program, carried = next(answers), state.competitions[k].subaccount_implementation
        if program is None or to_checksum_address(program) != carried:
            stops.append(f"the {_LABELS[k]} subaccounts' program is now "
                         f"{program and to_checksum_address(program)}, not {carried}")
    for k in kinds:
        beacon, carried = next(answers), state.competitions[k].beacon
        if beacon is None or to_checksum_address(beacon) != carried:
            stops.append(f"the {_LABELS[k]} registry names the beacon "
                         f"{beacon and to_checksum_address(beacon)}, not {carried}")
    if renounced:
        return stops
    modules, _ = next(answers)
    if modules:
        enabled = ", ".join(to_checksum_address(m) for m in modules)
        stops.append(f"the Safe has modules enabled ({enabled}), which act as the Safe without "
                     "its owners")
    owners = sorted(to_checksum_address(o) for o in next(answers))
    if owners != sorted(state.safe_owners) or len(set(owners)) != len(owners):
        stops.append(f"the Safe's owners are now {', '.join(owners)}, not "
                     f"{', '.join(state.safe_owners)}")
    return stops


def enforce(stops: list[str], action: str) -> None:
    """Stops a submission on any difference (``UpgradeChanged``), naming each."""
    if stops:
        raise UpgradeChanged(
            f"{action}: the upgrade settings on chain differ from what this SDK carries: "
            + "; ".join(stops) + ". Nothing was signed. Submissions stay stopped until a new "
            "release of the SDK carries the change (pip install -U \"yiedl-ai[v3]\"); taking a "
            "submission back still works")


def report(stops: list[str] | None, failure: str | None) -> str | None:
    """For a withdrawal, which never stops: what the reads found, in one line, if anything."""
    if failure:
        return f"the upgrade checks could not be made ({failure}); going on"
    if not stops:
        return None
    return ("Notice, the upgrade settings: " + "; ".join(stops)
            + ". Going on with the withdrawal")


def show(line: str) -> None:
    """Prints a line where a participant, or the log of an SDK that runs by itself, sees it."""
    print(line, file=sys.stderr, flush=True)


class Missing:  # pylint: disable=too-few-public-methods
    """In place of a ``Guard`` for a built-in competition whose network has no upgrade record
    naming it in this version: submissions stop, saying so; a withdrawal goes on with a line."""

    state = None

    def __init__(self, why: str):
        self.why = why

    def before(self, _w3, action: str, stop: bool) -> None:
        """Refuses a submission; prints a line before a withdrawal."""
        if stop:
            raise UpgradeChanged(f"{action}: {self.why}. Nothing was signed; taking a "
                                 "submission back still works")
        show(f"{action}: Notice: {self.why}. Going on with the withdrawal")


class Guard:  # pylint: disable=too-few-public-methods
    """Holds the chain to ``state`` before a submission (``Competition.check_upgrades``)."""

    def __init__(self, state: UpgradeState):
        self.state = state

    def before(self, w3, action: str, stop: bool) -> None:
        """Before a submission (``stop``): refuses on any difference. Before a withdrawal:
        prints what the reads find, also that they failed, and stops nothing."""
        if stop:
            enforce(check(w3, self.state), action)
            return
        try:
            found, failure = check(w3, self.state), None
        except Exception as error:  # pylint: disable=broad-exception-caught
            # As after a send: only the node's or the SDK's own words, never a transport error's
            # text, which can carry the RPC address.
            found, failure = None, type(error).__name__
            if isinstance(error, (Web3Exception, RPCUnavailable, RuntimeError)):
                failure = f"{failure}: {error}"[:300]
        line = report(found, failure)
        if line:
            show(f"{action}: {line}")


# ── The command ──────────────────────────────────────────────────────────────────────────────

def main(arguments: list[str] | None = None) -> int:
    """``python -m yiedl.v3.upgrades show``."""
    import argparse  # pylint: disable=import-outside-toplevel
    import importlib  # pylint: disable=import-outside-toplevel

    parser = argparse.ArgumentParser(prog="python -m yiedl.v3.upgrades")
    parser.add_argument("action", choices=["show"])
    parser.add_argument("--competition", choices=list(TYPES), default="updown",
                        help="read through this competition's settings (default updown); the "
                             "parts of both competitions, and the Safe while it holds the "
                             "upgrade rights, are read either way")
    options = parser.parse_args(sys.argv[1:] if arguments is None else arguments)
    api_module = importlib.import_module("yiedl.v3.api")
    try:
        api = api_module.YiedlAPI(competition_type=options.competition)
        found = api.upgrades()
        if not found["checked"]:
            print(found["message"])
            return 0
        for line in found["differences"]:
            print(f"difference: {line}")
        if not found["differences"]:
            print("no difference from what this version of the SDK carries")
    except (OSError, ValueError, RuntimeError) as error:
        show(f"stopped: {error}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
