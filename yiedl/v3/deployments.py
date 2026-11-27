"""The competitions this SDK knows, built in, so that a participant sets nothing but a key and a
subaccount number.

For each chain and competition type: the competition's address, its subaccount registry's, the
token staked in it, that token's decimals, and the scoring engine and price oracle the competition
uses. An object made for a built-in competition holds its RPC provider to all of them: a provider
that names another registry, another token, other decimals, another scoring engine or another
oracle, is refused before anything is signed.

For each chain, the upgrade record (``UPGRADES``, ``yiedl.v3.upgrades``): the Safe that holds the
upgrade rights, its owners and guards, and per competition the upgradeable parts, which the chain
is held to before every submission.
"""
from __future__ import annotations

import sys
import warnings
from dataclasses import dataclass
from enum import StrEnum

from eth_utils import is_checksum_address, to_checksum_address

from yiedl.v3.upgrades import parse_upgrade_state



class CompetitionType(StrEnum):
    """The daily competition an object is for, which every ``YiedlAPI`` must be told:
    ``CompetitionType.UPDOWN`` or ``CompetitionType.NEUTRAL``. The plain texts ``"updown"`` and
    ``"neutral"`` are the same."""

    UPDOWN = "updown"
    NEUTRAL = "neutral"


TYPES = tuple(kind.value for kind in CompetitionType)
_CHOOSE = ("say which competition this is for: competition_type=CompetitionType.UPDOWN or "
           "CompetitionType.NEUTRAL (from yiedl.v3 import CompetitionType)")


@dataclass(frozen=True)
class Deployment:  # pylint: disable=too-many-instance-attributes
    """One competition as deployed: its address, its subaccount registry's, its token's, the
    token's decimals, the addresses of its scoring engine and its price oracle, and the block the
    competition was created in (``None`` when not known)."""

    competition: str
    registry: str
    token: str
    decimals: int
    scoring_engine: str
    oracle: str
    deployment_block: int | None = None


# Which deployment the table below is, replaced together with it: "staging" while it holds a test
# deployment, so that testing and the simulation need a key and nothing else; "production", with
# production's addresses, before a release. While it is "staging" the SDK says so once per process
# (``announce``) and ``status()`` shows it. A release (any version that is not a development or
# pre-release) must carry "production" and no staging address: the tests refuse one that does not.
NETWORK: str | None = "production"
# What the notice names while NETWORK is "staging": the deployment and its token. Set together
# with a staging table; empty while the table is production's.
STAGING_NAME, STAGING_TOKEN = "", ""
# Chain id, then competition type. From the deployment's own record, checked on chain.
# Production (deployed 27 Nov 2026), checked on HyperEVM on 27 Nov 2026: code at every address,
# each competition naming its registry, token, scoring engine and oracle, each registry its
# competition, its beacon and its weekly (v1) competition, the token YIEDL with 6 decimals,
# maxHeldAssets 200, maxSubaccounts 20 (25 since the Safe raised it, read on chain later on 27 Nov
# 2026), no round opened yet, and the blocks of the creation receipts.
_TOKEN = "0x1A3f7c3Bd7e2e436699964399218B4E6407C9C75"  # YIEDL
_ORACLE = "0xdDE8e9575F3d63c0F73eB72b44A5713FbEbC824f"
BUILT_IN: dict[int, dict[str, Deployment]] = {999: {
    "updown": Deployment(
        "0x3AD364ec381b6512D42B65083e745946C9Cd4cda", "0x2C9CbfE0FC9cBBBab16f0f39c95729f5bcC7E552",
        _TOKEN, 6, "0xa1f8F2A1279191dA22A942Afc099E7ec030F18E6", _ORACLE, 52351527),
    "neutral": Deployment(
        "0x4Aa7593d683C21a7Bc418A01fBA2F278A840E8F2", "0x82f404C1aFe44f7D201442bf90d9e1a733235228",
        _TOKEN, 6, "0x2A6C56f4464BEfE37c16a0E52bff87dB2A0C00E5", _ORACLE, 52354760),
}}
# Chain id, then the upgrade record of that network (``yiedl.v3.upgrades``): the Safe that holds
# the six upgrade rights, its owners and its guards, and per competition its proxies, their
# administrators, the programs behind them, the beacon and the subaccounts' program, in the
# record's JSON form (``upgrades.parse_upgrade_state``). Production's, read from the chain on 27
# Nov 2026 and checked there with ``upgrades.check``.
UPGRADE_RECORDS: dict[int, str] = {999: """{"version": 2, "chainId": 999,
 "safe": "0xD337194626fAe69CF70C38d48e93a8e2aF8f1aDb",
 "safeOwners": ["0x2875eCE9345640e5959B60F64C1B491Fa4feA457",
                "0xD982a1De8c85Bd2F553CfDA4508Fd0c8b67F0C20"],
 "safeGuard": "0x0000000000000000000000000000000000000000",
 "safeModuleGuard": "0x0000000000000000000000000000000000000000",
 "competitions": {
  "updown": {"competition": "0x3AD364ec381b6512D42B65083e745946C9Cd4cda",
             "registry": "0x2C9CbfE0FC9cBBBab16f0f39c95729f5bcC7E552",
             "competitionAdmin": "0x913D947989AcAdcb8a0e5aC9caDc4979B89693d7",
             "registryAdmin": "0xEF162EF4c60778a601f13aCc707Bb77A60BEf50b",
             "competitionImplementation": "0xDf728B7A49B6274197e0Cbbe0D68C6244A567826",
             "registryImplementation": "0x9e6C787F09D5b08226AFb4c642B6cd37d34eB243",
             "beacon": "0xdDB994B69Cc47498EF642A5ba482749f6e61911a",
             "subaccountImplementation": "0x9D07825497ceDcc6B16BCc1C29D549F25edff385"},
  "neutral": {"competition": "0x4Aa7593d683C21a7Bc418A01fBA2F278A840E8F2",
              "registry": "0x82f404C1aFe44f7D201442bf90d9e1a733235228",
              "competitionAdmin": "0x8EafdfB4E8422a0cF2E64774756FF37b2b0594E9",
              "registryAdmin": "0x37a18ac2CB73239985ccAf2335102E676a6F2ff6",
              "competitionImplementation": "0x8556b068c3f5bF90816D2b85Ed00d7ca71beBC20",
              "registryImplementation": "0x4Ec0aD60fA7E6D3A5e674eBe870291f0D716B8Cd",
              "beacon": "0x617caC5b7835F2Aae30249453E1bBC56ABb375eA",
              "subaccountImplementation": "0x46F688c99beca84f44Ba2913dE05Af7bcEcb9cDb"}}}"""}
UPGRADES: dict = {chain: parse_upgrade_state(text) for chain, text in UPGRADE_RECORDS.items()}
_ANNOUNCED = []


def staging_notice() -> str | None:
    """The line said while the table is a staging deployment's, or ``None``."""
    if NETWORK != "staging":
        return None
    return (f"yiedl-ai: this build talks to the {STAGING_NAME} test deployment (token "
            f"{STAGING_TOKEN}, not real YIEDL), not the real daily competitions")


def announce() -> None:
    """Says ``staging_notice`` on stderr, once per process."""
    notice = staging_notice()
    if notice and not _ANNOUNCED:
        _ANNOUNCED.append(notice)
        print(notice, file=sys.stderr)


def built_in(chain_id: int, competition_type: str) -> Deployment | None:
    """The built-in competition of this type on this chain, if this version knows one."""
    return BUILT_IN.get(chain_id, {}).get(competition_type)


def of_address(chain_id: int, address: str) -> tuple[str, Deployment] | None:
    """The built-in competition at ``address`` on this chain, with its type, if it is one."""
    address = to_checksum_address(address)
    for competition_type, deployment in BUILT_IN.get(chain_id, {}).items():
        if to_checksum_address(deployment.competition) == address:
            return competition_type, deployment
    return None


def resolve(chain_id: int, competition_type: str | None, address: str | None, environment):
    """The competition an object is for: its address, its type, and its ``Deployment`` if it is
    a built-in one. Without ``address`` it is the built-in competition of ``competition_type``,
    which must then be given (``CompetitionType``): none is chosen for anyone. An ``address``
    that is a built-in competition's is that competition, and a ``competition_type`` that says
    otherwise is refused. Any other address
    (staging, a test) takes nothing from the table, and one left in the environment says so.
    Without ``address``, ``environment``'s ``YIEDL_COMPETITION_ADDRESS`` stands in for it."""
    from_environment = not address
    address = address or environment.get("YIEDL_COMPETITION_ADDRESS")
    if competition_type is not None:
        if not isinstance(competition_type, str) or competition_type not in TYPES:
            raise ValueError(f"competition_type is CompetitionType.UPDOWN or "
                             f"CompetitionType.NEUTRAL, not {competition_type!r}")
        competition_type = CompetitionType(competition_type).value  # the plain text
    where = "YIEDL_COMPETITION_ADDRESS" if from_environment else "competition_address"
    if address:
        address = address.strip()
        found = of_address(chain_id, address)
        if found is None:
            if from_environment:
                warnings.warn(
                    f"{where} is set to {address}, which is not a competition built into this "
                    "SDK: its registry, token, decimals, scoring engine and oracle are not "
                    "checked. Unset it for the real competition.", stacklevel=3,
                )
            return address, competition_type or TYPES[0], None
        if competition_type not in (None, found[0]):
            raise ValueError(
                f"competition_type is {competition_type!r}, but {where} is the built-in "
                f"{found[0]} competition: leave one of them out"
            )
        return (address, *found)
    if competition_type is None:
        raise ValueError(_CHOOSE)
    known = built_in(chain_id, competition_type)
    if known is None and chain_id not in BUILT_IN and BUILT_IN:
        raise ValueError(
            f"there is no {competition_type} daily competition on chain {chain_id}: "
            "leave the chain out (YIEDL_CHAIN_ID) for HyperEVM"
        )
    if known is None:
        raise ValueError(
            f"this version of yiedl-ai does not have the daily competitions yet (no "
            f"{competition_type} competition is built in)"
        )
    return known.competition, competition_type, known


def pins(known: Deployment | None, registry_address, token_address, token_decimals):
    """The registry, token address, decimals, scoring engine and oracle an object holds its RPC
    to. A built-in competition's are its own: one given that differs is refused, never used in
    their place. Another competition has no scoring engine or oracle to hold to (``None``)."""
    if known is None:
        return registry_address, token_address, token_decimals, None, None
    for given, fixed, name, setting in (
        (registry_address, known.registry, "registry", "YIEDL_REGISTRY_ADDRESS"),
        (token_address, known.token, "token", "YIEDL_TOKEN_ADDRESS"),
    ):
        if given and to_checksum_address(given) != to_checksum_address(fixed):
            raise ValueError(
                f"this is a built-in competition: its {name} is fixed. Leave the {name} address "
                f"out ({setting})"
            )
    if token_decimals is not None and token_decimals != known.decimals:
        raise ValueError(
            "this is a built-in competition: its token's decimals are fixed. Leave them out "
            "(YIEDL_TOKEN_DECIMALS)"
        )
    return (to_checksum_address(known.registry), to_checksum_address(known.token),
            known.decimals, to_checksum_address(known.scoring_engine),
            to_checksum_address(known.oracle))


def upgrade_state(chain_id: int, competition: str, known: Deployment | None, given):
    """The upgrade record an object holds the chain to: a built-in competition's is the one built
    in for its network, and one given is refused (``None`` when this version carries none that
    names it: the caller then stops submissions); another competition's is the one given
    (staging, tests), which must name it, or ``None``: its upgrades are then not checked."""
    if known is not None:
        if given is not None:
            raise ValueError("this is a built-in competition: its upgrade record is built in. "
                             "Leave upgrade_state out")
        record = UPGRADES.get(chain_id)
        if record is None or record.programs_of(competition) is None:
            return None
        return record
    if given is None:
        return None
    if given.chain_id != chain_id:
        raise ValueError(f"the upgrade record given is for chain {given.chain_id}, not {chain_id}")
    if given.programs_of(competition) is None:
        raise ValueError(f"the upgrade record given does not name the competition {competition}")
    return given


def problems(table: dict, upgrades: dict | None = None) -> list[str]:  # pylint: disable=too-many-branches
    """What is wrong with a table of built-in competitions: every chain needs both types, real
    checksummed addresses, a registry of its own for each competition, and one token with one
    number of decimals for both; and, given ``upgrades``, an upgrade record for each chain that
    names the same competitions and registries."""
    found = []
    for chain_id in sorted(set(upgrades or {}) - set(table)):
        found.append(f"chain {chain_id} has an upgrade record but no competitions")
    for chain_id, entries in table.items():
        if upgrades is not None:
            record = upgrades.get(chain_id)
            if record is None:
                found.append(f"chain {chain_id} has no upgrade record")
            else:
                from yiedl.v3 import upgrades as upgrade_rules  # pylint: disable=import-outside-toplevel

                found += [f"chain {chain_id}: {p}" for p in upgrade_rules.problems(record)]
                for kind, entry in entries.items():
                    programs = record.competitions.get(kind)
                    if programs is None or (programs.competition, programs.registry) != (
                            entry.competition, entry.registry):
                        found.append(f"chain {chain_id}: the upgrade record's {kind} competition "
                                     "or registry is not the table's")
                if record.chain_id != chain_id:
                    found.append(f"chain {chain_id}: the upgrade record is for another chain")
        if sorted(entries) != sorted(TYPES):
            found.append(f"chain {chain_id} needs exactly {TYPES}, has {sorted(entries)}")
            continue
        addresses = [a for d in entries.values()
                     for a in (d.competition, d.registry, d.token, d.scoring_engine, d.oracle)]
        found += [f"chain {chain_id}: {a} is not a checksummed address" for a in addresses
                  if not is_checksum_address(a)]
        up, neutral = entries["updown"], entries["neutral"]
        if up.competition == neutral.competition:
            found.append(f"chain {chain_id}: both competitions have one address")
        if up.registry == neutral.registry:
            found.append(f"chain {chain_id}: both competitions have one registry")
        if len({up.competition, up.registry, neutral.competition, neutral.registry,
                up.token}) != 5:
            found.append(f"chain {chain_id}: a registry or the token is also a competition")
        for name, d in entries.items():
            if len({d.competition, d.registry, d.token, d.scoring_engine, d.oracle}) != 5:
                found.append(f"chain {chain_id}: {name}'s scoring engine or oracle is also another "
                             "of its addresses")
        if up.token != neutral.token:
            found.append(f"chain {chain_id}: the token must be one for both")
        if type(up.decimals) is not int or not 0 <= up.decimals == neutral.decimals <= 36:  # pylint: disable=unidiomatic-typecheck
            found.append(f"chain {chain_id}: the decimals must be one whole number for both")
    return found
