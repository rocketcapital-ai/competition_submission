"""The link string: how a delegate key is linked to its owner, with nothing to type back.

The participant runs::

    python -m yiedl.v3.link make

and pastes the one string it prints on the website's Daily page. The website links the key as
the owner's delegate. Nothing goes back into the SDK: from then on it finds the owner, and that
owner's subaccounts, from the chain alone (``YiedlAPI.status``).

The string holds this key's signed permission, one per competition asked for, for a new
one-time "link key" to name the owner, and that link key's secret. So the string is a secret
until it is used or expires (one hour by default, never more than 7 days): whoever holds it can
link this key to an owner of their choosing. It is printed for the participant and is never
written to a file or a log by the SDK.

Every command uses delegate key 1 of the SDK's folder (``python -m yiedl.v3.keystore list``),
or ``--delegate NAME_OR_NUMBER`` another. Other commands, each for the built-in competitions (or
``--competition updown|neutral``, or the one ``YIEDL_COMPETITION_ADDRESS`` names):

- ``status``: whether the key is linked, and to which owner, with that owner's subaccounts;
- ``revoke``: cancels every link string of this key not yet used (sent by the key: it needs the
  chain's coin, HYPE, for gas);
- ``leave``: unlinks the key from its owner (also sent by the key, also needs HYPE);
- ``forget-owner``: clears the owner the SDK recorded for this key, after linking it again to
  another owner on purpose.
"""
from __future__ import annotations

import argparse
import base64
import importlib
import json
import os
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from eth_utils import to_checksum_address

from yiedl.v3.client import (
    ContractRefused,
    LinkRefused,
    delegate_link_typed_data,
    plain_int,
    typed_data_digest,
    typed_data_signer,
)

#: The start of every link string: it says the string is a secret.
LINK_PREFIX = "yiedl-secret-delegate-link:v1:"
#: How long a link string stays usable unless asked otherwise, in seconds.
DEFAULT_LINK_VALIDITY = 3600
#: The registry's cap on a link statement's validity (``MAX_LINK_VALIDITY``), in seconds.
MAX_LINK_VALIDITY = 7 * 24 * 3600
#: How far the node's latest block time may be from this computer's clock, in seconds.
MAX_CLOCK_DRIFT = 300
SECRET_WARNING = (
    "This string is a SECRET until it is used or expires: whoever holds it can link this key to "
    "an owner of their choosing. Paste it only on the website's Daily page, in your own browser. "
    "Do not send it, save it or share it."
)


@dataclass(frozen=True)
class LinkString:
    """A link string made by ``make_link_string``. ``text`` is the string to paste, a secret, left
    out of the repr so that printing this object does not show it. ``delegate`` is this key's
    address, the one the website shows; ``valid_until`` is the Unix time it expires;
    ``competitions`` names, for each competition, its type, registry and the nonce signed."""

    text: str = field(repr=False)
    delegate: str
    valid_until: int
    competitions: tuple[tuple[str, str, int], ...]

    def __reduce__(self):
        raise TypeError("a link string is a secret: it cannot be pickled or copied")


def encode_link(chain_id: int, delegate: str, link_key_secret: bytes, valid_until: int,
                statements: list[tuple[str, int, bytes]]) -> str:
    """The link string, in the registry's format (the contracts' own Python library writes the
    same bytes): ``LINK_PREFIX`` and the URL-safe base64, without padding, of a compact JSON object
    with the chain, the delegate, the link key's secret, the end of validity and one statement
    (registry, nonce, signature) per competition."""
    if len(link_key_secret) != 32 or not statements:
        raise ValueError("a link string needs a 32-byte link key and at least one statement")
    payload = {
        "chainId": chain_id,
        "delegate": to_checksum_address(delegate),
        "linkKey": "0x" + bytes(link_key_secret).hex(),
        "validUntil": valid_until,
        "registries": [
            {"registry": to_checksum_address(registry), "nonce": nonce,
             "signature": "0x" + bytes(signature).hex()}
            for registry, nonce, signature in statements
        ],
    }
    text = json.dumps(payload, separators=(",", ":"))
    return LINK_PREFIX + base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


def make_link_string(*apis, valid_seconds: int = DEFAULT_LINK_VALIDITY) -> LinkString:
    """The link string for the key of ``apis`` (``YiedlAPI`` objects, one per competition to link
    in, all with the same key and chain), valid ``valid_seconds`` from the chain's latest block.

    A new one-time link key is made from the operating system's random source for every string,
    and kept nowhere. For each competition, the registry must be built in or given explicitly;
    its nonce for this key is read, the ``DelegateLink`` typed data is built here from the chain
    id and registry address the SDK holds, and its digest is compared with the registry's own
    ``delegateLinkDigest``. Any difference, another chain, or a node time more than 5 minutes
    from this computer's clock raises ``LinkRefused`` before anything is signed. The nonces are
    recorded in the SDK's note before they are signed, so that ``revoke_link_offers`` can check
    them later."""
    from yiedl.v3.keystore import _random_signer  # pylint: disable=import-outside-toplevel

    return _make(apis, valid_seconds, _random_signer)


def _key_and_chain(apis) -> tuple:
    """The signer, its address and the chain all ``apis`` share, once each competition has a
    registry the SDK holds, and the RPC of each serves that chain."""
    if not apis:
        raise ValueError("give at least one YiedlAPI to link in")
    signer = apis[0].competition.signer
    if signer is None:
        raise LinkRefused("a link string needs the delegate's key: make one with python -m "
                          "yiedl.v3.keystore new")
    if not callable(getattr(signer, "sign_delegate_link", None)):
        raise LinkRefused("this signer cannot sign a link statement; use a LocalKeySigner")
    delegate = to_checksum_address(signer.address)
    chain_id = apis[0].competition.chain_id
    registries = []
    for api in apis:
        competition = api.competition
        if competition.signer is None or to_checksum_address(
                competition.signer.address) != delegate or competition.chain_id != chain_id:
            raise LinkRefused("every competition of one link string needs the same key and chain")
        if competition._registry_address is None:  # pylint: disable=protected-access
            raise LinkRefused(
                f"the {api.competition_type} competition at {competition.address} is not built "
                "into this SDK and no registry_address was given: a link string is signed only "
                "for a registry the SDK holds; nothing was signed"
            )
        registries.append(competition._registry_address)  # pylint: disable=protected-access
    if len(set(registries)) != len(registries):
        raise LinkRefused("the same competition was asked for twice")
    for api in apis:
        served = api.competition.w3.eth.chain_id
        if served != chain_id:
            raise LinkRefused(f"the RPC serves chain {served}, not chain {chain_id}; nothing was "
                              "signed")
    return signer, delegate, chain_id


def _valid_until(api, valid_seconds: int) -> int:
    """``valid_seconds`` after the chain's latest block time, once that time is within
    ``MAX_CLOCK_DRIFT`` of this computer's clock."""
    if not plain_int(valid_seconds) or not 0 < valid_seconds <= MAX_LINK_VALIDITY:
        raise ValueError(f"valid_seconds is a whole number from 1 to {MAX_LINK_VALIDITY}")
    chain_time = int(api.competition.w3.eth.get_block("latest")["timestamp"])
    if abs(chain_time - int(time.time())) > MAX_CLOCK_DRIFT:
        raise LinkRefused(f"the RPC's latest block time ({chain_time}) is far from this "
                          "computer's clock; check both. Nothing was signed")
    return chain_time + valid_seconds


def _make(apis, valid_seconds, new_link_key) -> LinkString:  # pylint: disable=too-many-locals
    """``make_link_string``, with the maker of the link key given, for fixed test vectors."""
    signer, delegate, chain_id = _key_and_chain(apis)
    valid_until = _valid_until(apis[0], valid_seconds)
    link_key = new_link_key()
    try:
        link_address = to_checksum_address(link_key.address)
        if link_address == delegate:
            raise LinkRefused("the link key came out as the delegate key; nothing was signed")
        statements = []
        for api in apis:
            competition = api.competition
            registry = competition.registry  # the one the competition names, checked both ways
            if registry.address != competition._registry_address:  # pylint: disable=protected-access
                raise LinkRefused("the registry is not the one the SDK holds; nothing was signed")
            nonce = competition.delegate_nonce(delegate)
            typed = delegate_link_typed_data(chain_id, registry.address, delegate, link_address,
                                             nonce, valid_until)
            served = competition.delegate_link_digest(delegate, link_address, nonce, valid_until)
            if typed_data_digest(typed) != served:
                raise LinkRefused(
                    f"the registry {registry.address} gives another DelegateLink digest than the "
                    "one the SDK worked out: the RPC, the registry or the chain is not what it "
                    "should be. Nothing was signed"
                )
            statements.append((api, registry.address, nonce, typed))
        # Every registry agreed: recorded first, then signed.
        for api, registry, nonce, _ in statements:
            api.pin_note().record_signed(chain_id, registry, nonce, valid_until)
        signed = []
        for api, registry, nonce, typed in statements:
            signature = signer.sign_delegate_link(chain_id, registry, link_address, nonce,
                                                  valid_until)
            if len(signature) != 65 or typed_data_signer(typed, signature) != delegate:
                raise LinkRefused("the key's signature does not check out; nothing was printed")
            signed.append((registry, nonce, signature))
        text = encode_link(chain_id, delegate, link_key._secret(),  # pylint: disable=protected-access
                           valid_until, signed)
    finally:
        link_key = None  # noqa: F841  pylint: disable=unused-variable  # kept nowhere
    return LinkString(
        text=text, delegate=delegate, valid_until=valid_until,
        competitions=tuple((api.competition_type, registry, nonce)
                           for api, registry, nonce, _ in statements),
    )


# ── The command ──────────────────────────────────────────────────────────────────────────────

def _apis(competition_type: str | None, delegate: str | None = None):
    """One ``YiedlAPI`` per competition the command is for, all with one key, unlocked once:
    ``delegate`` (a number or name) if given, as ``YiedlAPI`` finds one otherwise."""
    # Imported when the command runs: ``yiedl.v3.api`` imports this module.
    api_module = importlib.import_module("yiedl.v3.api")
    deployments = importlib.import_module("yiedl.v3.deployments")
    signer = api_module.find_signer(delegate=delegate)
    if signer is None:
        raise RuntimeError("there is no delegate key yet: make one with python -m "
                           "yiedl.v3.keystore new")
    if competition_type is not None or os.environ.get("YIEDL_COMPETITION_ADDRESS"):
        return [api_module.YiedlAPI(signer=signer, competition_type=competition_type)]
    return [api_module.YiedlAPI(signer=signer, competition_type=kind)
            for kind in deployments.TYPES]


def _when(unix_time: int) -> str:
    return datetime.fromtimestamp(unix_time, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _print_status(api) -> None:
    status = api.status()
    print(f"{api.competition_type}: key {status['key']}")
    if not status["linked"]:
        print(f"  {status['message']}")
        return
    print(f"  linked to owner {status['owner_number']}, wallet {status['owner']}")
    if status.get("link_offers_open"):
        print(f"  {status['link_offers_open']}")
    if not status["subaccounts"]:
        print("  no subaccount yet: the owner creates them on the website's Daily page")
    for entry in status["subaccounts"]:
        submitted = {True: "submitted", False: "not submitted", None: "no round open"}[
            entry["submitted"]]
        print(f"  {entry['number']}. {entry['address']}  free {entry['free']}  "
              f"locked {entry['locked']}  {submitted}")


def main(arguments: list[str] | None = None) -> int:  # pylint: disable=too-many-branches
    """``python -m yiedl.v3.link make|status|revoke|leave|forget-owner``."""
    parser = argparse.ArgumentParser(prog="python -m yiedl.v3.link")
    parser.add_argument("action", choices=["make", "status", "revoke", "leave", "forget-owner"])
    parser.add_argument("--competition", choices=["updown", "neutral"], default=None,
                        help="only this competition (default: both built-in ones)")
    parser.add_argument("--delegate", default=None, metavar="NAME_OR_NUMBER",
                        help="which of the SDK's delegate keys (python -m yiedl.v3.keystore "
                             "list; default: 1)")
    parser.add_argument("--minutes", type=int, default=DEFAULT_LINK_VALIDITY // 60,
                        help="how long a new link string stays valid (default 60, at most "
                             f"{MAX_LINK_VALIDITY // 60})")
    options = parser.parse_args(sys.argv[1:] if arguments is None else arguments)
    try:
        apis = _apis(options.competition, options.delegate)
        if options.action == "make":
            link = make_link_string(*apis, valid_seconds=options.minutes * 60)
            print(f"Delegate key: {link.delegate}")
            print(f"For: {', '.join(kind for kind, _, _ in link.competitions)}; valid until "
                  f"{_when(link.valid_until)}")
            print()
            print(link.text)
            print()
            print(SECRET_WARNING)
            print("Then run: python -m yiedl.v3.link status. If you pasted it anywhere else, run "
                  "python -m yiedl.v3.link revoke at once; this key needs a little HYPE for gas to "
                  "revoke or to unlink itself.")
        elif options.action == "status":
            for api in apis:
                _print_status(api)
        elif options.action == "revoke":
            for api in apis:
                done = api.revoke_link_offers()
                print(f"{api.competition_type}: link strings cancelled, {done['transactions']}")
        elif options.action == "leave":
            for api in apis:
                print(f"{api.competition_type}: unlinked, {api.remove_self_as_delegate()}")
        else:
            for api in apis:
                forgotten = api.forget_owner()
                print(f"{api.competition_type}: "
                      + (f"forgot owner {forgotten[0]} ({forgotten[1]})" if forgotten
                         else "no owner was recorded"))
    except (OSError, ValueError, RuntimeError, ContractRefused) as error:
        print(f"stopped: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
