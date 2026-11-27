"""The link string, against a scripted chain: what is signed, what a lying node cannot get signed,
the expiry, a fresh link key every time, and the same bytes as the contract repository's own
Python library."""
# pylint: disable=protected-access
import base64
import json
import os
import pickle
import secrets
import subprocess
from pathlib import Path

import pytest
from eth_account import Account
from eth_utils import keccak

from scripted import (  # pylint: disable=import-error,unused-import
    COMPETITION, DELEGATE, DELEGATE_KEY, OTHER_COMPETITION, OTHER_REGISTRY, REGISTRY, STRANGER_KEY,
    decoded, rpc_fixture,
)
from yiedl.v3 import LinkRefused, LinkString, LocalKeySigner, YiedlAPI, client, link
from yiedl.v3.link import LINK_PREFIX

VECTOR = json.loads((Path(__file__).parent / "vectors" / "link-string.json").read_text("utf-8"))
CONTRACTS_REPO = os.environ.get("YIEDL_CONTRACTS_REPO")


def _api(competition=COMPETITION, registry=REGISTRY, key=DELEGATE_KEY, **more) -> YiedlAPI:
    signer = key if not isinstance(key, str) else LocalKeySigner(key)
    return YiedlAPI("http://127.0.0.1:1", competition, signer=signer, registry_address=registry,
                    token_decimals=6, **more)


def _both(**more):
    return _api(**more), _api(OTHER_COMPETITION, OTHER_REGISTRY, **more)


def parse(text: str) -> dict:
    """A link string read back, as the website reads it: with or without padding, spaces around
    ignored."""
    text = text.strip()
    assert text.startswith(LINK_PREFIX)
    body = text[len(LINK_PREFIX):]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


class CountingSigner:  # pylint: disable=too-few-public-methods
    """A local key that counts what it is asked to sign."""

    def __init__(self, key=DELEGATE_KEY):
        self.key = LocalKeySigner(key)
        self.address = self.key.address
        self.keystore_path = None
        self.links, self.transactions = [], []

    def sign_delegate_link(self, *values):
        """Counted, then signed by the real key."""
        self.links.append(values)
        return self.key.sign_delegate_link(*values)

    def sign_transaction(self, transaction):
        """Counted, then signed by the real key."""
        self.transactions.append(transaction)
        return self.key.sign_transaction(transaction)


# ── What is signed ─────────────────────────────────────────────────────────────────────────────

def test_the_string_holds_the_delegates_signed_statement_for_each_competition_asked(rpc):
    """One statement per competition asked for, each with the registry's nonce, all sharing one
    link key and one end; each signature is the delegate's, over the DelegateLink typed data
    built for chain 999 and that registry, and the registry's digest is that typed data's."""
    rpc.link_nonces = {(OTHER_REGISTRY, DELEGATE): 4}
    made = link.make_link_string(*_both())
    payload = parse(made.text)
    assert list(payload) == ["chainId", "delegate", "linkKey", "validUntil", "registries"]
    assert (payload["chainId"], payload["delegate"]) == (999, DELEGATE)
    assert payload["validUntil"] == rpc.time + 3600 == made.valid_until
    link_address = Account.from_key(payload["linkKey"]).address  # pylint: disable=no-value-for-parameter
    assert link_address != DELEGATE
    assert [(r["registry"], r["nonce"]) for r in payload["registries"]] == [
        (REGISTRY, 0), (OTHER_REGISTRY, 4)]
    for entry in payload["registries"]:
        typed = client.delegate_link_typed_data(999, entry["registry"], DELEGATE, link_address,
                                                entry["nonce"], made.valid_until)
        signature = bytes.fromhex(entry["signature"][2:])
        assert len(signature) == 65 and signature[-1] in (27, 28)
        assert client.typed_data_signer(typed, signature) == DELEGATE
        assert client.typed_data_digest(typed) == rpc.digest(entry["registry"], [
            DELEGATE, link_address, entry["nonce"], made.valid_until])[0]
    assert made.competitions == (("updown", REGISTRY, 0), ("updown", OTHER_REGISTRY, 4))
    assert made.delegate == DELEGATE
    assert not rpc.raw  # nothing is sent


def test_only_the_competitions_asked_for(rpc):
    """One competition asked for: one statement."""
    payload = parse(_api().make_link_string().text)
    assert [r["registry"] for r in payload["registries"]] == [REGISTRY]
    with pytest.raises(LinkRefused, match="asked for twice"):
        link.make_link_string(_api(), _api())
    assert not rpc.raw


def test_the_string_never_holds_the_delegates_private_key(rpc):
    """Neither the string nor what it decodes to holds the delegate's key, in any form."""
    made = link.make_link_string(*_both())
    secret = DELEGATE_KEY[2:].lower()
    decoded_text = json.dumps(parse(made.text)).lower()
    for form in (secret, secret.upper(), base64.b64encode(bytes.fromhex(secret)).decode()):
        assert form not in made.text and form.lower() not in decoded_text
    assert parse(made.text)["linkKey"][2:] != secret
    assert not rpc.raw


def test_a_new_link_key_from_the_systems_random_source_every_time(rpc, monkeypatch):
    """Two strings never share a link key; each comes from ``secrets``, the operating system's
    random source; the link key is in no file the SDK writes."""
    drawn = []
    real = secrets.token_bytes

    def counted(size):
        drawn.append(size)
        return real(size)

    monkeypatch.setattr(secrets, "token_bytes", counted)
    first, second = (parse(_api().make_link_string().text) for _ in range(2))
    assert first["linkKey"] != second["linkKey"] and len(drawn) >= 2 and set(drawn) == {32}
    note = Path(_api().pin_note().path).read_text("utf-8")
    for payload in (first, second):
        assert payload["linkKey"][2:] not in note and payload["linkKey"] not in note
    assert not rpc.raw


def test_the_string_is_kept_out_of_reprs_and_copies(rpc):
    """Printing the result shows the delegate and the end, not the secret; it cannot be
    pickled."""
    made = _api().make_link_string()
    assert made.text not in repr(made) and DELEGATE in repr(made)
    with pytest.raises(TypeError, match="secret"):
        pickle.dumps(made)
    assert isinstance(made, LinkString)


# ── The expiry ─────────────────────────────────────────────────────────────────────────────────

def test_an_hour_by_default_and_never_past_seven_days(rpc):
    """From the chain's latest block time; 7 days is the most, as the registry caps it."""
    assert _api().make_link_string().valid_until == rpc.time + 3600
    assert _api().make_link_string(7 * 24 * 3600).valid_until == rpc.time + 7 * 24 * 3600
    for refused in (7 * 24 * 3600 + 1, 0, -1, True, 1.5, "60"):
        with pytest.raises(ValueError, match="valid_seconds"):
            _api().make_link_string(refused)
    assert not rpc.raw


@pytest.mark.parametrize("drift", [301, -301, 10**6])
def test_a_node_time_far_from_this_clock_is_refused(rpc, drift, monkeypatch):
    """More than 5 minutes between the node's latest block and this computer: nothing is
    signed. This computer's clock is held still, so that a second passing between the two reads
    cannot bring a drift of 301 back to the 300 that is allowed."""
    now = rpc.time
    monkeypatch.setattr(link.time, "time", lambda: float(now))
    rpc.time += drift
    signer = CountingSigner()
    with pytest.raises(LinkRefused, match="far from this computer's clock"):
        _api(key=signer).make_link_string()
    assert not signer.links and not rpc.raw


# ── A lying node ───────────────────────────────────────────────────────────────────────────────

def test_a_node_giving_another_digest_gets_nothing_signed(rpc):
    """The registry's digest is only compared, never signed: another one stops everything, for
    every competition of the string, before any is signed or recorded."""
    rpc.digest_lie = b"\x11" * 32
    signer = CountingSigner()
    apis = _both(key=signer)
    with pytest.raises(LinkRefused, match="another DelegateLink digest"):
        link.make_link_string(*apis)
    assert not signer.links and not rpc.raw
    assert apis[0].pin_note().signed(999, REGISTRY) is None


def test_a_node_on_another_chain_gets_nothing_signed(rpc):
    """The chain id is built in; a node serving another chain is refused."""
    rpc.chain = 1
    signer = CountingSigner()
    with pytest.raises(LinkRefused, match="serves chain 1, not chain 999"):
        _api(key=signer).make_link_string()
    assert not signer.links


def test_a_registry_the_sdk_does_not_hold_is_never_signed_for(rpc):
    """A competition that is not built in and has no registry given: the registry would come
    from the node, so no string is made for it. A registry the competition does not name is
    refused too."""
    signer = CountingSigner()
    with pytest.raises(LinkRefused, match="not built into this SDK and no registry_address"):
        _api(registry=None, key=signer).make_link_string()
    with pytest.raises(RuntimeError, match="the registry this SDK expects"):
        _api(registry=OTHER_REGISTRY, key=signer).make_link_string()
    assert not signer.links


def test_a_node_giving_another_nonce_is_caught_by_the_revocation_check(rpc):
    """A nonce cannot be checked when the string is made: whatever the node says is signed, and
    recorded first. A revocation then checks that the registry's nonce is above the highest
    recorded, and revokes again, at most three times in all, saying so if that is not enough."""
    rpc.nonce_lie = 2
    api = _api()
    payload = parse(api.make_link_string().text)
    assert payload["registries"][0]["nonce"] == 2
    assert api.pin_note().signed(999, REGISTRY) == (2, rpc.time + 3600)
    rpc.nonce_lie = None  # the real nonce is 0: a statement at 2 would be usable later
    done = api.revoke_link_offers()
    assert (done["nonce"], done["highest_signed"], len(done["transactions"])) == (3, 2, 3)
    rpc.nonce_lie = 9
    api.make_link_string()
    rpc.nonce_lie = None
    with pytest.raises(RuntimeError, match="still not above 9"):
        api.revoke_link_offers()
    assert len(rpc.raw) == 6


def test_a_revocation_is_exactly_that_transaction(rpc):
    """To the registry, no value, exactly ``revokeLinkOffers()``, signed by the key for chain
    999; one is enough when the nonce passes the highest signed."""
    api = _api()
    api.make_link_string()
    done = api.revoke_link_offers()
    assert (done["nonce"], done["highest_signed"], len(done["transactions"])) == (1, 0, 1)
    kind, chain, sender, to, fields = decoded(rpc.raw[0])
    assert (kind, chain, sender, to, fields["value"]) == (2, 999, DELEGATE, REGISTRY, 0)
    assert bytes(fields["data"]) == keccak(text="revokeLinkOffers()")[:4]
    assert done["transactions"] == ["0x" + keccak(hexstr=rpc.raw[0]).hex()]


def test_a_signer_that_cannot_sign_link_statements_is_refused(rpc):
    """Only a key that signs the statement it builds itself: no other signer is asked."""
    plain = type("Plain", (), {"address": DELEGATE, "sign_transaction": lambda *_: b""})()
    with pytest.raises(LinkRefused, match="cannot sign a link statement"):
        _api(key=plain).make_link_string()


def test_a_local_key_signs_no_digest_or_foreign_typed_data():
    """The key offers transactions and its own link statement: nothing that takes a digest, a
    message or typed data from elsewhere."""
    public = {n for n in dir(LocalKeySigner) if not n.startswith("_")}
    assert public == {"address", "keystore_path", "sign_delegate_link", "sign_transaction"}


def test_the_link_statement_needs_every_value_whole():
    """No float, bool or negative value reaches the typed data."""
    for bad in (1.0, True, -1, 2**256):
        with pytest.raises(ValueError):
            client.delegate_link_typed_data(999, REGISTRY, DELEGATE, DELEGATE, bad, 1)


# ── The same bytes as the contract repository's library ───────────────────────────────────────

def _fixed(rpc, monkeypatch):
    """The vector's inputs on the scripted chain, with the vector's link key."""
    rpc.time = VECTOR["time"]
    monkeypatch.setattr(link.time, "time", lambda: VECTOR["time"])
    rpc.link_nonces = {(REGISTRY, DELEGATE): 0, (OTHER_REGISTRY, DELEGATE): 3}
    return link._make(_both(), VECTOR["valid_seconds"],
                      lambda: LocalKeySigner(VECTOR["link_key"]))


def test_the_string_is_byte_for_byte_the_contract_librarys(rpc, monkeypatch):
    """The same inputs give the very string the contract repository's ``make_delegate_link``
    gave (``vectors/link-string.json``), and that string reads back as made."""
    made = _fixed(rpc, monkeypatch)
    assert made.text == VECTOR["link_string"]
    payload = parse(VECTOR["link_string"])
    assert payload["linkKey"] == VECTOR["link_key"] and payload["delegate"] == DELEGATE
    assert payload["validUntil"] == VECTOR["time"] + VECTOR["valid_seconds"]
    assert parse(VECTOR["link_string"] + "==\n") == payload  # padding and spaces are ignored
    assert link.encode_link(999, DELEGATE, bytes.fromhex(VECTOR["link_key"][2:]),
                            payload["validUntil"],
                            [(r["registry"], r["nonce"], bytes.fromhex(r["signature"][2:]))
                             for r in payload["registries"]]) == VECTOR["link_string"]


@pytest.mark.skipif(
    not CONTRACTS_REPO or not (Path(CONTRACTS_REPO) / "python" / ".venv").is_dir(),
    reason="YIEDL_CONTRACTS_REPO is not set to a contract repository with its python/.venv")
def test_both_directions_with_the_contract_library_itself(rpc, monkeypatch):
    """Run with the contract repository's own Python, read-only: its ``make_delegate_link`` gives
    this SDK's string for the same inputs, and its ``parse_delegate_link`` reads a string this
    SDK made with a fresh link key."""
    made = _fixed(rpc, monkeypatch)
    fresh = _api(key=STRANGER_KEY).make_link_string()  # a real link key, from the system
    inputs = {k: VECTOR[k] for k in ("chain_id", "delegate_key", "link_key", "registries",
                                      "nonces", "time", "valid_seconds")}
    answer = subprocess.run(
        [str(Path(CONTRACTS_REPO) / "python" / ".venv" / "bin" / "python"), "-I", "-B",
         str(Path(__file__).parent / "contracts_library_link.py"), json.dumps(inputs)],
        input=fresh.text, capture_output=True, text=True, check=True, timeout=120,
    )
    result = json.loads(answer.stdout)
    assert result["made"] == made.text
    ours = parse(fresh.text)
    assert result["parsed"] == {
        "chain_id": 999, "delegate": ours["delegate"], "link_key": ours["linkKey"],
        "valid_until": ours["validUntil"],
        "registries": {r["registry"]: [r["nonce"], r["signature"]] for r in ours["registries"]},
    }


def test_after_a_link_in_one_competition_the_other_offers_a_revocation(rpc):
    """A string for both competitions, used in one only: the other's status, linked or not,
    says the string may still be used there and how to cancel it; a revocation there closes
    it."""
    up, neutral = _both()
    link.make_link_string(up, neutral)
    rpc.link_nonces[REGISTRY, DELEGATE] = 1  # the website used the string in UpDown
    assert "link_offers_open" not in up.status()
    rpc.delegates = {}  # not linked in Neutral (the scripted chain has one table for both)
    waiting = neutral.status()
    assert waiting["linked"] is False
    assert "revoke_link_offers()" in waiting["link_offers_open"]
    neutral.revoke_link_offers()
    assert "link_offers_open" not in neutral.status()
    (_, _, _, to, _), = (decoded(r) for r in rpc.raw)
    assert to == OTHER_REGISTRY


# ── The command ────────────────────────────────────────────────────────────────────────────────

def test_the_commands_status_revoke_leave_and_forget(rpc, monkeypatch, capsys):
    """``status`` prints the owner and the subaccounts, ``revoke`` and ``leave`` send the key's
    own transactions to the registry, ``forget-owner`` clears the record."""
    monkeypatch.setenv("YIEDL_PRIVATE_KEY", DELEGATE_KEY)
    monkeypatch.setenv("YIEDL_COMPETITION_ADDRESS", COMPETITION)
    monkeypatch.setenv("YIEDL_REGISTRY_ADDRESS", REGISTRY)
    with pytest.warns(UserWarning):
        assert link.main(["status"]) == 0
        out = capsys.readouterr().out
        assert "linked to owner 1" in out and "2. " in out
        assert link.main(["revoke"]) == 0
        assert link.main(["leave"]) == 0
        assert "unlinked" in capsys.readouterr().out
        assert link.main(["status"]) == 0
        assert "not linked" in capsys.readouterr().out
        assert link.main(["forget-owner"]) == 0
        assert "forgot owner 1" in capsys.readouterr().out
    data = [bytes(decoded(r)[4]["data"]) for r in rpc.raw]
    assert data == [keccak(text="revokeLinkOffers()")[:4], keccak(text="removeSelfAsDelegate()")[:4]]
    monkeypatch.delenv("YIEDL_PRIVATE_KEY")
    assert link.main(["status"]) == 1
    assert "python -m yiedl.v3.keystore new" in capsys.readouterr().err


def test_the_command_prints_the_string_the_address_the_expiry_and_the_warning(rpc, monkeypatch,
                                                                               capsys):
    """``make`` prints the delegate's address next to the string, when it expires, that it is a
    secret, and that the key needs HYPE to revoke; nothing is logged or written but the note."""
    monkeypatch.setenv("YIEDL_PRIVATE_KEY", DELEGATE_KEY)
    monkeypatch.setenv("YIEDL_COMPETITION_ADDRESS", COMPETITION)
    monkeypatch.setenv("YIEDL_REGISTRY_ADDRESS", REGISTRY)
    with pytest.warns(UserWarning, match="not a competition built into this SDK"):
        assert link.main(["make", "--minutes", "30"]) == 0
    out = capsys.readouterr().out
    text = next(line for line in out.splitlines() if line.startswith(LINK_PREFIX))
    assert parse(text)["validUntil"] == rpc.time + 1800
    assert f"Delegate key: {DELEGATE}" in out and "UTC" in out
    assert "SECRET until it is used or expires" in out and "HYPE" in out
    assert "revoke" in out
    with pytest.warns(UserWarning):
        assert link.main(["make", "--minutes", str(7 * 24 * 60 + 1)]) == 1
    assert "valid_seconds" in capsys.readouterr().err
