"""``python -m yiedl.v3.keystore send-hype``: the key's own HYPE to a wallet, after its password
and a typed yes, through the same checks before signing as everything else; on the scripted
RPC, so the real web3 stack builds and signs it."""
# pylint: disable=redefined-outer-name
import pytest
from eth_account import Account

from scripted import (  # pylint: disable=import-error,unused-import
    COMPETITION, DELEGATE, DELEGATE_KEY, decoded, rpc_fixture,
)
from test_keystore import typed  # pylint: disable=import-error

from yiedl.v3 import client, keystore

WALLET = client.to_checksum_address("0x" + "5a" * 20)  # no code on the scripted chain


@pytest.fixture(autouse=True)
def a_key(monkeypatch):
    """The scripted chain's delegate key, as my-delegate, locked quickly."""
    real = Account.encrypt
    monkeypatch.setattr(keystore.Account, "encrypt",
                        lambda key, password, **_more: real(key, password, kdf="scrypt",
                                                            iterations=2**4))
    keystore.create_delegate("my-delegate", DELEGATE_KEY, "pw")


def _answer(monkeypatch, said):
    asked = []

    def fake(prompt):
        asked.append(prompt)
        return said

    monkeypatch.setattr("builtins.input", fake)
    return asked


def test_it_sends_the_amount_to_the_wallet_after_the_password_and_yes(rpc, monkeypatch, capsys):
    """Exactly that value, to that wallet, with no call data, 21,000 gas at the SDK's top price,
    signed for HyperEVM by the key; what it will do is shown before the yes."""
    prompts = typed(monkeypatch, "pw")
    asked = _answer(monkeypatch, "yes")
    assert keystore.main(["send-hype", "my-delegate", WALLET, "0.25"]) == 0
    output = capsys.readouterr()
    kind, chain, signer, to, fields = decoded(rpc.raw[0])
    assert (kind, chain, signer, to) == (2, 999, DELEGATE, WALLET)
    assert fields["value"] == 25 * 10**16 and not fields["data"]
    assert fields["gas"] == 21_000
    assert fields["maxFeePerGas"] == client.max_fee_per_gas(rpc.base, rpc.tip)
    assert prompts == ["Password for delegate 1 (my-delegate) (hidden): "]
    assert asked == ["Type yes to send it: "]
    assert (f"Send 0.25 HYPE from delegate 1 (my-delegate) ({DELEGATE}) to "
            f"{WALLET} on HyperEVM, paying at most "
            "0.00000441 HYPE in fees.") in output.out
    assert "Sent: 0x" in output.out and len(rpc.raw) == 1


def test_all_sends_the_balance_less_the_most_the_fee_can_be(rpc, monkeypatch):
    """``all``: what the key holds, less 21,000 gas at the top price, so the node takes it."""
    rpc.hype[DELEGATE] = 3 * 10**15
    typed(monkeypatch, "pw")
    _answer(monkeypatch, "yes")
    assert keystore.main(["send-hype", "my-delegate", WALLET, "all"]) == 0
    fields = decoded(rpc.raw[0])[4]
    assert fields["value"] == 3 * 10**15 - 21_000 * client.max_fee_per_gas(rpc.base, rpc.tip)


def test_anything_but_yes_sends_nothing_and_the_password_is_always_asked(rpc, monkeypatch,
                                                                         capsys, tmp_path):
    """A saved password file is never used for this; and only ``yes`` sends."""
    with open(keystore.password_path(keystore.find("my-delegate")), "w",
              encoding="utf-8") as file:
        file.write("pw")
    for said in ("", "y", "YES please", "no"):
        prompts = typed(monkeypatch, "pw")
        _answer(monkeypatch, said)
        assert keystore.main(["send-hype", "my-delegate", WALLET, "0.1"]) == 1
        assert prompts and "Nothing was sent." in capsys.readouterr().out
    assert not rpc.raw


@pytest.mark.parametrize("to, amount, said", [
    ("0x1234", "1", "is not an address"),
    (WALLET, "-1", "is not an amount of HYPE"),
    (WALLET, "nan", "is not an amount of HYPE"),
    (WALLET, "lots", "is not an amount of HYPE"),
    (WALLET, "0.0000000000000000001", "has more than 18 decimals"),
    # The last two digits of a real address swapped, its case kept: a typo the checksum catches.
    ("0xe0a7EB81b11AfcCFB19543431aF06F9C7b19DF15", "1", client.NOT_CHECKSUMMED),
    (WALLET.lower(), "1", client.NO_CAPITALS),
    ("0x" + WALLET[2:].upper(), "1", client.NO_CAPITALS),
])
def test_a_bad_address_or_amount_is_refused_before_the_password(rpc, monkeypatch, capsys, to,
                                                                amount, said):
    """Nothing is asked, read or sent for an argument that cannot be right: an address must be
    checksummed, so that a typo in it is caught, and an amount must fit HYPE's 18 decimals."""
    monkeypatch.setattr("getpass.getpass", lambda _prompt: pytest.fail("asked"))
    assert keystore.main(["send-hype", "my-delegate", to, amount]) == 1
    assert said in capsys.readouterr().err and not rpc.raw


@pytest.mark.parametrize("to, said", [
    (COMPETITION, "is a contract, not a wallet"),
    (DELEGATE, "the key itself or the zero address"),
    ("0x" + "00" * 20, "the key itself or the zero address"),
])
def test_a_contract_the_key_itself_or_zero_is_refused_before_signing(rpc, monkeypatch, capsys,
                                                                     to, said):
    """Coin goes only to another plain wallet."""
    typed(monkeypatch, "pw")
    _answer(monkeypatch, "yes")
    assert keystore.main(["send-hype", "my-delegate", to, "0.1"]) == 1
    error = capsys.readouterr().err
    assert said in error and "nothing was sent" in error and not rpc.raw


def test_more_than_the_key_holds_is_refused_before_asking_yes(rpc, monkeypatch, capsys):
    """The amount and the most the fee can be must both fit in what the key holds."""
    rpc.hype[DELEGATE] = 10**15
    typed(monkeypatch, "pw")
    monkeypatch.setattr("builtins.input", lambda _prompt: pytest.fail("asked yes"))
    assert keystore.main(["send-hype", "my-delegate", WALLET, "0.001"]) == 1
    assert "holds 0.001 HYPE: not enough to send 0.001" in capsys.readouterr().err
    assert keystore.main(["send-hype", "my-delegate", WALLET]) == 2  # no amount
    assert not rpc.raw


def test_send_coin_itself_takes_only_a_checksummed_address(rpc, monkeypatch):
    """Code calling ``send_coin`` is held to the same rule as the command; a good address goes
    through, and an amount ending exactly at the 18th decimal is kept whole."""
    from yiedl.v3 import YiedlAPI, LocalKeySigner  # pylint: disable=import-outside-toplevel
    competition = YiedlAPI(competition_type="updown",
                           signer=LocalKeySigner(DELEGATE_KEY)).competition
    for wrong, said in (("0xe0a7EB81b11AfcCFB19543431aF06F9C7b19DF15", client.NOT_CHECKSUMMED),
                        (WALLET.lower(), client.NO_CAPITALS)):
        with pytest.raises(ValueError) as caught:
            competition.send_coin(wrong, 10**15, 10**9)
        assert str(caught.value) == said
    assert not rpc.raw
    assert client.typed_address(WALLET) == WALLET
    assert client.typed_address("0x" + "33" * 20) == "0x" + "33" * 20  # no letters: nothing to case
    typed(monkeypatch, "pw")
    _answer(monkeypatch, "yes")
    assert keystore.main(["send-hype", "my-delegate", WALLET, "0.000000000000000001"]) == 0
    assert decoded(rpc.raw[0])[4]["value"] == 1
