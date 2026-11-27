"""What an RPC provider cannot bend, how amounts are read, and settings that pin the rest."""
# pylint: disable=protected-access
from decimal import Decimal

import pytest
from eth_account import Account

import copy
import pickle

from fakes import (  # pylint: disable=import-error
    COMPETITION, MAIN_ADDRESS, MAIN_KEY, OTHER_KEY, OWNER, Eth as _Eth, Signer as _Signer,
    api as _api, competition as _competition,
)

from yiedl.v3 import LocalKeySigner, Round, YiedlAPI, client
from yiedl.v3.api import _base_units
from yiedl.v3.crypto import submission_hash

GOOD = {"chainId": 999, "gas": 100_000, "maxFeePerGas": 10**9, "maxPriorityFeePerGas": 10**8,
        "value": 0, "nonce": 3, "to": COMPETITION, "data": "0x"}
MEANT = {"value": 0, "data": b""}


class _Call:  # pylint: disable=too-few-public-methods
    """A contract call whose built transaction is whatever the RPC made of it."""

    address = COMPETITION

    def __init__(self, built: dict):
        self.built = built

    def call(self, _options):
        """The dry run passes."""
        return True

    def build_transaction(self, options):
        """The RPC's fields, over the SDK's own."""
        return {**options, **self.built}

    @staticmethod
    def _encode_transaction_data():
        """The call data the SDK means: empty here."""
        return "0x"


@pytest.mark.parametrize("change", [
    {"gas": -21_000}, {"gas": 0}, {"gas": True}, {"gas": 1.0}, {"gas": None},
    {"maxFeePerGas": -1}, {"maxPriorityFeePerGas": -1}, {"maxPriorityFeePerGas": 2 * 10**9},
    {"maxFeePerGas": "1"}, {"value": -1}, {"chainId": 1}, {"chainId": True},
    {"gasPrice": 10**9}, {"maxFeePerBlobGas": 1}, {"blobVersionedHashes": []},
    {"maxFeePerGas": 10**12}, {"accessList": []}, {"authorizationList": []}, {"type": 1},
    {"type": 0}, {"to": "0x" + "66" * 20}, {"to": None}, {"nonce": -1}, {"nonce": "3"},
    {"input": "0x"}, {"value": 1}, {"value": True}, {"data": "0x01"}, {"data": "0xzz"},
    {"data": 5}, {"data": 0},
])
def test_a_contract_send_is_checked_before_signing(change):
    """Every contract send (approve, deposit, submit, transfers) goes through the same check:
    odd, negative or mixed fee fields, another chain, blob fields or a fee past the cap."""
    signer = _Signer()
    competition = _competition(_Eth(), signer)
    with pytest.raises(RuntimeError, match="nothing was signed"):
        competition._send("deposit", _Call({**GOOD, **change}))
    assert not signer.signed


@pytest.mark.parametrize("removed", ["maxPriorityFeePerGas", "maxFeePerGas", "gas"])
def test_a_missing_fee_field_is_refused(removed):
    """No price, no tip with a top price, or no gas limit: refused."""
    competition = _competition(_Eth(), _Signer())
    transaction = {k: v for k, v in GOOD.items() if k != removed}
    with pytest.raises(RuntimeError, match="nothing was signed"):
        competition._check_before_signing("test", transaction, COMPETITION, MEANT)


def test_a_legacy_price_is_capped_too():
    """A type-0 transaction's gasPrice counts like a top price."""
    competition = _competition(_Eth(), _Signer())
    legacy = {"chainId": 999, "gas": 100_000, "gasPrice": 10**9, "value": 0, "to": COMPETITION,
              "nonce": 0}
    competition._check_before_signing("test", legacy, COMPETITION, MEANT)
    with pytest.raises(RuntimeError, match="YIEDL_MAX_FEE"):
        competition._check_before_signing(
            "test", {**legacy, "gasPrice": 10**12}, COMPETITION, MEANT
        )


def test_a_good_contract_send_is_signed_for_the_pinned_chain():
    """Ordinary fields reach the signer unchanged, except the gas limit, which is the node's
    estimate with its margin (100,000 and 50,000 more)."""
    signer = _Signer()
    competition = _competition(_Eth(), signer)
    with pytest.raises(AssertionError, match="signed"):
        competition._send("deposit", _Call(GOOD))
    assert signer.signed[0]["chainId"] == 999 and signer.signed[0]["gas"] == 150_000
    assert all(signer.signed[0][k] == v for k, v in GOOD.items() if k != "gas")


def test_the_gas_limit_has_room_for_what_the_estimate_misses():
    """On staging4 a withdrawal sent at its estimate, 133,579, failed on chain, most likely out of
    gas: others had joined the round just before it, and a later withdrawal there needed about
    144,062, against an estimate of 144,442 (380 to spare). The limit sent
    is the larger of a quarter more and 50,000 more, never past a small block (3,000,000) unless
    the estimate is already; what is not a positive plain int is left for the checks to refuse."""
    assert client.with_margin(133_579) == 183_579 >= 144_062
    assert client.with_margin(144_442) == 194_442
    assert client.with_margin(1_000_000) == 1_250_000
    assert client.with_margin(2_320_000) == 2_900_000  # 15 moves into empty subaccounts
    assert client.with_margin(2_500_000) == 3_000_000  # capped at a small block
    assert client.with_margin(3_100_000) == 3_100_000  # past it already: as it is
    for odd in (None, 0, -1, True, 1.5, "100000"):
        assert client.with_margin(odd) is odd


def test_the_margin_counts_in_the_fee_limit():
    """The fee checked before signing is the limit with its margin: an estimate whose margin
    takes the most it could cost past YIEDL_MAX_FEE is refused, and nothing is signed."""
    price = 5 * 10**9
    assert int(client.MAX_FEE * 10**18) // price == 2_000_000  # the most gas the limit allows
    signer = _Signer()
    competition = _competition(_Eth(), signer)
    with pytest.raises(RuntimeError, match="YIEDL_MAX_FEE"):  # 1,900,000 and its margin
        competition._send("deposit", _Call({**GOOD, "maxFeePerGas": price, "gas": 1_900_000}))
    assert not signer.signed
    for odd in (0, None):  # a bad estimate is still refused, not mended
        with pytest.raises(RuntimeError, match="nothing was signed"):
            competition._send("deposit", _Call({**GOOD, "gas": odd}))
    assert not signer.signed


def test_a_failed_signature_leaves_no_key_behind():
    """The signing library's error is raised afresh: no key in the message, the chain of
    exceptions or any frame's variables."""
    signer = LocalKeySigner(MAIN_KEY)
    secret = MAIN_KEY[2:]
    with pytest.raises(ValueError, match="could not be signed") as caught:
        signer.sign_transaction({**GOOD, "gas": "not a number"})
    error = caught.value
    assert error.__context__ is None and error.__cause__ is None
    assert secret not in str(error)
    tb, frames = caught.tb.tb_next, 0  # past this test's own frame, which holds the key
    while tb is not None:
        frames += 1
        for value in tb.tb_frame.f_locals.values():
            assert secret not in repr(value).lower()
        tb = tb.tb_next
    assert frames == 1  # only LocalKeySigner.sign_transaction, none of the library's


def test_the_token_and_its_decimals_can_be_pinned(monkeypatch):
    """A token address or decimals other than the pinned ones stop everything."""
    pinned = "0x" + "44" * 20
    competition = _competition(_Eth(), None, token_address=pinned)
    monkeypatch.setattr(competition, "contract", type("C", (), {"functions": type(
        "F", (), {"token": lambda _self: type("Q", (), {"call": lambda _s: "0x" + "55" * 20})()}
    )()})())
    with pytest.raises(RuntimeError, match="not 0x4444.*the token this SDK expects"):
        _ = competition.token

    api = _api(token_decimals=6)
    api.competition._token.functions.decimals = _answering(18)
    with pytest.raises(RuntimeError, match="18 decimals, not the 6 this SDK expects"):
        api._units(1)
    api = _api()
    api.competition._token.functions.decimals = _answering(255)
    with pytest.raises(RuntimeError, match="impossible"):
        api._units(1)


def _answering(value):
    """A contract function whose call answers ``value``."""
    answer = type("Q", (), {"call": lambda _s: value})

    def function():
        return answer()

    return function


def _open_round(api, monkeypatch, threshold=10**6, earlier=0):
    """One open round of one asset, read from fakes; dry runs need no RPC."""
    public = Account.from_key(MAIN_KEY)._key_obj.public_key  # pylint: disable=no-value-for-parameter
    key = bytes([2 + (public.to_bytes()[-1] & 1)]) + public.to_bytes()[:32]
    round_ = Round(7, "Open", [1], ["BTC"], key, 0, 0, 0, 0, 0)
    monkeypatch.setattr(api.competition, "round", lambda _n: round_)
    monkeypatch.setattr(api.competition, "stake_threshold", lambda: threshold)
    monkeypatch.setattr(api.competition, "submission",
                        lambda *_: type("S", (), {"locked_stake": earlier})())
    monkeypatch.setattr(api.competition, "submit_calldata", lambda *_: "0x")
    monkeypatch.setattr(api.competition, "compute_submission_hash", submission_hash)
    monkeypatch.setattr(api.competition, "check_subaccount", lambda address, *_: address)
    monkeypatch.setattr(api.competition, "check_engine_and_oracle", lambda _action: None)
    api._address = "0x" + "52" * 20  # the chosen subaccount, as if read from the registry
    # The linked owner and its subaccount 2, as if read from the registry.
    monkeypatch.setattr(api, "_resolve", lambda: (1, OWNER, 2, api._address))
    api._decimals = 6


def test_the_stake_can_be_capped(monkeypatch):
    """Given or defaulted from the chain, a stake above the cap (max_stake) is refused."""
    api = _api(max_stake="5", token_decimals=6)
    _open_round(api, monkeypatch)
    assert api.upload_predictions(predictions={"BTC": 0.1}, round_num=7, stake=5,
                                  dry_run=True)["stake"] == 5
    with pytest.raises(ValueError, match="is above your max_stake"):
        api.upload_predictions(predictions={"BTC": 0.1}, round_num=7, stake="5.000001",
                               dry_run=True)
    _open_round(api, monkeypatch, earlier=6 * 10**6)  # an RPC pushing the default stake up
    with pytest.raises(ValueError, match="is above your max_stake"):
        api.upload_predictions(predictions={"BTC": 0.1}, round_num=7, dry_run=True)


@pytest.mark.parametrize("amount, decimals, units", [
    ("12345678901.123456789012345678", 18, 12345678901123456789012345678),
    ("1.5000000", 6, 1_500_000), (Decimal("1E+2"), 6, 100_000_000), (0.1, 6, 100_000),
    (7, 0, 7), ("0", 6, 0), (".5", 6, 500_000), ("5.", 6, 5_000_000),
])
def test_amounts_are_exact(amount, decimals, units):
    """No rounding at any size; trailing zeros past the decimals are fine."""
    assert _base_units(amount, decimals, "token") == units


def test_amounts_that_cannot_be_meant_are_refused():
    """Too many digits after the point, 2^256 or more, signs, exponents, odd types."""
    class Seven(str):
        """Is "3", prints as "7"."""

        def __str__(self):
            return "7"

    class Big(int):
        """Is 3, prints as 7."""

        def __str__(self):
            return "7"

    assert _base_units(Seven("3"), 0, "token") == 3
    assert _base_units(Big(3), 0, "token") == 3
    for amount in ("1.0000001", "9" * 400, 2**256, "-1", "1e3", "1_0", " ", ".", "1.2.3",
                   Decimal("NaN"), Decimal("-0"), float("inf"), 1e16, True, b"1", None):
        with pytest.raises(ValueError):
            _base_units(amount, 6, "token")
    with pytest.raises(ValueError):
        _base_units("0", 6, "token", positive=True)


@pytest.mark.parametrize("name, value", [
    ("YIEDL_MAX_FEE", "abc"), ("YIEDL_MAX_FEE", "-1"), ("YIEDL_CHAIN_ID", "abc"),
    ("YIEDL_CHAIN_ID", "-5"), ("YIEDL_TOKEN_DECIMALS", "x"), ("YIEDL_MAX_STAKE", "0"),
])
def test_bad_environment_settings_are_named(monkeypatch, name, value):
    """A setting that cannot be meant is a ValueError naming it."""
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError):
        _api()


def test_a_stake_cap_needs_pinned_decimals(monkeypatch):
    """With the RPC's decimals, a lie would scale the cap and the stake alike: refused. With them
    pinned, an RPC claiming other decimals stops the submission."""
    with pytest.raises(ValueError, match="a stake cap needs the token's decimals fixed"):
        _api(max_stake="10")
    api = _api(max_stake="10", token_decimals=6)
    _open_round(api, monkeypatch)
    api._decimals = None
    api.competition._token.functions.decimals = _answering(20)
    with pytest.raises(RuntimeError, match="20 decimals, not the 6 this SDK expects"):
        api.upload_predictions(predictions={"BTC": 0.1}, round_num=7, stake=5, dry_run=True)


def test_an_rpc_cannot_make_the_sdk_fetch_a_url():
    """Off-chain reads (EIP-3668), which follow a URL named in an RPC answer, are off."""
    provider = YiedlAPI("http://127.0.0.1:1", COMPETITION).competition.w3.provider
    assert provider.global_ccip_read_enabled is False
    assert _api().for_subaccount(2).competition.w3.provider.global_ccip_read_enabled is False


@pytest.mark.parametrize("where", ["from_key", "sign"])
def test_an_interrupt_while_a_key_is_in_use_leaves_no_key_behind(monkeypatch, where):
    """Ctrl-C (or any failure) inside key loading or signing is raised afresh: no frame left in
    the traceback holds the key."""
    main = LocalKeySigner(MAIN_KEY)
    secrets = {MAIN_KEY[2:]}

    def interrupt(*_args, **_kwargs):
        raise KeyboardInterrupt

    if where == "from_key":
        monkeypatch.setattr(Account, "from_key", interrupt)
        action = lambda: LocalKeySigner(MAIN_KEY)  # noqa: E731  pylint: disable=unnecessary-lambda-assignment
    else:
        monkeypatch.setattr(type(main._account), "sign_transaction", interrupt)
        action = lambda: main.sign_transaction(GOOD)  # noqa: E731  pylint: disable=unnecessary-lambda-assignment
    with pytest.raises(KeyboardInterrupt) as caught:
        action()
    assert caught.value.__context__ is None and caught.value.__cause__ is None
    tb = caught.tb.tb_next  # past this test's own frame
    while tb is not None:
        assert tb.tb_frame.f_code.co_name != "interrupt"  # the injected frame is not kept
        for value in tb.tb_frame.f_locals.values():
            shown = repr(value).lower()
            assert not any(secret in shown for secret in secrets)
        tb = tb.tb_next


def test_negative_ints_are_refused():
    """A negative int, or an int subclass holding one, is not an amount."""
    class Neg(int):
        """Prints as 5, is -5."""

        def __str__(self):
            return "5"

    for amount in (-1, Neg(-5)):
        with pytest.raises(ValueError):
            _base_units(amount, 6, "token")


def test_no_key_in_reprs_and_no_copies():
    """A signer prints its address only, and cannot be pickled or copied."""
    main = LocalKeySigner(MAIN_KEY)
    hidden = [MAIN_KEY[2:], str(int(MAIN_KEY, 16))]
    for shown in (repr(main), str(main)):
        assert not any(secret in shown.lower() for secret in hidden)
    for duplicate in (pickle.dumps, copy.copy, copy.deepcopy):
        with pytest.raises(TypeError, match="cannot be pickled"):
            duplicate(main)
    with pytest.raises(AttributeError):
        main.extra = 1  # pylint: disable=assigning-non-slot  # no __dict__ to show


@pytest.mark.parametrize("rpc_chain, tip, message", [
    (1, 10**8, "on chain 1, not 999"),
    (999, 10**15, "YIEDL_MAX_FEE"),
])
def test_an_rpc_cannot_bend_what_is_signed(rpc_chain, tip, message):
    """Another chain, or fees past the limit, are refused before signing."""
    signer = _Signer()
    competition = _competition(_Eth(chain_id=rpc_chain), signer)
    with pytest.raises(RuntimeError, match=message):
        competition._send("submit", _Call({**GOOD, "maxPriorityFeePerGas": tip,
                                           "maxFeePerGas": max(tip, 10**9)}))
    assert not signer.signed


@pytest.mark.parametrize("transaction", [
    {"chainId": 1, "gas": 21_000, "maxFeePerGas": 1, "maxPriorityFeePerGas": 0},
    {"chainId": 999, "gas": 21_000},
    {"chainId": 999, "gas": "21000", "maxFeePerGas": 1, "maxPriorityFeePerGas": 0},
    {"chainId": 999, "gas": 21_000, "maxFeePerGas": 1, "maxPriorityFeePerGas": 2},
])
def test_incomplete_or_foreign_transactions_are_refused(transaction):
    """Each check of ``_check_before_signing`` on its own."""
    competition = _competition(_Eth(), _Signer())
    with pytest.raises(RuntimeError, match="nothing was signed"):
        competition._check_before_signing(
            "test", {"to": COMPETITION, "nonce": 0, **transaction}, COMPETITION,
            {"value": 0, "data": b""},
        )


@pytest.mark.parametrize("settings", [{"chain_id": 0}, {"chain_id": True}, {"max_fee": "0"},
                                      {"max_fee": "-1"}, {"max_fee": "Infinity"}])
def test_bad_settings_are_refused(settings):
    """A chain id or fee limit that cannot be meant."""
    with pytest.raises(ValueError):
        _competition(_Eth(), None, **settings)


def test_a_bad_key_leaves_no_trace():
    """A wrong key is refused without the key in the message or in the frame's variables."""
    bad = MAIN_KEY[:-1] + "z"
    with pytest.raises(ValueError, match="not a valid private key") as caught:
        LocalKeySigner(bad)
    assert bad[2:] not in str(caught.value)
    frame = caught.tb.tb_next.tb_frame if caught.tb.tb_next else caught.tb.tb_frame
    assert all(bad[2:] not in repr(value) for value in frame.f_locals.values())
    assert caught.value.__context__ is None or bad[2:] not in str(caught.value.__context__)
    assert LocalKeySigner(MAIN_KEY + "\n").address == LocalKeySigner(MAIN_KEY).address


def test_what_is_sent_must_be_the_call_meant(monkeypatch):
    """A call whose recipient or call data is not the one worked out apart from it (the checked
    subaccount, the ``submit`` call data) is refused before anything is read or signed."""
    signer = _Signer()
    competition = _competition(_Eth(), signer)
    monkeypatch.setattr(_Call, "call", lambda *_: pytest.fail("dry-run reached"))
    with pytest.raises(RuntimeError, match="not the call the SDK meant; nothing was signed"):
        competition._send("submit", _Call(GOOD), "0x" + "52" * 20, b"")
    with pytest.raises(RuntimeError, match="not the call the SDK meant; nothing was signed"):
        competition._send("submit", _Call(GOOD), COMPETITION, b"\x01")
    assert not signer.signed


# ── Gas in the account ─────────────────────────────────────────────────────────────────────────

def _account(monkeypatch, gas_wei, payer_key=MAIN_KEY, base=10**8, tip=10**8):
    """``get_account`` of an API whose key holds ``gas_wei``, at the fake chain's prices."""
    api = _api(key=payer_key)
    api._decimals = 6
    api._address = "0x" + "52" * 20
    eth = api.competition.w3.eth
    eth.balances = {LocalKeySigner(payer_key).address: gas_wei}
    eth.max_priority_fee = tip
    blocks = {None: {}, "no base fee": {"baseFeePerGas": None}}
    eth.get_block = lambda _which: blocks.get(base, {"baseFeePerGas": base})
    competition = api.competition
    monkeypatch.setattr(competition, "check_subaccount", lambda address, *_a, **_k: address)
    for name, value in (("free_balance", 0), ("locked_balance", 0)):
        monkeypatch.setattr(competition, name, lambda _address, value=value: value)
    monkeypatch.setattr(competition, "can_submit", lambda *_: True)
    monkeypatch.setattr(api, "_resolve", lambda: (1, OWNER, 2, api._address))
    return api.get_account()


def test_the_account_shows_the_gas_and_how_far_it_goes(monkeypatch):
    """The gas in whole coins, and submissions it covers as the node counts each before taking
    it: the limit the SDK sends for one (300,000 with its margin, 375,000) at the top price it
    sets (the tip plus twice the base fee, 3e8 wei here), so 1.125e14 wei a submission. Fewer
    than 20 is low."""
    each = 375_000 * 3 * 10**8
    assert each == client.with_margin(300_000) * client.max_fee_per_gas(10**8, 10**8)
    account = _account(monkeypatch, 6 * 10**15)
    assert account["gas"] == Decimal("0.006") and account["gas_covers"] == 53
    assert account["gas_address"] == MAIN_ADDRESS and account["gas_low"] is False
    assert account["sender"] == MAIN_ADDRESS and account["can_submit"] is True
    for wei, covers, low in [(20 * each, 20, False), (20 * each - 1, 19, True),
                             (each - 1, 0, True), (0, 0, True)]:
        account = _account(monkeypatch, wei)
        assert (account["gas_covers"], account["gas_low"]) == (covers, low), wei
    # Nine times the base fee, as on staging4 in a flood: 375,000 x 1.8e9 wei each.
    assert _account(monkeypatch, 3 * 10**15, base=9 * 10**8, tip=0)["gas_covers"] == 4


def test_no_price_from_the_chain_means_no_count_and_no_alarm(monkeypatch):
    """A chain with no fee at all, or no base fee in its blocks and no tip."""
    for base in (0, None, "no base fee"):
        for tip in (0, 1, 10**8):  # a tip alone is no price either
            account = _account(monkeypatch, 10**15, base=base, tip=tip)
            assert account["gas_covers"] is None and account["gas_low"] is False
            assert account["gas"] == Decimal("0.001")
        assert _account(monkeypatch, 0, base=base, tip=0)["gas_low"] is True  # no gas at all


def test_the_gas_shown_is_the_keys(monkeypatch):
    """The key pays for what it sends, so its own gas is the one shown."""
    account = _account(monkeypatch, 3 * 10**15, payer_key=OTHER_KEY)
    assert account["gas_address"] == LocalKeySigner(OTHER_KEY).address
    assert account["gas"] == Decimal("0.003")
