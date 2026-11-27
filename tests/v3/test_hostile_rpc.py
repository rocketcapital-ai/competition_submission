"""The real web3 stack against a scripted RPC on chain 999: what an honest one gets signed, and
what a lying one cannot."""
# pylint: disable=protected-access
import requests
import pytest
from eth_abi import decode, encode
from eth_utils import keccak
from web3 import Web3
from web3.exceptions import TimeExhausted, Web3Exception, Web3ValidationError, Web3ValueError

from scripted import (  # pylint: disable=import-error,unused-import
    COMPETITION, DELEGATE, DELEGATE_KEY, ROUND, SUB2, decoded, rpc_fixture,
)
import scripted  # pylint: disable=import-error
from make_vectors import old_format, seal_plain  # pylint: disable=import-error
from yiedl.v3 import (
    Competition, LocalKeySigner, NotConfirmed, RPCUnavailable, SealCheckFailed, SealedSubmission,
    YiedlAPI, client, seal, submission_hash,
)

MAIN_KEY = DELEGATE_KEY


def _api(**settings):
    return YiedlAPI("http://127.0.0.1:1", COMPETITION, signer=LocalKeySigner(MAIN_KEY),
                    subaccount=2, **settings)


def test_an_honest_rpc_gets_exactly_what_was_meant(rpc):
    """A submission and its withdrawal go to the subaccount, a release to the competition: type
    2, chain 999, the delegate's signature, no value, no access list."""
    api = _api()
    api.upload_predictions(predictions={"BTC": 0.1}, round_num=ROUND, stake=2)
    api.withdraw_submission(ROUND)
    api.release_stake(ROUND)
    found = [decoded(raw) for raw in rpc.raw]
    assert [(d[0], d[1], d[2], d[3]) for d in found] == [
        (2, 999, DELEGATE, SUB2), (2, 999, DELEGATE, SUB2), (2, 999, DELEGATE, COMPETITION),
    ]
    assert all(not d[4].get("accessList") and d[4]["value"] == 0 for d in found)


@pytest.mark.parametrize("lie", [
    {"chain": 1}, {"tip": 10**15}, {"base": 10**14}, {"gas": 10**9}, {"gas": 0},
])
def test_a_lying_rpc_gets_nothing_signed(rpc, lie):
    """Another chain, a huge tip or base fee, a huge or zero gas estimate: nothing is broadcast,
    neither a submission nor its withdrawal. (A wrong chain may already be refused by web3
    itself.)"""
    rpc.__dict__.update(lie)
    api = _api()
    refused = (RuntimeError, Web3ValidationError)
    with pytest.raises(refused, match="nothing was signed|chain ID"):
        api.withdraw_submission(ROUND)
    with pytest.raises(refused, match="nothing was signed|chain ID"):
        api.upload_predictions(predictions={"BTC": 0.1}, round_num=ROUND, stake=2)
    assert not rpc.raw


def test_a_commitment_the_contract_does_not_compute_stops_the_submission(rpc):
    """The contract's own ``computeSubmissionHash`` must give our commitment: otherwise the
    operator would invalidate the submission, so nothing is signed, dry run or not."""
    rpc.hash_lie = b"\x07" * 32
    api = _api()
    for dry_run in (True, False):
        with pytest.raises(SealCheckFailed, match="computes another commitment") as e:
            api.upload_predictions(predictions={"BTC": 0.1}, round_num=ROUND, stake=2,
                                   dry_run=dry_run)
        assert e.value.reason == 2 and "nothing was sent" in str(e.value)
    assert not rpc.raw


def test_a_sealed_key_the_operator_cannot_open_is_not_sent(rpc):
    """A submission sealed elsewhere goes through the same check of its sealed key's shape."""
    competition = _api().competition
    sealed = seal(SUB2, ROUND, [0] * 2, bytes(competition.round(ROUND).public_key), assets=2)
    broken = SealedSubmission(sealed.submission_hash, sealed.sealed_key[:-1],
                              sealed.encrypted_prediction)
    with pytest.raises(SealCheckFailed, match="137") as failed:
        competition.submit_calldata(ROUND, broken, 2)
    assert failed.value.reason == 0
    assert not rpc.raw


def test_the_cap_on_held_assets_is_read_before_sending(rpc):
    """A cap of 0 refuses every submission; a prediction holding more assets than the cap is
    refused; one at the cap goes. Nothing is signed for a refusal, dry run or not."""
    api = _api()
    for dry_run in (True, False):
        rpc.max_held = 0
        with pytest.raises(ValueError, match="maxHeldAssets is 0"):
            api.upload_predictions(predictions={"BTC": 0.1}, round_num=ROUND, stake=2,
                                   dry_run=dry_run)
        rpc.max_held = 1
        with pytest.raises(ValueError, match="holds 2 assets .* at most 1 .*nothing was sent"):
            api.upload_predictions(predictions={"BTC": 0.1, "ETH": -0.1}, round_num=ROUND,
                                   stake=2, dry_run=dry_run)
    assert not rpc.raw
    api.upload_predictions(predictions={"BTC": 0.1, "ETH": 0}, round_num=ROUND, stake=2)
    rpc.max_held = 2
    api.upload_predictions(predictions={"BTC": 0.1, "ETH": -0.1}, round_num=ROUND, stake=2)
    assert len(rpc.raw) == 2


def test_lengths_that_are_not_compact_or_list_more_than_the_round_are_not_sent(rpc):
    """The old format's length for this 2-asset round, and 3 entries for 2 assets, are refused
    before signing."""
    competition = _api().competition
    sealed = seal(SUB2, ROUND, [1, 2], bytes(competition.round(ROUND).public_key), assets=2)
    for encrypted, problem in ((bytes(16 * 2 + 28), "not in the compact format"),
                               (bytes(18 * 3 + 28), "lists 3 held assets, more than")):
        with pytest.raises(ValueError, match=problem):
            competition.submit_calldata(ROUND, SealedSubmission(
                sealed.submission_hash, sealed.sealed_key, encrypted), 2)
    assert not rpc.raw


@pytest.mark.parametrize("symbols", [["BTC", "ETH", "SOL"], ["BTC"], ["BTC", "BTC"]])
def test_symbols_that_are_not_one_per_asset_stop_everything(rpc, symbols):
    """Symbols of another number than the round's asset ids, or a symbol twice, would build a
    prediction of the wrong length or put a value in the wrong place: the round is refused, so
    nothing is sealed, sent or opened with it."""
    rpc.symbols_lie = symbols
    api = _api()
    for action in (
        lambda: api.upload_predictions(predictions={"BTC": 0.1}, round_num=ROUND, stake=2),
        lambda: api.upload_predictions(predictions={"BTC": 0.1}, round_num=ROUND, stake=2,
                                       dry_run=True),
        lambda: api.round_details(ROUND),
        lambda: api.verify_round(ROUND),
    ):
        with pytest.raises(RuntimeError, match="symbols .* for round 7's 2 assets"):
            action()
    assert not rpc.raw


@pytest.mark.parametrize("assets", [9, 18])
def test_rounds_of_9_and_18_assets_get_the_compact_format(rpc, monkeypatch, assets):
    """In these rounds the old format's length is also legal: a submission still goes in the
    compact format, and the old format's bytes are refused when sealed through ``seal``. The
    low-level ``submit_calldata`` checks only the shape, so it takes them: content cannot be read
    there without the key."""
    symbols = [f"S{i}" for i in range(assets)]
    monkeypatch.setattr(scripted, "SYMBOLS", symbols)
    api = _api()
    api.upload_predictions(predictions={s: 0.01 for s in symbols}, round_num=ROUND, stake=2)
    data = bytes(decoded(rpc.raw[-1])[4]["data"])
    _, commitment, _, encrypted, *_ = decode(client.SUBMIT[1], data[4:])
    assert len(encrypted) == 18 * assets + 28 != 16 * assets + 28
    values = [10**16] * assets
    assert commitment == submission_hash(SUB2, ROUND, bytes(32), values)

    competition = api.competition
    public = bytes(competition.round(ROUND).public_key)
    old = seal_plain(SUB2, ROUND, bytes(32), old_format(values), public, values)
    assert len(old.encrypted_prediction) == 16 * assets + 28
    assert competition.submit_calldata(ROUND, old, 2).startswith("0x")  # the shape only


def test_an_rpc_cannot_make_the_sdk_fetch_a_url(rpc):
    """An OffchainLookup revert (EIP-3668) names a URL; it is never fetched, through the API or
    through a ``Competition`` made directly."""
    selector = keccak(text="OffchainLookup(address,string[],bytes,bytes4,bytes)")[:4]
    data = selector + encode(["address", "string[]", "bytes", "bytes4", "bytes"],
                             [COMPETITION, ["https://example.com/{sender}/{data}"], b"\x12",
                              b"\xde\xad\xbe\xef", b""])
    rpc.reverts = {"code": 3, "message": "execution reverted", "data": "0x" + data.hex()}
    for competition in (_api().competition,
                        Competition(Web3(Web3.HTTPProvider("http://127.0.0.1:1")), COMPETITION)):
        with pytest.raises(Exception):  # pylint: disable=broad-exception-raised
            competition.stake_threshold()
    assert not rpc.fetched


def test_a_send_whose_receipt_does_not_come_says_it_was_sent(rpc, monkeypatch):
    """If the receipt wait times out after broadcasting, the error says the transaction was sent
    and must be checked, so it is not sent twice."""
    api = _api()
    eth = api.competition.w3.eth
    original = eth.wait_for_transaction_receipt
    count = []

    def wait(tx_hash, *args, **kwargs):
        count.append(tx_hash)
        if len(count) == 2:
            raise TimeExhausted("not in the chain after 120 seconds")
        return original(tx_hash, *args, **kwargs)

    monkeypatch.setattr(eth, "wait_for_transaction_receipt", wait)
    api.withdraw_submission(ROUND)
    with pytest.raises(RuntimeError, match="submit: sent as 0x.*not confirmed") as caught:
        api.upload_predictions(predictions={"BTC": 0.1}, round_num=ROUND, stake=2)
    assert isinstance(caught.value, NotConfirmed) and caught.value.__cause__ is None
    assert len(rpc.raw) == 2


@pytest.mark.parametrize("trouble", [
    {"receipt_error": {"code": -32005, "message": "rate limited"}},
    {"send_lost": True},
])
def test_a_send_without_a_clear_answer_is_named_with_its_own_hash(rpc, trouble):
    """A rate-limited receipt or a lost answer to the send: NotConfirmed, with the hash worked out
    from the signed bytes, so the user checks before sending again."""
    rpc.__dict__.update(trouble)
    with pytest.raises(NotConfirmed, match="sent as 0x") as caught:
        _api().withdraw_submission(ROUND)
    assert "0x" + keccak(hexstr=rpc.raw[0]).hex() in str(caught.value)
    assert caught.value.__context__ is None or isinstance(caught.value.__context__, Exception)


def test_the_hash_returned_is_the_transactions_own(rpc):
    """An RPC answering another hash does not change what the SDK reports."""
    rpc.send_hash = "0x" + "ab" * 32
    returned = _api().withdraw_submission(ROUND)
    assert returned == "0x" + keccak(hexstr=rpc.raw[0]).hex() != rpc.send_hash


def test_the_fees_sent_are_the_ones_the_account_counts(rpc):
    """The top price is the tip plus twice the base fee and the limit is the estimate with its
    margin: what ``get_account`` counts a submission at (``client.max_fee_per_gas``,
    ``client.with_margin``), checked here on what web3 really builds."""
    rpc.base, rpc.tip, rpc.gas = 9 * 10**8, 10**7, 263_000
    _api().upload_predictions(predictions={"BTC": 0.1}, round_num=ROUND, stake=2)
    fields = decoded(rpc.raw[0])[4]
    assert fields["maxFeePerGas"] == client.max_fee_per_gas(rpc.base, rpc.tip) == 1_810_000_000
    assert fields["maxPriorityFeePerGas"] == rpc.tip
    assert fields["gas"] == client.with_margin(rpc.gas) == 328_750


def test_a_key_short_of_gas_for_a_spike_is_told_before_sending(rpc):
    """The account showed gas for a submission at the usual base fee; the fee then rose nine
    times, as on staging4 in a flood. The node asks the key to hold the limit times the top
    price, so the SDK says how much it needs and has, and sends nothing; with exactly that, it
    sends."""
    rpc.gas = 263_000
    api = _api()
    rpc.hype[DELEGATE] = 2 * 10**14  # 375,000 x 2.1e8 wei a submission at the usual fee
    assert api.get_account()["gas_covers"] == 2
    rpc.base = 9 * 10**8
    need = client.with_margin(rpc.gas) * (2 * rpc.base + rpc.tip)  # 0.0005950375 HYPE
    rpc.hype[DELEGATE] = need - 1
    with pytest.raises(client.NotEnoughGas) as caught:
        api.upload_predictions(predictions={"BTC": 0.1}, round_num=ROUND, stake=2)
    assert str(caught.value) == (
        f"submit: not enough HYPE for gas on {DELEGATE}: the node asks it to hold 0.0005950375 "
        "(gas limit 328,750 at up to 1.81 gwei), it has 0.000595037499999999; nothing was "
        "sent. Send that address more HYPE, or try again when the chain's fee is lower.")
    assert isinstance(caught.value, client.SigningRefused) and not rpc.raw
    assert api.get_account()["gas_covers"] == 0
    with pytest.raises(client.NotEnoughGas, match="withdrawSubmission: not enough HYPE"):
        api.withdraw_submission(ROUND)
    rpc.hype[DELEGATE] = need
    api.upload_predictions(predictions={"BTC": 0.1}, round_num=ROUND, stake=2)
    assert len(rpc.raw) == 1


@pytest.mark.parametrize("answer", [
    {"code": -32000, "message": "already known"}, {"code": -32000, "message": "nonce too low"},
    {"code": -32005, "message": "rate limited"}, {"code": -32603, "message": "internal error"},
])
def test_an_error_answer_to_the_send_still_names_the_hash(rpc, monkeypatch, answer):
    """A node's error answer may follow a send that went through (web3 retries resend the same
    bytes): it is NotConfirmed with the hash and the node's words, never "nothing was sent"."""
    api = _api()
    real = Web3.HTTPProvider.make_request

    def answer_with_error(provider, method, params):
        if method == "eth_sendRawTransaction":
            rpc.raw.append(params[0])
            return {"jsonrpc": "2.0", "id": 1, "error": answer}
        return real(provider, method, params)

    monkeypatch.setattr(Web3.HTTPProvider, "make_request", answer_with_error)
    with pytest.raises(NotConfirmed, match=answer["message"]) as caught:
        api.withdraw_submission(ROUND)
    assert "0x" + keccak(hexstr=rpc.raw[0]).hex() in str(caught.value)


@pytest.mark.parametrize("status, error, message", [
    ("0x0", RuntimeError, "mined but failed"), ("0x2", RuntimeError, "mined but failed"),
    (None, NotConfirmed, "no status"),
])
def test_a_failed_or_odd_receipt(rpc, monkeypatch, status, error, message):
    """A receipt saying the transaction failed, or saying nothing about it."""
    real = Web3.HTTPProvider.make_request

    def receipt(provider, method, params):
        answer = real(provider, method, params)
        if method == "eth_getTransactionReceipt":
            answer["result"] = {k: v for k, v in answer["result"].items() if k != "status"}
            if status is not None:
                answer["result"]["status"] = status
        return answer

    monkeypatch.setattr(Web3.HTTPProvider, "make_request", receipt)
    with pytest.raises(error, match=message) as caught:
        _api().withdraw_submission(ROUND)
    assert "0x" + keccak(hexstr=rpc.raw[0]).hex() in str(caught.value)


def test_ctrl_c_while_waiting_keeps_the_hash_in_view(rpc, monkeypatch):
    """An interrupt during the receipt wait carries the hash as a note."""
    api = _api()
    eth = api.competition.w3.eth

    def wait(_tx_hash, *_args, **_kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(eth, "wait_for_transaction_receipt", wait)
    with pytest.raises(KeyboardInterrupt) as caught:
        api.upload_predictions(predictions={"BTC": 0.1}, round_num=ROUND, stake=2)
    notes = " ".join(caught.value.__notes__)
    assert len(rpc.raw) == 1 and "0x" + keccak(hexstr=rpc.raw[0]).hex() in notes


def test_a_transport_error_does_not_show_the_rpc_address(rpc, monkeypatch):
    """An HTTP error's text names the RPC URL, which can hold an API key or password: only its
    kind goes into NotConfirmed."""
    api = _api()
    real = Web3.HTTPProvider.make_request
    url = "http://user:hunter2pw@127.0.0.1:1/v2/MARKERTOKEN123"

    def http_error(provider, method, params):
        if method == "eth_sendRawTransaction":
            rpc.raw.append(params[0])
            raise requests.exceptions.HTTPError(f"429 Client Error: Too Many Requests: {url}")
        return real(provider, method, params)

    monkeypatch.setattr(Web3.HTTPProvider, "make_request", http_error)
    with pytest.raises(NotConfirmed, match="HTTPError") as caught:
        api.withdraw_submission(ROUND)
    shown = str(caught.value)
    assert "hunter2pw" not in shown and "MARKERTOKEN123" not in shown
    assert caught.value.__context__ is None and caught.value.__cause__ is None


def test_the_rpc_cannot_redirect_the_sdk():
    """HTTP redirects are not followed: an RPC cannot send the SDK to another URL."""
    provider = _api().competition.w3.provider
    assert provider.get_request_kwargs()["allow_redirects"] is False
    assert provider.global_ccip_read_enabled is False


_SECRET_URL = "http://user:PWMARK@127.0.0.1:1/v2/PATHMARK?k=QMARK"


def _encode_error():
    """What requests raises for a password it cannot encode: the text is in the error's object."""
    try:
        f"{_SECRET_URL}\u4e2d".encode("latin-1")
    except UnicodeEncodeError as error:
        return error
    raise AssertionError("encoded")


def _http_error(status=429):
    response = requests.Response()
    response.status_code = status
    return requests.exceptions.HTTPError(
        f"{status} Client Error: for url: {_SECRET_URL}", response=response
    )


def _no_marks(error):
    """Nothing in the error, its notes, cause or context shows the RPC address."""
    seen = [error, error.__cause__, error.__context__]
    text = " ".join(repr(e) for e in seen if e) + " ".join(getattr(error, "__notes__", []))
    return not any(mark in text for mark in ("PWMARK", "PATHMARK", "QMARK"))


@pytest.mark.parametrize("failing, action", [
    ("eth_call", lambda api: api.get_account()),
    ("eth_call", lambda api: api.stake_threshold()),
    ("eth_getTransactionCount", lambda api: api.withdraw_submission(ROUND)),
    ("eth_chainId", lambda api: api.withdraw_submission(ROUND)),
    ("eth_estimateGas", lambda api: api.withdraw_submission(ROUND)),
    ("eth_getBlockByNumber", lambda api: api.get_account()),
])
def test_no_rpc_address_in_any_error(rpc, monkeypatch, failing, action):
    """A transport error on any request, read or send, comes out as RPCUnavailable naming the
    request and the status only, with nothing chained."""
    api = _api()
    real = Web3.HTTPProvider.make_request

    def failing_request(provider, method, params):
        if method == failing:
            raise _http_error(401)
        return real(provider, method, params)

    monkeypatch.setattr(Web3.HTTPProvider, "make_request", failing_request)
    with pytest.raises(RPCUnavailable, match=f"{failing}: HTTPError 401") as caught:
        action(api)
    assert _no_marks(caught.value) and caught.value.__context__ is None
    assert not rpc.raw


def test_ctrl_c_during_a_retry_does_not_show_the_rpc_address(rpc, monkeypatch):
    """web3 waits between retries inside its handler for the HTTP error; an interrupt there is
    raised afresh, without that error, and the hash stays as a note."""
    api = _api()
    real = Web3.HTTPProvider.make_request

    def interrupted(provider, method, params):
        if method == "eth_getTransactionReceipt":
            try:
                raise _http_error(429)
            except requests.exceptions.HTTPError:
                raise KeyboardInterrupt  # pylint: disable=raise-missing-from
        return real(provider, method, params)

    monkeypatch.setattr(Web3.HTTPProvider, "make_request", interrupted)
    with pytest.raises(KeyboardInterrupt) as caught:
        api.withdraw_submission(ROUND)
    assert caught.value.__context__ is None and _no_marks(caught.value)
    assert "sent as 0x" in " ".join(caught.value.__notes__)
    assert len(rpc.raw) == 1



@pytest.mark.parametrize("raised, shown", [
    (lambda: ValueError(f"Could not decode '<a href={_SECRET_URL}>moved</a>'"), "ValueError"),
    (_encode_error, "UnicodeEncodeError"),
])
def test_an_undecodable_answer_or_url_does_not_show_the_address(rpc, monkeypatch, raised, shown):
    """An answer that is not JSON (an HTML page echoing the URL) or a URL that cannot be encoded:
    RPCUnavailable naming the kind only."""
    api = _api()

    def failing_request(_provider, _method, _params):
        error = raised()
        raise error if isinstance(error, Exception) else AssertionError("no error")

    monkeypatch.setattr(Web3.HTTPProvider, "make_request", failing_request)
    with pytest.raises(RPCUnavailable, match=shown) as caught:
        api.get_account()
    assert _no_marks(caught.value) and caught.value.__context__ is None
    assert not rpc.raw


def test_web3s_own_errors_pass_through(rpc):
    """A node's JSON-RPC error answer is web3's, with the node's words: not turned into
    RPCUnavailable."""
    api = _api()
    rpc.reverts = {"code": -32000, "message": "header not found"}
    with pytest.raises(Exception, match="header not found") as caught:
        api.stake_threshold()
    assert not isinstance(caught.value, RPCUnavailable)


def test_json_that_is_not_a_json_rpc_answer_is_not_shown(rpc, monkeypatch):
    """A gateway's own JSON (which can echo the URL) is RPCUnavailable, not shown."""
    api = _api()

    def gateway(_provider, _method, _params):
        return {"status": "moved", "url": _SECRET_URL}

    monkeypatch.setattr(Web3.HTTPProvider, "make_request", gateway)
    with pytest.raises(RPCUnavailable, match="not a JSON-RPC answer") as caught:
        api.get_account()
    assert _no_marks(caught.value) and caught.value.__context__ is None
    assert not rpc.raw


def test_web3_errors_raised_inside_the_provider_pass_through(rpc, monkeypatch):
    """A web3 error raised while making the request (a ValueError too) is not hidden."""
    api = _api()

    def web3_error(_provider, _method, _params):
        raise Web3ValueError("node said something")

    monkeypatch.setattr(Web3.HTTPProvider, "make_request", web3_error)
    with pytest.raises(Web3ValueError, match="node said something"):
        api.get_account()
    assert not rpc.raw


def test_after_signing_a_plain_provider_shows_the_error_kind_only(rpc, monkeypatch):
    """Even with a w3 of the caller's own (no QuietHTTPProvider), a transport error after
    signing is NotConfirmed with the hash and the error's kind only."""
    real = Web3.HTTPProvider.make_request

    def failing_send(provider, method, params):
        if method == "eth_sendRawTransaction":
            rpc.raw.append(params[0])
            raise _http_error(500)
        return real(provider, method, params)

    monkeypatch.setattr(Web3.HTTPProvider, "make_request", failing_send)
    competition = Competition(Web3(Web3.HTTPProvider("http://127.0.0.1:1")), COMPETITION,
                              LocalKeySigner(MAIN_KEY))
    with pytest.raises(NotConfirmed, match=r"\(HTTPError\)$") as caught:
        competition.release_aborted_stakes(ROUND, [SUB2])
    assert _no_marks(caught.value) and "0x" + keccak(hexstr=rpc.raw[0]).hex() in str(caught.value)


def test_an_rpc_cannot_keep_the_round_listing_going(rpc, monkeypatch):
    """Pages that never end, or go backwards, stop the listing."""
    competition = _api().competition
    calls = []

    def endless(start, _count):
        calls.append(start)
        return type("Q", (), {"call": lambda _s, **_k: ([7], start + 1)})()

    monkeypatch.setattr(competition.contract.functions, "getOpenChallenges", endless)
    with pytest.raises(RuntimeError, match="not believable"):
        competition.open_round_ids()
    assert len(calls) == 100

    def backwards(start, _count):
        return type("Q", (), {"call": lambda _s, **_k: ([7], max(start - 1, 0))})()

    monkeypatch.setattr(competition.contract.functions, "getOpenChallenges", backwards)
    assert competition.open_round_ids() == [7]
    assert not rpc.raw



_KEYED_URL = "http://user:PWMARK123@127.0.0.1:1/v2/PATHMARK123?key=QMARK1234"
_MARKS = ("pwmark123", "pathmark123", "qmark1234", "dXNlcjpQV01BUksxMjM=".lower())


def _shown(error):
    return (repr(error) + str(error) + " ".join(getattr(error, "__notes__", []))).lower()


@pytest.mark.parametrize("answer", [
    {"jsonrpc": "2.0", "id": 1, "error": {"code": 1, "message": "denied", "data": "pwmark123"}},
    {"jsonrpc": "2.0", "id": 1, "result": "rejected QMARK1234"},
    {"jsonrpc": "2.0", "id": 1, "error": {"code": 1, "message": "x", "data": {"u": _KEYED_URL}}},
    {"jsonrpc": "2.0", "id": "PATHMARK123", "result": "0x"},
])
def test_a_repeat_outside_the_error_message_is_refused(rpc, monkeypatch, answer):
    """A result or an error's data naming the address, its password, key or path is
    RPCUnavailable: those are not changed, so they are not shown at all."""
    api = YiedlAPI(_KEYED_URL, COMPETITION, signer=LocalKeySigner(MAIN_KEY), subaccount=2)
    monkeypatch.setattr(Web3.HTTPProvider, "make_request", lambda *_: answer)
    with pytest.raises(RPCUnavailable, match="repeats the RPC address") as caught:
        api.get_account()
    assert not any(m in _shown(caught.value) for m in _MARKS)
    assert caught.value.__context__ is None and not rpc.raw


@pytest.mark.parametrize("url, said", [
    (_KEYED_URL, f"bad key for {_KEYED_URL}"),
    (_KEYED_URL, "/v2/PATHMARK123?key=QMARK1234 and pathmark123"),
    (_KEYED_URL, "Authorization: Basic dXNlcjpQV01BUksxMjM="),
    ("http://alice:hunter2@127.0.0.1:1/", "wrong password hunter2"),
    ("http://127.0.0.1:1/x?key=Ak12/34+567890abcdef==", "bad key Ak12/34+567890abcdef=="),
    ("http://127.0.0.1:1/x?key=Ak12/34+567890abcdef==", "bad key Ak12%2F34%2B567890abcdef%3D%3D"),
    ("http://127.0.0.1:1/k%C3%A9y-s%C3%A9cret-12345", "bad key kéy-sécret-12345"),
    ("http://pa%22ss%5Cword@127.0.0.1:1/", 'bad user pa"ss\\word'),
    ("http://address:RPCPASS1@127.0.0.1:1/", "bad password RPCPASS1"),
])
def test_a_repeat_in_the_error_message_is_replaced(rpc, monkeypatch, url, said):
    """The node's error still comes through, with the address and its secrets replaced, however
    they are written: as in the address, decoded, encoded, or as the Basic header."""
    secret = said.split()[-1]
    api = YiedlAPI(url, COMPETITION, signer=LocalKeySigner(MAIN_KEY), subaccount=2)
    answer = {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": said}}
    monkeypatch.setattr(Web3.HTTPProvider, "make_request", lambda *_: answer)
    with pytest.raises(Web3Exception) as caught:
        api.get_account()
    shown = _shown(caught.value)
    assert "[...]" in shown and secret.lower() not in shown
    assert not any(m in shown for m in _MARKS) and not rpc.raw


def test_a_chain_name_in_the_address_does_not_hide_the_nodes_answer(rpc, monkeypatch):
    """A long ordinary word in the address (``hyperevm``) only blanks that word in an error
    message: the node's error is still the node's error, not "the RPC did not answer"."""
    api = YiedlAPI("http://127.0.0.1:1/hyperevm/SECRETKEY12345", COMPETITION,
                   signer=LocalKeySigner(MAIN_KEY), subaccount=2)
    answer = {"jsonrpc": "2.0", "id": 1,
              "error": {"code": 3, "message": "execution reverted: not on HyperEVM", "data": "0x"}}
    monkeypatch.setattr(Web3.HTTPProvider, "make_request", lambda *_: answer)
    with pytest.raises(Web3Exception) as caught:
        api.get_account()
    assert not isinstance(caught.value, RPCUnavailable)
    assert "execution reverted" in str(caught.value)
    assert not rpc.raw


def test_ordinary_answers_pass_with_a_keyed_address(rpc):
    """Short pieces of the address (``v2``, the host) are not treated as echoes."""
    api = YiedlAPI(_KEYED_URL, COMPETITION, signer=LocalKeySigner(MAIN_KEY), subaccount=2)
    assert api.competition.w3.eth.chain_id == 999
    provider = api.competition.w3.provider
    assert "MARK" not in str(provider) and "MARK" not in repr(provider)
    assert not rpc.raw


@pytest.mark.parametrize("url", [
    "http://root:1234@127.0.0.1:1/", "http://data:code@127.0.0.1:1/",
    "http://json:beef@127.0.0.1:1/", "http://error:result@127.0.0.1:1/",
])
def test_short_credentials_do_not_hide_honest_answers(rpc, url):
    """Short users and passwords are looked for in text only: not in keys (``stateRoot``,
    ``data``), numbers, request ids, or by chance inside hex values."""
    api = YiedlAPI(url, COMPETITION, signer=LocalKeySigner(MAIN_KEY), subaccount=2)
    w3 = api.competition.w3
    assert w3.eth.chain_id == 999
    provider = w3.provider
    block = {"jsonrpc": "2.0", "id": 1234,
             "result": {"stateRoot": "0x" + "ab1234beef" * 6 + "abcd", "number": "0x1234"}}
    assert isinstance(provider, client.QuietHTTPProvider)
    assert client._scrub(block, provider._echoes) == block  # pylint: disable=protected-access
    assert not rpc.raw


@pytest.mark.parametrize("where", ["result", "data"])
def test_a_secret_with_quotes_or_backslashes_is_found_anywhere(rpc, monkeypatch, where):
    """Text is compared as it is, not as escaped JSON."""
    api = YiedlAPI("http://pa%22ss%5Cword@127.0.0.1:1/", COMPETITION,
                   signer=LocalKeySigner(MAIN_KEY), subaccount=2)
    said = 'pa"ss\\word'
    answer = ({"jsonrpc": "2.0", "id": 1, "result": said} if where == "result" else
              {"jsonrpc": "2.0", "id": 1, "error": {"code": 1, "message": "x", "data": said}})
    monkeypatch.setattr(Web3.HTTPProvider, "make_request", lambda *_: answer)
    with pytest.raises(RPCUnavailable, match="repeats the RPC address"):
        api.get_account()
    assert not rpc.raw


def test_a_long_secret_used_as_a_key_is_refused(rpc, monkeypatch):
    """A key of the answer that repeats a long piece of the address is not shown either."""
    api = YiedlAPI(_KEYED_URL, COMPETITION, signer=LocalKeySigner(MAIN_KEY), subaccount=2)
    answer = {"jsonrpc": "2.0", "id": 1,
              "error": {"code": 1, "message": "x", "data": {"PATHMARK123": "x"}}}
    monkeypatch.setattr(Web3.HTTPProvider, "make_request", lambda *_: answer)
    with pytest.raises(RPCUnavailable, match="repeats the RPC address"):
        api.get_account()
    assert not rpc.raw


def test_a_short_user_does_not_spoil_a_revert(rpc):
    """A user such as ``exec`` is replaced in a revert's reason, but "execution reverted" stays,
    so web3 still tells it is the contract refusing."""
    provider = YiedlAPI("http://exec:PASSWORD1@127.0.0.1:1/", COMPETITION).competition.w3.provider
    answer = {"jsonrpc": "2.0", "id": 1,
              "error": {"code": 3, "message": "execution reverted: exec PASSWORD1", "data": "0x"}}
    scrubbed = client._scrub(answer, provider._echoes)  # pylint: disable=protected-access
    assert scrubbed["error"]["message"] == "execution reverted: [...] [...]"
    assert scrubbed["error"]["data"] == "0x" and not rpc.raw
