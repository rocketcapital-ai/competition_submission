"""An RPC that says "too many requests", or whose node is a block behind, is waited for and
asked again, not crashed on: the default, HyperEVM's public endpoint, allows about 100 requests
a minute and now and then answers "invalid block height" even for the latest block."""
import pytest
import requests
from web3 import HTTPProvider

from yiedl.v3 import RPCUnavailable, client

LIMITED = {"jsonrpc": "2.0", "id": 1, "error": {"code": -32005, "message": "rate limited"}}
BEHIND = {"jsonrpc": "2.0", "id": 1,
          "error": {"code": -32603, "message": "invalid block height: 51558954"}}
FINE = {"jsonrpc": "2.0", "id": 1, "result": "0x3e7"}


def _too_many():
    error = requests.HTTPError("429 for url: http://rpc.invalid/secret-key")
    error.response = type("R", (), {"status_code": 429})()
    return error


@pytest.fixture(name="scripted")
def scripted_fixture(monkeypatch):
    """A provider whose answers are scripted, with the waits recorded instead of slept."""
    script, asked, slept = [], [], []

    def answer(_self, method, _params):
        asked.append(method)
        step = script.pop(0)
        if isinstance(step, Exception):
            raise step
        return step

    monkeypatch.setattr(HTTPProvider, "make_request", answer)
    monkeypatch.setattr(client, "RATE_LIMIT_WAITS", (2, 4, 8))
    monkeypatch.setattr(client, "NODE_BEHIND_WAITS", (0.5, 1))
    monkeypatch.setattr(client.time, "sleep", slept.append)
    return client.QuietHTTPProvider("http://rpc.invalid/secret-key"), script, asked, slept


def test_a_rate_limited_read_is_asked_again(scripted):
    """Both ways a node says it: a JSON-RPC error, and HTTP 429."""
    provider, script, asked, slept = scripted
    script += [LIMITED, _too_many(), FINE]
    assert provider.make_request("eth_call", []) == FINE
    assert (asked, slept) == (["eth_call"] * 3, [2, 4])


def test_it_gives_up_after_the_waits_with_the_nodes_own_answer(scripted):
    """Still limited after a minute: the node's answer comes back, for web3 to raise as it is."""
    provider, script, _asked, slept = scripted
    script += [LIMITED] * 4
    assert provider.make_request("eth_call", []) == LIMITED
    assert slept == [2, 4, 8]
    script += [_too_many()] * 4
    with pytest.raises(RPCUnavailable, match="HTTPError 429") as refused:
        provider.make_request("eth_getLogs", [])
    assert "secret-key" not in str(refused.value)


def test_a_send_is_never_repeated_here(scripted):
    """Whether to send again is decided where the transaction was sent, with its hash in hand."""
    provider, script, asked, slept = scripted
    script += [LIMITED, FINE]
    assert provider.make_request("eth_sendRawTransaction", ["0x00"]) == LIMITED
    assert (asked, slept) == (["eth_sendRawTransaction"], [])


def test_other_errors_are_not_waited_for(scripted):
    """Only "too many requests" is worth waiting for."""
    provider, script, _asked, slept = scripted
    reverted = {"jsonrpc": "2.0", "id": 1, "error": {"code": 3, "message": "execution reverted"}}
    script += [reverted]
    assert provider.make_request("eth_call", []) == reverted
    error = requests.HTTPError("401")
    error.response = type("R", (), {"status_code": 401})()
    script += [error]
    with pytest.raises(RPCUnavailable, match="HTTPError 401"):
        provider.make_request("eth_call", [])
    assert not slept



def test_a_node_that_is_a_block_behind_is_asked_again(scripted):
    """Seen on HyperEVM's public endpoint for a plain read of the latest block, about one
    request in a hundred: the next answer comes from a node that has it."""
    provider, script, asked, slept = scripted
    script += [BEHIND, FINE]
    assert provider.make_request("eth_getBlockByNumber", ["latest", False]) == FINE
    assert (asked, slept) == (["eth_getBlockByNumber"] * 2, [0.5])
    # Still behind after the waits: the node's own answer comes back, for web3 to raise.
    script += [BEHIND] * 3
    assert provider.make_request("eth_call", []) == BEHIND
    assert slept == [0.5, 0.5, 1]


def test_each_kind_of_wait_has_its_own_count(scripted):
    """Being limited does not use up the tries for a node that is behind, or the reverse."""
    provider, script, _asked, slept = scripted
    script += [LIMITED, BEHIND, LIMITED, BEHIND, FINE]
    assert provider.make_request("eth_call", []) == FINE
    assert slept == [2, 0.5, 4, 1]


def test_a_send_is_not_repeated_for_a_node_behind_either(scripted):
    """The same rule as for a rate limit: never a second send from here."""
    provider, script, asked, slept = scripted
    script += [BEHIND, FINE]
    assert provider.make_request("eth_sendRawTransaction", ["0x00"]) == BEHIND
    assert (asked, slept) == (["eth_sendRawTransaction"], [])
