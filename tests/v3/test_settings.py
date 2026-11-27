"""Settings the SDK takes from arguments, the environment, or its defaults."""
from yiedl.v3 import YiedlAPI


def test_the_rpc_defaults_to_hyperevms_public_one(monkeypatch):
    """No RPC given: HyperEVM's public one; YIEDL_RPC_URL or the argument names another."""
    monkeypatch.delenv("YIEDL_RPC_URL", raising=False)
    competition = "0x" + "33" * 20

    def endpoint(api):
        return api.competition.w3.provider.endpoint_uri
    assert endpoint(YiedlAPI(competition_address=competition)) == "https://rpc.hyperliquid.xyz/evm"
    monkeypatch.setenv("YIEDL_RPC_URL", "http://127.0.0.1:1")
    assert endpoint(YiedlAPI(competition_address=competition)) == "http://127.0.0.1:1"
    assert endpoint(YiedlAPI("http://127.0.0.1:2", competition)) == "http://127.0.0.1:2"
