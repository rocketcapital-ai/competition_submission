"""Light stand-ins for the chain, used by the v3 unit tests that need no RPC at all."""
# pylint: disable=protected-access
from eth_account import Account
from web3 import Web3

from yiedl.v3 import Competition, LocalKeySigner, YiedlAPI

# anvil's public test accounts 10 and 11: never real wallets
MAIN_KEY = "0xf214f2b2cd398c806f84e317254e0f0b801d0643303237d97a22a48e01628897"
OTHER_KEY = "0x701b615bbdfb9de65240bc28bd21bbc0d996645a3dd57e7b12bc2bdf6f192c82"
MAIN_ADDRESS = "0xBcd4042DE499D14e55001CcbB24a551F3b954096"
COMPETITION = "0x" + "33" * 20
OWNER = Web3.to_checksum_address("0x" + "0a" * 20)


class Eth:  # pylint: disable=too-few-public-methods
    """Chain reads: nonces, balances, the chain id and fees, from dictionaries."""

    def __init__(self, nonces=None, balances=None, chain_id=999):
        self.nonces, self.balances, self.chain_id = nonces or {}, balances or {}, chain_id
        self.asked = []
        self.max_priority_fee = 10**8

    def get_transaction_count(self, address):
        """The nonce."""
        self.asked.append(address)
        return self.nonces.get(address, 0)

    def get_balance(self, address):
        """Gas held: one whole coin for a key not listed."""
        return self.balances.get(address, 10**18)

    def get_block(self, _which):
        """The latest block's base fee."""
        return {"baseFeePerGas": 10**8}

    def send_raw_transaction(self, raw):
        """Never reached in these tests: signing stops first."""
        raise AssertionError(f"sent {raw!r}")


class Token:  # pylint: disable=too-few-public-methods
    """The competition's token."""

    def __init__(self):
        self.functions = self

    def symbol(self):
        """A call returning the token's symbol."""
        return type("Call", (), {"call": lambda _self: "YIEDL"})()


def api(key=MAIN_KEY, **more) -> YiedlAPI:
    """An API on fake chain reads."""
    made = YiedlAPI("http://127.0.0.1:1", COMPETITION, signer=LocalKeySigner(key), **more)
    made.competition.w3 = type("W3", (), {"eth": Eth()})()
    made.competition._token = Token()
    return made


def competition(eth, signer, **settings) -> Competition:
    """The contract client, reading the chain through ``eth``."""
    made = Competition(Web3(Web3.HTTPProvider("http://127.0.0.1:1")), COMPETITION, signer,
                       **settings)
    made.w3 = type("W3", (), {"eth": eth})()
    return made


class Signer:  # pylint: disable=too-few-public-methods
    """Records what it is asked to sign."""

    address = Account.from_key(MAIN_KEY).address  # pylint: disable=no-value-for-parameter

    def __init__(self):
        self.signed = []

    def sign_transaction(self, transaction):
        """Records and refuses to go on."""
        self.signed.append(transaction)
        raise AssertionError("signed")
