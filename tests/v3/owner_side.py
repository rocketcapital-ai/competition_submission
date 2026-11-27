"""What the website does with a link string, from the owner's wallet, for the local-chain tests
(the SDK never does this): read the string, sign the ``OwnerLink`` with its link key, compare with
the registry's ``ownerLinkDigest``, and send ``linkDelegate`` from the owner's wallet."""
import base64
import json

from eth_account import Account
from eth_account.messages import encode_typed_data
from eth_utils import keccak

from yiedl.v3.link import LINK_PREFIX

_OWNER_LINK = [
    {"name": "linkKey", "type": "address"},
    {"name": "delegate", "type": "address"},
    {"name": "nonce", "type": "uint256"},
    {"name": "ownerId", "type": "uint32"},
    {"name": "owner", "type": "address"},
]
_DOMAIN = [
    {"name": "name", "type": "string"},
    {"name": "version", "type": "string"},
    {"name": "chainId", "type": "uint256"},
    {"name": "verifyingContract", "type": "address"},
]


def read(text: str) -> dict:
    """The JSON inside a link string."""
    body = text.strip()[len(LINK_PREFIX):]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


def link_call(registry, owner: str, text: str, chain_id: int):
    """The ``linkDelegate`` call the owner's wallet sends for the link string ``text``."""
    payload = read(text)
    assert payload["chainId"] == chain_id
    entry = next(r for r in payload["registries"] if r["registry"] == registry.address)
    link_key = Account.from_key(payload["linkKey"])  # pylint: disable=no-value-for-parameter
    owner_id = registry.functions.ownerIdOf(owner).call()
    typed = {
        "types": {"EIP712Domain": _DOMAIN, "OwnerLink": _OWNER_LINK},
        "primaryType": "OwnerLink",
        "domain": {"name": "Yiedl SubaccountRegistry", "version": "1", "chainId": chain_id,
                   "verifyingContract": registry.address},
        "message": {"linkKey": link_key.address, "delegate": payload["delegate"],
                    "nonce": entry["nonce"], "ownerId": owner_id, "owner": owner},
    }
    signable = encode_typed_data(full_message=typed)
    digest = keccak(b"\x19" + signable.version + signable.header + signable.body)
    assert digest == bytes(registry.functions.ownerLinkDigest(
        link_key.address, payload["delegate"], entry["nonce"], owner_id, owner).call())
    signature = link_key.sign_typed_data(full_message=typed).signature
    return registry.functions.linkDelegate(
        payload["delegate"], link_key.address, payload["validUntil"],
        bytes.fromhex(entry["signature"][2:]), bytes(signature))
