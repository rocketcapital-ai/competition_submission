"""What this version is not: no deposit or withdrawal (a move between the owner's own subaccounts
is the registry's, and keeps the tokens the owner's), no sub-wallets, no owner given by the
participant, no abandoned deployment, nothing the participant should not see."""
import hashlib
import importlib
import inspect
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

import yiedl.v3
from yiedl.v3 import Competition, YiedlAPI, client

ROOT = Path(__file__).parents[2]
# The abandoned production deployment (two competitions and a token), as SHA-256 of each address
# in lower-case hex without 0x: the addresses themselves are never written down again.
ABANDONED = {
    "d34f51363434fc10a6bf6551a237089e7eb378e7cb1fbd09236813e7a93e1feb",
    "621e25b5e2ef196e3e00fed9c905331fd7a29caf878a2f7e6b0b8978ac967a38",
    "ea47952a2ff6ca031f8d232cf0ace308fbbe77f9f72c8416912d26297db1ddc0",
}
_HEX40 = re.compile(rb"(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])")


def test_the_removed_functions_are_gone():
    """The website deposits and withdraws, manages owners and links the delegate from the owner's
    wallet: the SDK cannot. It never names an owner or lists by wallet. (With the registry's
    program of the subaccount additions, a delegate may create its owner's subaccounts and move
    free balance between them: ``create_subaccount`` and ``move``.)"""
    for name in ("deposit", "withdraw", "withdraw_all", "set_delegate", "link_delegate",
                 "remove_delegate", "abort_round", "subwallet", "list_subwallets",
                 "find_subwallets", "next_subwallet", "fund_subwallet", "send_to_main",
                 "move_between_subwallets", "get_models", "staker", "owner",
                 "accept_owner_move", "propose_owner_move"):
        assert not hasattr(YiedlAPI, name), name
    for name in ("approve", "deposit", "withdraw", "set_delegate", "link_delegate",
                 "remove_delegate", "abort_round", "transfer_tokens", "transfer_native",
                 "staker_of", "owner_of", "delegate_of", "owner_id_of", "subaccounts_of",
                 "create_subaccount", "fund"):
        assert not hasattr(Competition, name), name
    for name in ("owner", "owner_address"):
        assert name not in inspect.signature(YiedlAPI).parameters
    sources = [(ROOT / "yiedl" / "v3").rglob("*.py"), [ROOT / "README.md", ROOT / "CHANGELOG.md"]]
    for path in (p for group in sources for p in group):
        text = path.read_text(encoding="utf-8")
        assert "YIEDL_OWNER" not in text and "owner=" not in text, path
    assert "SubWallet" not in yiedl.v3.__all__
    with pytest.raises(ImportError):
        importlib.import_module("yiedl.v3.subwallets")
    assert {e["name"] for e in client._ERC20_ABI} == {"decimals", "symbol", "balanceOf"}  # pylint: disable=protected-access
    assert "model" not in inspect.signature(YiedlAPI.upload_predictions).parameters
    assert "staker" not in inspect.signature(YiedlAPI).parameters
    names = {e.get("name") for e in client.competition_abi()}
    assert not names & {"setDelegate", "removeSelfAsDelegate", "getDelegates", "delegates",
                        "stakerOf", "DelegateUpdated"}


def test_no_signed_submission_and_no_balance_history_from_events():
    """No relayer exists, and a ``SignedSubmission`` signature can stake money: nothing in the
    SDK signs one or calls ``submitSigned``; their interface is carried only. Nothing reads
    balances from events, where a move between the owner's subaccounts shows as a withdrawal and
    a deposit in the competition."""
    for path in (ROOT / "yiedl" / "v3").rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        for word in ("SignedSubmission", "submitSigned", "signedSubmissionDigest",
                     "submissionNonce", "BalanceChanged", "BalanceMoved", "SubaccountCreated",
                     "cancelSignedSubmissions"):
            assert word not in text, (path, word)


def test_the_public_surface_is_this():
    """What a participant's object offers, and nothing more."""
    public = {n for n, _ in inspect.getmembers(YiedlAPI) if not n.startswith("_")}
    assert public == {
        "sender", "subaccount", "get_subaccounts", "for_subaccount", "status",
        "make_link_string", "revoke_link_offers", "remove_self_as_delegate", "forget_owner",
        "pin_note", "get_open_rounds", "get_current_round", "check_round_open", "round_details",
        "get_account", "get_balance", "stake_threshold", "release_stake",
        "upload_predictions", "withdraw_submission", "submission_status",
        "round_model_performances", "verify_round",
        "upgrades", "round_prices", "rounds_for_day", "round_for_day",
        "create_subaccount", "move", "move_many",
    }
    sent = {n for n, _ in inspect.getmembers(Competition) if not n.startswith("_")} & {
        "submit", "withdraw_submission", "release_aborted_stakes", "revoke_link_offers",
        "remove_self_as_delegate"}
    assert len(sent) == 5


def test_the_abis_are_the_frozen_builds_with_no_metadata():
    """The subaccount's submit takes the competition's arguments without the staker, and nothing
    of a subaccount's metadata is in the SDK."""
    submit = next(e for e in client.subaccount_abi() if e.get("name") == "submit")
    assert [i["type"] for i in submit["inputs"]] == client.SUBMIT[1]
    registry = {e.get("name") for e in client.registry_abi()}
    assert {"canSubmit", "ownerOfDelegate", "getSubaccountsOfOwner", "isSubaccount", "nonces",
            "delegateLinkDigest", "revokeLinkOffers", "removeSelfAsDelegate"} <= registry
    assert "setDelegate" not in registry
    for path in (ROOT / "yiedl").rglob("*"):
        if path.is_file() and path.suffix in (".py", ".json"):
            text = path.read_text(encoding="utf-8")
            assert "Metadata" not in text and "metadata" not in text.replace(
                "parquet.metadata", ""), path
    for name in ("README.md", "CHANGELOG.md"):  # a notebook's own format has "metadata" keys
        assert "metadata" not in (ROOT / name).read_text(encoding="utf-8").lower(), name


def _files() -> list[Path]:
    """Every file of the repository that git tracks or would track: not ignored ones, such as
    the environment, caches and builds."""
    listed = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        cwd=ROOT, capture_output=True, check=True,
    ).stdout.split(b"\0")
    return [ROOT / name.decode() for name in listed if name and (ROOT / name.decode()).is_file()]


def test_no_abandoned_address_anywhere():
    """No file holds an address of the abandoned production deployment, in any case."""
    files = _files()
    assert len(files) > 20
    for path in files:
        for token in _HEX40.findall(path.read_bytes()):
            digest = hashlib.sha256(token.lower()).hexdigest()
            assert digest not in ABANDONED, f"{path} holds an abandoned address"


@pytest.mark.parametrize("module", ["link", "keystore", "upgrades", "example"])
def test_commands_run_without_a_runpy_warning(module, tmp_path):
    """``python -m yiedl.v3.link`` (and the other commands) run with no RuntimeWarning: the package
    imports nothing until a name is used, so the command's module is not imported before it runs.
    The names the package lists are still there."""
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith("YIEDL_")}
    environment["HOME"] = str(tmp_path)
    answer = subprocess.run(
        [sys.executable, "-W", "error::RuntimeWarning", "-m", f"yiedl.v3.{module}",
         "--help"], cwd=ROOT, env=environment, capture_output=True, text=True, timeout=120,
        stdin=subprocess.DEVNULL, check=False)
    assert "RuntimeWarning" not in answer.stderr, answer.stderr
    assert "usage: python -m yiedl.v3." in answer.stdout + answer.stderr
    assert set(yiedl.v3.__all__) <= set(dir(yiedl.v3))
    for name in yiedl.v3.__all__:
        assert getattr(yiedl.v3, name) is not None
