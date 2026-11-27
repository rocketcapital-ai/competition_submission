"""A participant sets nothing but a key: the competitions, their registries, the token and its
decimals, the scoring engines and the oracle are built in, and the RPC provider is held to them.
The table here is a made-up one, put in for the test."""
# pylint: disable=protected-access
import hashlib
import sys
import tomllib
from pathlib import Path

import pytest
import test_surface  # pylint: disable=import-error
from fakes import MAIN_KEY  # pylint: disable=import-error
from packaging.version import Version
from web3 import Web3

from yiedl.v3 import CompetitionType, YiedlAPI, deployments, upgrades

UPDOWN, NEUTRAL = "0x" + "a1" * 20, "0x" + "a2" * 20
UP_REGISTRY = Web3.to_checksum_address("0x" + "a4" * 20)
NEUTRAL_REGISTRY = Web3.to_checksum_address("0x" + "a5" * 20)
TOKEN = Web3.to_checksum_address("0x" + "a3" * 20)  # as the SDK holds it
OTHER = Web3.to_checksum_address("0x" + "b1" * 20)
ENGINE = Web3.to_checksum_address("0x" + "a6" * 20)
NEUTRAL_ENGINE = Web3.to_checksum_address("0x" + "a7" * 20)
ORACLE = Web3.to_checksum_address("0x" + "a8" * 20)
REAL = (deployments.NETWORK, dict(deployments.BUILT_IN),  # what this version carries
        dict(deployments.UPGRADES))
SETTINGS = ("YIEDL_COMPETITION_ADDRESS", "YIEDL_TOKEN_ADDRESS", "YIEDL_TOKEN_DECIMALS",
            "YIEDL_MAX_STAKE", "YIEDL_CHAIN_ID", "YIEDL_KEYSTORE", "YIEDL_SUBACCOUNT",
            "YIEDL_RPC_URL", "YIEDL_REGISTRY_ADDRESS")


def _table(decimals=18):
    return {999: {
        "updown": deployments.Deployment(Web3.to_checksum_address(UPDOWN), UP_REGISTRY, TOKEN,
                                         decimals, ENGINE, ORACLE),
        "neutral": deployments.Deployment(Web3.to_checksum_address(NEUTRAL), NEUTRAL_REGISTRY,
                                          TOKEN, decimals, NEUTRAL_ENGINE, ORACLE),
    }}


@pytest.fixture(autouse=True)
def table(monkeypatch):
    """Two competitions on HyperEVM sharing a token of 18 decimals, and a clean environment."""
    for name in SETTINGS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("YIEDL_PRIVATE_KEY", MAIN_KEY)
    monkeypatch.setattr(deployments, "BUILT_IN", _table())


def _pins(api):
    competition = api.competition
    return (competition.address, competition._registry_address, competition._token_address,
            api._token_decimals_pinned)


def _naming(api, monkeypatch, token):
    """The RPC answers that the competition's token is ``token``."""
    call = type("Q", (), {"call": lambda _s: token})
    monkeypatch.setattr(api.competition, "contract", type("C", (), {"functions": type(
        "F", (), {"token": lambda _self: call()})()})())


def test_a_key_is_all_a_participant_gives():
    """No address of a competition, registry, token, scoring engine or oracle, no decimals,
    and no owner, for either competition."""
    up = YiedlAPI(competition_type="updown")
    assert _pins(up) == (Web3.to_checksum_address(UPDOWN), UP_REGISTRY, TOKEN, 18)
    assert up.competition._engines == {"scoring engine": ENGINE, "price oracle": ORACLE}
    neutral = YiedlAPI(competition_type="neutral")
    assert _pins(neutral) == (Web3.to_checksum_address(NEUTRAL), NEUTRAL_REGISTRY, TOKEN, 18)
    assert neutral.competition._engines == {"scoring engine": NEUTRAL_ENGINE,
                                            "price oracle": ORACLE}
    assert neutral.competition_type == "neutral"
    assert not YiedlAPI(competition_address=OTHER).competition._engines["scoring engine"]


def test_a_stake_cap_needs_nothing_else(monkeypatch):
    """The built-in decimals fix the cap: the participant does not give them."""
    monkeypatch.setenv("YIEDL_MAX_STAKE", "100")
    api = YiedlAPI(competition_type="updown")
    assert (api._max_stake, api._token_decimals_pinned) == (100, 18)


def test_the_rpc_is_held_to_the_built_in_token_and_decimals(monkeypatch):
    """A provider naming another token, or other decimals, stops everything."""
    api = YiedlAPI(competition_type="updown")
    _naming(api, monkeypatch, OTHER)
    with pytest.raises(RuntimeError, match="the token this SDK expects; nothing was done"):
        _ = api.competition.token
    api = YiedlAPI(competition_type="updown")
    _naming(api, monkeypatch, TOKEN)
    api.competition.token.functions.decimals = type("Q", (), {"call": lambda _s: 6})
    with pytest.raises(RuntimeError, match="6 decimals, not the 18 this SDK expects"):
        api._units(1)


def test_another_subaccount_keeps_the_pins(monkeypatch):
    """``for_subaccount`` is the same competition, held to the same registry, token, decimals
    and cap."""
    monkeypatch.setenv("YIEDL_MAX_STAKE", "100")
    other = YiedlAPI(competition_type="neutral").for_subaccount(3)
    assert _pins(other) == (Web3.to_checksum_address(NEUTRAL), NEUTRAL_REGISTRY, TOKEN, 18)
    assert (other.competition_type, other._choice, other._max_stake) == ("neutral", 3, 100)
    assert other.competition._engines["scoring engine"] == NEUTRAL_ENGINE


def test_a_built_in_address_brings_its_own_type_registry_and_token():
    """Given by address, a built-in competition is still that competition: Neutral stays
    Neutral (its zero-sum check depends on it), and the registry and token are pinned."""
    api = YiedlAPI(competition_address=NEUTRAL)
    assert (api.competition_type, *_pins(api)[1:]) == ("neutral", NEUTRAL_REGISTRY, TOKEN, 18)


def test_another_address_gets_no_built_in_pins(monkeypatch):
    """A competition that is not built in (staging, a test) takes nothing from the table: its
    registry, token and decimals are pinned only if given, and a cap without decimals is
    refused."""
    assert _pins(YiedlAPI(competition_address=OTHER)) == (OTHER, None, None, None)
    given = YiedlAPI(competition_address=OTHER, registry_address=UP_REGISTRY)
    assert _pins(given)[1] == UP_REGISTRY
    monkeypatch.setenv("YIEDL_COMPETITION_ADDRESS", OTHER)
    with pytest.warns(UserWarning, match="not a competition built into this SDK: its registry"):
        assert _pins(YiedlAPI(competition_type="updown"))[1:] == (None, None, None)
    monkeypatch.setenv("YIEDL_REGISTRY_ADDRESS", UP_REGISTRY)
    with pytest.warns(UserWarning, match="not a competition built into this SDK"):
        assert _pins(YiedlAPI(competition_type="updown"))[1] == UP_REGISTRY
        with pytest.raises(ValueError, match="a stake cap needs the token's decimals fixed"):
            YiedlAPI(competition_type="updown", max_stake="10")
        assert _pins(YiedlAPI(competition_type="updown", token_decimals=6, max_stake="10"))[3] == 6
    # Another chain has no built-in competitions either.
    monkeypatch.delenv("YIEDL_COMPETITION_ADDRESS")
    monkeypatch.delenv("YIEDL_REGISTRY_ADDRESS")
    with pytest.raises(ValueError, match="no updown daily competition on chain 31337"):
        YiedlAPI(competition_type="updown", chain_id=31337)


def test_without_a_table_this_version_says_it_has_no_daily_competitions_yet(monkeypatch):
    """This development version carries no production addresses: without an explicit
    competition it refuses, in plain words, and asks for no setting."""
    monkeypatch.setattr(deployments, "BUILT_IN", {})
    for competition_type in ("updown", "neutral"):
        with pytest.raises(ValueError) as refused:
            YiedlAPI(competition_type=competition_type)
        assert "does not have the daily competitions yet" in str(refused.value)
        assert "YIEDL_" not in str(refused.value)
    assert _pins(YiedlAPI(competition_address=OTHER))[0] == OTHER  # staging, tests


def test_an_unknown_competition_type_is_refused():
    """A typo must not become an UpDown object with no Neutral zero-sum check."""
    for wrong in ("nuetral", "UpDown", 1, ["updown"]):
        with pytest.raises(ValueError, match="competition_type is CompetitionType.UPDOWN or "
                                             "CompetitionType.NEUTRAL, not"):
            YiedlAPI(competition_type=wrong)


def test_the_competition_must_be_said_and_is_never_chosen_for_anyone():
    """Without a competition address, leaving the competition out is refused, naming the choice;
    the enum and the plain texts are the same, and the object holds the plain text."""
    with pytest.raises(ValueError, match=r"say which competition this is for: "
                                         r"competition_type=CompetitionType\.UPDOWN or "
                                         r"CompetitionType\.NEUTRAL"):
        YiedlAPI()
    for given, held in ((CompetitionType.UPDOWN, "updown"), ("updown", "updown"),
                        (CompetitionType.NEUTRAL, "neutral"), ("neutral", "neutral")):
        api = YiedlAPI(competition_type=given)
        assert api.competition_type == held and type(api.competition_type) is str
    assert YiedlAPI(competition_address=NEUTRAL).competition_type == "neutral"
    assert CompetitionType.UPDOWN == "updown" and list(CompetitionType) == ["updown", "neutral"]


def test_settings_left_in_the_environment_cannot_redirect_a_participant(monkeypatch, recwarn):
    """An address, a type, a registry, a token, decimals or a chain left over from an earlier
    guide or from staging never quietly changes which competition, registry or token is used."""
    # A built-in address in the environment is that competition, pinned, and says nothing.
    monkeypatch.setenv("YIEDL_COMPETITION_ADDRESS", f"  {NEUTRAL} ")
    assert (YiedlAPI().competition_type, *_pins(YiedlAPI())[1:]) == (
        "neutral", NEUTRAL_REGISTRY, TOKEN, 18)
    assert not recwarn.list
    # Asking for the other type with it is refused, not answered with the wrong competition.
    with pytest.raises(ValueError, match="competition_type is 'updown', but YIEDL_COMPETITION_"
                                         "ADDRESS is the built-in neutral competition"):
        YiedlAPI(competition_type="updown")
    with pytest.raises(ValueError, match="but competition_address is the built-in updown"):
        YiedlAPI(competition_address=UPDOWN, competition_type="neutral")
    monkeypatch.delenv("YIEDL_COMPETITION_ADDRESS")
    # A built-in competition's registry, token and decimals are its own: another is refused.
    for name, value, word in (("YIEDL_REGISTRY_ADDRESS", NEUTRAL_REGISTRY, "registry is fixed"),
                              ("YIEDL_TOKEN_ADDRESS", OTHER, "token is fixed"),
                              ("YIEDL_TOKEN_DECIMALS", "6", "decimals are fixed")):
        monkeypatch.setenv(name, value)
        with pytest.raises(ValueError, match=word):
            YiedlAPI(competition_type="updown")
        monkeypatch.delenv(name)
    with pytest.raises(ValueError, match="decimals are fixed"):
        YiedlAPI(competition_type="updown", token_decimals=6)
    assert _pins(YiedlAPI(competition_type="updown", token_address=str(TOKEN).lower(),
                          token_decimals=18, registry_address=str(UP_REGISTRY).lower()))[1:] == (
        UP_REGISTRY, TOKEN, 18)
    # Another chain is named as the reason.
    monkeypatch.setenv("YIEDL_CHAIN_ID", "998")
    with pytest.raises(ValueError, match="no updown daily competition on chain 998"):
        YiedlAPI(competition_type="updown")


def test_an_address_given_in_code_for_a_test_does_not_warn(recwarn):
    """Staging and tests pass their address as an argument: that is deliberate, and quiet."""
    assert _pins(YiedlAPI(competition_address=OTHER))[1:] == (None, None, None)
    assert not recwarn.list


def test_a_table_that_would_ship_wrong_is_caught():
    """Each way a release's table can be wrong is named."""
    good, other = _table()[999]["updown"], _table()[999]["neutral"]
    assert deployments.problems({999: {"updown": good, "neutral": other}}) == []
    def deployment(*values):
        return deployments.Deployment(*values, ENGINE, ORACLE)

    bad = {
        "one type": {"updown": good},
        "engine not checksummed": {"updown": deployments.Deployment(
            good.competition, UP_REGISTRY, TOKEN, 18, ENGINE.lower(), ORACLE), "neutral": other},
        "oracle is the token": {"updown": deployments.Deployment(
            good.competition, UP_REGISTRY, TOKEN, 18, ENGINE, TOKEN), "neutral": other},
        "engine is the competition": {"updown": deployments.Deployment(
            good.competition, UP_REGISTRY, TOKEN, 18, good.competition, ORACLE),
            "neutral": other},
        "not checksummed": {"updown": deployment(UPDOWN, UP_REGISTRY, TOKEN, 18),
                            "neutral": other},
        "one address": {"updown": good, "neutral": good},
        "one registry": {"updown": good, "neutral": deployment(other.competition, UP_REGISTRY,
                                                               TOKEN, 18)},
        "registry is a competition": {"updown": deployment(good.competition, other.competition,
                                                           TOKEN, 18), "neutral": other},
        "token is a registry": {"updown": deployment(good.competition, UP_REGISTRY,
                                                     NEUTRAL_REGISTRY, 18),
                                "neutral": deployment(other.competition, NEUTRAL_REGISTRY,
                                                      NEUTRAL_REGISTRY, 18)},
        "two tokens": {"updown": good, "neutral": deployment(other.competition, NEUTRAL_REGISTRY,
                                                             OTHER, 18)},
        "two decimals": {"updown": deployment(good.competition, UP_REGISTRY, TOKEN, 6),
                         "neutral": other},
    }
    for why, entries in bad.items():
        assert deployments.problems({999: entries}), why


# ── The release guard ──────────────────────────────────────────────────────────────────────────

# Every address of a staging deployment this SDK has carried or been given (staging to staging4:
# their competitions, registries, tokens, scoring engines, oracles, beacons, proxy administrators
# and programs), none of which may be in a release: kept only as SHA-256 of the address in
# lower-case hex without 0x (``_digest``), so that no staging address is written anywhere. Not
# their Safe: production's upgrade rights are held by the same Safe.
def _digest(address: str) -> str:
    return hashlib.sha256(address.lower().removeprefix("0x").encode()).hexdigest()


_STAGING = {
    "01a07732a882b5b985f2bf1664b7c4a29614ca3fe3f933703d561499edcaa0d3",
    "043c0c74aa08782083cf65a16884742af785ef6707af2d2970008eb9bdb01f58",
    "044292d71874e10fe10bd7979013c15503732d74794c9db4f1b032de42dd5df9",
    "0a4fbc5f346b9e876c3a08ebea10d8eeacfaec9a3d61fda08cd5a408fe7ad526",
    "12c79c6ebe587beafbd0f313f3760a27568ab6df97510f1b13f08ad123a9befd",
    "14df271ab13c7a158b248e93bd5aedec7e3e1eb7ca10e57b032779de696ce261",
    "1c0d1e3ba4fa74f1bf87fa37fca3ee7f6d8bc5c2c207e52d636302854a93de80",
    "1d1791062414030aa338e51dd0054c47782c54e52fe7ce0d52c4c0e83e35dc26",
    "29a70742325c815793817d982cc5c283a390e9b5771318ee5877778f930e5f48",
    "2a6ca195622fddb7e1f6fa76a3db7a07ba59a53340500f956291d1a76c02f005",
    "324a768236a6285b4d614960ef929cbefa329c2159c1f3387bdbddd89ba31dca",
    "3409022177c9686dd9cdaa7d8a80491dad67b077cbf89fdd117f7d140799cd0e",
    "3c594faec1639f3cbda709b9408ecf79371a4d7dacfb23ff9ccf27519dedcb76",
    "4539f51ca282fbc1ed30df7816ffc800a6f25e20d95fb673d18538146b4518f8",
    "53d262a55d1a160825d724e19d9b92c3c2e9561812323376fc3bccab07b58f61",
    "5a18811d33ccf16074c56bf350a74d1523850ba3ec94a1b593dce71d4f2e9b68",
    "611b04c04619fcdbcd22540ee51236583336eee019e4f2efe2d3430926a8e67f",
    "684e5e090dfbd2264094997f378c65d262b5e1a8997908b4d14329408e01979d",
    "68f964f9f2219d31a58d1190155e884ad8e551286df89335befcdac218da304a",
    "6bfafd7809b4d61cec2e890d2f4f35954857225b2e9b9a2e6fe766ab69e54171",
    "74aee519fec11f9bff0fc44d14590b859ca88898b0a80c208574eea6a96f47bf",
    "9123df4f8ceff6127e6a994c88c8af95d3d177286083ad89c9a304f6b8bff19b",
    "990ac44c9c233705e7ae20b7bdf094c9271953054cf3a00ec897ee5f4cfe44da",
    "9e736fafde9af17f8b41a7eca291914804e89fb52e7d64cb506debe1c6410ebb",
    "a96e36f1419cb6b93445385fcfd48b6cc5be1993f6c8850ac3a9c579cb8b85fe",
    "aae8ef4c325b28d69c9e2aa2e3c8588f1a64822de5cf70d0a6e21e39200ed3be",
    "ae9bdbd8dcc9c7efcddb29ad53ea965afdd208b0e821462c0a8f834faab0d28f",
    "b2eae2debff570635536e5c707818e3cbf6fa48b446ade2082048cce057448f3",
    "c5e81933b7928afb50f5f1d3beab47b8f1719cdf31653050edbdd7729cf8c997",
    "ce289dcfebb4067e455c26d69f8d9c28a22979aaafce8508cb1c6622f0dafc6d",
    "d06701a19c6214a69178e47a2305a8d53ae2ec6949f7a073f6c838549d94a7a5",
    "d641317cc145e816d94a9fc402820adb9d0d2273c12eae7030842636fd52e63f",
    "dd7c949f590445492bee4b3b12f3ad9b3af04e4266d636e4a758d00a5a751843",
    "e5dff9654a35835e19c8c9be6af2c48c55f6fc6df2f4e934184ea1c01e1d98f6",
    "e926e592bd9182498230e7543601cd5063d2d3a85cc8e9d2ba72b281d86ea3b9",
    "ec508f9ea0507cf0354bbca3f7e645c00555d8103bfafa6b85a5dbf9edc13f45",
    "f066b06313c01b6c5f98dacff91e80fe95448461a812d74feb6bae8ee896353d",
    "f7a69259c567d29c771ee9886c129ea17db23d7782fd45313f16d4fa886dad4f",
    "fbebbc67c37f492c0d800271ba44f211b7f7cfac0804a2467574c0d23c14006b",
}
_REHEARSAL_TOKENS = {  # staging2's, and staging3's and staging4's (RHRSL)
    "855c4c713b2602b51dcb72e11606c32d25fc7b7285102faa26b297dcb596debc",
    "8cf82b61eb05becf9952b6a5cc4d2c5e32f788c543d7e3b775a7076e79d70252",
}
_STAGING |= _REHEARSAL_TOKENS


def _record(table):
    """A sound upgrade record for ``table``'s two competitions on HyperEVM."""
    parts = iter(Web3.to_checksum_address("0x" + f"{i:02x}" * 20) for i in range(0xd0, 0xf0))
    return {999: upgrades.UpgradeState(
        chain_id=999, safe=next(parts), safe_owners=(next(parts),), safe_guard="0x" + "00" * 20,
        safe_module_guard="0x" + "00" * 20,
        competitions={kind: upgrades.Programs(entry.competition, entry.registry,
                                              *[next(parts) for _ in range(6)])
                      for kind, entry in table[999].items()})}


def release_problems(version: str, network, table, records=None) -> list[str]:
    """Why a version must not be released with this table: none for a development or
    pre-release version, which may carry no table at all. A release must carry production's
    table for HyperEVM's two competitions, sound, with the real token's 6 decimals (YIEDL has 6 on
    HyperEVM), and not staging's addresses, which would send participants to a test token, and
    the upgrade record of that network naming the same competitions."""
    parsed = Version(version)
    if network == "staging" and not parsed.is_devrelease:
        return [f"{version} is not a development version but carries a staging table"]
    if parsed.is_devrelease or parsed.is_prerelease:
        return []
    found = []
    if network != "production":
        found.append(f"{version} is a release but carries no production table ({network!r})")
    entries = table.get(999, {})
    if sorted(entries) != ["neutral", "updown"]:
        found.append(f"{version} is a release without HyperEVM's two competitions built in")
        return found
    found += deployments.problems(table, records or {})
    if {entry.decimals for entry in entries.values()} != {6}:
        found.append("the built-in token must have 6 decimals")
    carried = {address for entry in entries.values() for address in (
        entry.competition, entry.registry, entry.token, entry.scoring_engine, entry.oracle)}
    for record in (records or {}).values():
        carried |= {record.safe, *record.safe_owners}
        carried |= {a for p in record.competitions.values() for a in vars(p).values()}
    staging = sorted(address for address in carried if _digest(address) in _STAGING)
    if staging:
        found.append("staging's addresses remain: " + ", ".join(staging))
    if any(_digest(address) in _REHEARSAL_TOKENS for address in carried):
        found.append("this is a rehearsal token")
    return found


def test_the_release_guard_refuses_a_release_without_a_production_table(monkeypatch):
    """A development version may carry nothing; a release with no table, a staging one or a
    wrong one is refused; a release with a sound production table passes."""
    assert release_problems("0.3.0.dev0", None, {}) == []
    assert release_problems("0.3.0rc1", None, {}) == []
    assert release_problems("0.3.0", None, {})
    assert release_problems("0.3.1", "staging", _table(6))
    assert release_problems("0.3.0", "production", _table(18))
    # A staging table, made of made-up addresses put on the deny-lists here, as the real ones are.
    made_up = [Web3.to_checksum_address("0x" + f"{i:02x}" * 20) for i in range(0x31, 0x39)]
    rehearsal_token = made_up[0]
    monkeypatch.setattr(sys.modules[__name__], "_STAGING",
                        _STAGING | {_digest(address) for address in made_up})
    monkeypatch.setattr(sys.modules[__name__], "_REHEARSAL_TOKENS",
                        _REHEARSAL_TOKENS | {_digest(rehearsal_token)})
    one_left = {999: {**_table(6)[999], "updown": deployments.Deployment(
        made_up[1], UP_REGISTRY, TOKEN, 6, ENGINE, ORACLE)}}
    assert release_problems("0.3.0", "production", one_left)
    assert release_problems("0.3.0", "production", _table(6)) == [
        "chain 999 has no upgrade record"]
    assert release_problems("0.3.0", "production", _table(6), _record(_table(6))) == []
    # Only a development version may carry it, never an rc or a release, nor under the
    # "production" marker.
    staging = {999: {
        "updown": deployments.Deployment(made_up[1], made_up[2], rehearsal_token, 6, made_up[3],
                                         made_up[7]),
        "neutral": deployments.Deployment(made_up[4], made_up[5], rehearsal_token, 6, made_up[6],
                                          made_up[7])}}
    staging_table = (staging, _record(staging))
    assert release_problems("0.3.0.dev0", "staging", *staging_table) == []
    assert release_problems("0.3.0rc1", "staging", *staging_table) == [
        "0.3.0rc1 is not a development version but carries a staging table"]
    assert release_problems("0.3.0", "staging", *staging_table)
    refused = release_problems("0.3.0", "production", *staging_table)
    assert refused == ["staging's addresses remain: " + ", ".join(sorted(made_up)),
                       "this is a rehearsal token"]
    # One staging address left anywhere, even in the upgrade record, is caught.
    record = _record(_table(6))
    left = upgrades.UpgradeState(**{**vars(record[999]), "safe": made_up[5]})
    assert release_problems("0.3.0", "production", _table(6), {999: left}) == [
        f"staging's addresses remain: {made_up[5]}"]


def test_the_deny_lists_are_hashes_and_no_staging_address_is_written_anywhere():
    """The two lists hold 41 SHA-256 digests, no address; no tracked file holds an address whose
    digest is on them, in any case; and none of production's addresses is on them."""
    assert len(_STAGING) == 41 and len(_REHEARSAL_TOKENS) == 2
    assert all(len(entry) == 64 and not entry.startswith("0x") for entry in _STAGING)
    files = test_surface._files()
    assert len(files) > 20
    for path in files:
        for token in test_surface._HEX40.findall(path.read_bytes()):
            assert _digest(token.decode()) not in _STAGING, f"{path} holds a staging address"
    _, built_in, records = REAL
    carried = {a for entry in built_in[999].values() for a in vars(entry).values()
               if isinstance(a, str)}
    carried |= {a for p in records[999].competitions.values() for a in vars(p).values()}
    assert not {_digest(address) for address in carried} & _STAGING


def test_what_this_version_ships_passes_the_guard():
    """The version in pyproject.toml, with the table this version carries; and the same table
    as a release, 0.3.0, so that a release needs only its version changed."""
    project = tomllib.loads((Path(__file__).parents[2] / "pyproject.toml").read_text("utf-8"))
    network, table, records = REAL
    assert release_problems(project["project"]["version"], network, table, records) == []
    assert release_problems("0.3.0", network, table, records) == []
    assert deployments.problems(table, records) == []
    assert network in (None, "staging", "production")
    assert (network == "staging") == (deployments.staging_notice() is not None)


def test_the_production_table_needs_a_key_and_nothing_else_and_says_nothing(monkeypatch,
                                                                         capsys):
    """Production's table: a key alone reaches both competitions, with their registry, token,
    decimals and upgrade record built in; nothing is said on stderr, and ``status()`` shows the
    network. A competition given by its address is not the table's."""
    network, carried, records = REAL
    assert network == "production"
    monkeypatch.setattr(deployments, "BUILT_IN", carried)
    monkeypatch.setattr(deployments, "_ANNOUNCED", [])
    up, neutral = YiedlAPI(competition_type="updown"), YiedlAPI(competition_type="neutral")
    assert _pins(up) == ("0x3AD364ec381b6512D42B65083e745946C9Cd4cda",
                         "0x2C9CbfE0FC9cBBBab16f0f39c95729f5bcC7E552",
                         "0x1A3f7c3Bd7e2e436699964399218B4E6407C9C75", 6)
    assert _pins(neutral) == ("0x4Aa7593d683C21a7Bc418A01fBA2F278A840E8F2",
                              "0x82f404C1aFe44f7D201442bf90d9e1a733235228",
                              "0x1A3f7c3Bd7e2e436699964399218B4E6407C9C75", 6)
    assert up.competition.upgrade_state is records[999] is neutral.competition.upgrade_state
    assert (up.network, neutral.network) == ("production", "production")
    assert capsys.readouterr().err == ""
    assert YiedlAPI(competition_address=OTHER).network == "not built in"


def test_a_staging_table_says_so_once_per_process(monkeypatch, capsys):
    """While the table is a staging deployment's, the SDK says so on stderr, once per process."""
    monkeypatch.setattr(deployments, "NETWORK", "staging")
    monkeypatch.setattr(deployments, "STAGING_NAME", "staging9")
    monkeypatch.setattr(deployments, "STAGING_TOKEN", "TEST")
    monkeypatch.setattr(deployments, "_ANNOUNCED", [])
    deployments.announce()
    deployments.announce()
    assert capsys.readouterr().err == (
        "yiedl-ai: this build talks to the staging9 test deployment (token TEST, not real "
        "YIEDL), not the real daily competitions\n")


def test_status_shows_the_network(monkeypatch):
    """``status()`` says which deployment the object talks to."""
    api = YiedlAPI(competition_type="updown")
    monkeypatch.setattr(api, "_one_block", lambda listing: {"owner_number": 0})
    monkeypatch.setattr(api, "_open_offers", lambda: None)
    assert api.status()["network"] == deployments.NETWORK
    assert YiedlAPI(competition_address=OTHER).network == "not built in"
