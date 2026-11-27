## [0.3.2] - 2026-11-27
No change to the package's code.

- README: the weekly and the daily competition in separate sections; the maintainers' release
  notes and the notes on staking real funds are gone.

## [0.3.1] - 2026-11-27
No change to the package's code.

- README: an SDK reference, every public call by task.
- Tests: the release guard keeps the test deployments' addresses as SHA-256 digests only.

## [0.3.0] - 2026-11-27
The daily competition (`yiedl.v3`), for the competition contracts in which participants act only
through subaccounts. Its built-in table is production's, deployed on HyperEVM on 27 Nov 2026
(token YIEDL).

- yiedl.v3: a participant's stake is held by a subaccount, which its owner creates, funds and
  withdraws from on the website's Daily page. The SDK holds the owner's delegate key and
  submits, takes a submission back and reads (and, with the registry's program of the
  subaccount additions, creates subaccounts and moves free balance between them): it has no
  deposit, withdrawal, owner management, abort, token approval or transfer.
- yiedl.v3: the gas limit sent is the node's estimate with a margin, the larger of a quarter more
  and 50,000 more, never past a HyperEVM small block (3,000,000) unless the estimate already is;
  the fee limit (`YIEDL_MAX_FEE`) holds the limit with its margin. On staging4 a
  `withdraw_submission()` sent at the bare estimate failed on chain, most likely out of gas: the
  estimate leaves almost no room, and a withdrawal costs more once other subaccounts have joined
  the round after it (it takes the subaccount out of the round's list of stakers).
- yiedl.v3: every `YiedlAPI` must say which competition it is for, with the new
  `CompetitionType` (`CompetitionType.UPDOWN`, `CompetitionType.NEUTRAL`; the texts `"updown"`
  and `"neutral"` are the same): `competition_type` left out is refused, naming the choice,
  instead of quietly meaning UpDown. A competition given by its address needs no type, as
  before. The link and upgrade commands are unchanged (they name the competitions themselves).
- yiedl.v3: `python -m yiedl.v3.keystore send-hype NAME_OR_NUMBER TO AMOUNT|all` sends a delegate
  key's own HYPE to a plain wallet, given as a checksummed address (`client.typed_address`: a
  wrong or missing checksum is refused, so a typo is caught; a contract, the key itself and the
  zero address are refused too; an amount with more than 18 decimals is refused):
  21,000 gas at the SDK's top price, through the same checks before signing as every other
  transaction (`Competition.coin_quote`, `Competition.send_coin`); `all` is the balance less
  the most the fee can be. The password is asked for every time, never read from a saved file,
  and nothing is sent unless `yes` is typed after what will be sent is shown. It is the only
  transaction of the SDK that carries coin.
- yiedl.v3: `python -m yiedl.v3.keystore export [NAME_OR_NUMBER]` prints a delegate key's private
  key, for a wallet of one's own, after a warning; its password is asked for every time at the
  terminal, never read from a saved file, and there is no function for code to export with.
- yiedl.v3: `python -m yiedl.v3.example [PATH]` writes an example script, `main.py` by default,
  with each step of the guide as a small function to run one at a time; never over a file
  already there. The script ships in the package (`yiedl/v3/example_main.py`).
- yiedl.v3: `python -m yiedl.v3.keystore new [NAME] --save-password`, for a script that runs
  with nobody there to type: besides making the key, keeps the password just chosen beside it
  in the SDK's folder, `~/.yiedl/delegates/N.password`, readable by its owner only;
  `save-password [NAME_OR_NUMBER]` (`keystore.save_password`) does the same for a key made
  before, once the password asked for unlocks it, and `forget-password` (`keystore.forget_password`)
  deletes it. A saved password is never replaced, and a number is never given again while a
  saved password of it is left. `keystore list` marks the keys whose password is saved.
  `YiedlAPI()`, `YiedlAPI(delegate=...)` and the link commands then unlock the key with it by
  themselves, from any folder (`keystore.load_delegate`), with one line on stderr naming it (one line break at the file's
  end, as an editor or echo leaves, is not part of the password); a saved password that does not
  unlock the key, or a file that cannot be read, is an error naming the file, never a prompt.
  Without the file the password is asked for, as before. `signer=` always wins, and
  `YIEDL_KEYSTORE`, `YIEDL_PRIVATE_KEY` and `keystore.load` behave as before. The README's
  quickstart saves the password by default, with typing it at each run as the alternative;
  `YIEDL_PRIVATE_KEY` is described for tests and secrets managers only.
- yiedl.v3: before signing, the SDK checks that the key holds what the node asks of it for the
  transaction, its gas limit (with the margin) times its top price (the tip plus twice the base
  fee), and otherwise refuses with `NotEnoughGas` ("not enough HYPE for gas", with what it needs
  and has; nothing sent) instead of the node's error. `get_account()`'s `gas_covers` counts a
  submission the same way (375,000 gas at that top price), so about 2.5 times fewer than before
  for the same gas, and `gas_low` comes sooner; at 0 a submission would be turned away.
- yiedl.v3: a prediction for a symbol that is not in the round is refused as "not among the
  round's symbols", and every refusal of the predictions themselves says that nothing was sent.
- yiedl.v3: `python -m yiedl.v3.link` (and `keystore`, `upgrades`) run without Python's runpy
  RuntimeWarning: `yiedl.v3` imports each of its names when first used, not on import.
- yiedl.v3: for the registry's program of the subaccount additions (contracts 656e6f6, audited
  at 7699194, deployed on staging4; on a registry with an earlier program, as staging3's, both
  are refused before anything is sent): `create_subaccount()` creates a subaccount for the owner
  the key is linked to (`createSubaccountFor` only, never `createSubaccount`, with the owner's
  number from the SDK's note, the key held to it as the owner's delegate first) and returns its
  number
  and address, refused first at the registry's cap (`maxSubaccounts`, 25 on production) and when the key is
  not linked; `move(from, to, amount)` and `move_many([...])` move free balance between the
  owner's subaccounts by number (`moveBalances`), in transactions of at most 15 moves (19 into
  empty subaccounts take 98% of a small block), how many said before the first is sent; refused
  first when an
  amount is above the source's free balance at that point of the list, a number is not the
  owner's, or a subaccount is its own target. Each subaccount is checked on chain to be the
  owner's, and the scoring engine, oracle and upgrade checks run, as before a submission; `max_stake` does not apply to
  moves. `status()` gives `subaccounts_created` and `max_subaccounts`, and `get_subaccounts()`'s
  list carries `created` and `max_subaccounts` (`None` on the earlier program). The registry's
  and the subaccount's interfaces are carried as built at 656e6f6; the SDK never signs a
  `SignedSubmission` or calls `submitSigned` or `cancelSignedSubmissions` (no relayer exists),
  and reads no balance from events, where a move shows as a withdrawal and a deposit.
- yiedl.v3: `round_prices(round_num=None, day=None)` reads each symbol's start and end price of
  a round, as `Decimal`, from the competition's price oracle (`getPrices` at the round's price
  reference start and end; the oracle's interface is carried as `PriceOracle.json`). The oracle
  is the one the competition names, and must be the built-in one for a built-in competition. A
  price decided as unavailable (`PRICE_UNAVAILABLE`, `type(int128).min`) is `None`. End prices
  not recorded yet (the oracle's "Price undecided") are all `None`, with `end_recorded` False
  and a `message`, not an error; `end_final` says whether they are locked. An answer that is not
  one price per asset, any other revert, or a round with no start price raises.
  `rounds_for_day(day)` lists the rounds whose price reference start falls on a UTC day, and
  `round_for_day(day)` gives the one, raising `ValueError` when there is none or several (naming
  them). The search reads the first and latest round, then a few rounds around each guess, holds
  every start read to the order of the round numbers, and stops (`RuntimeError`) after 8 reads,
  or on a start out of order or an answer for another round, rather than guess.
- yiedl.v3: `python -m yiedl.v3.keystore new` makes a fresh random delegate key on the
  participant's machine, locks it with a password in the SDK's own folder (`~/.yiedl/delegates`,
  one file per key, readable by its owner only), and prints its number and address only. The key
  is never printed, returned or left in an error. Keys are numbered in order (delegate 1, 2, ...)
  and may also be given a name (`new alice`): 1 to 32 letters, digits, dashes and underscores,
  starting with a letter or digit, never a number; a name another key has, in any case, is
  refused before anything is asked or written. `list` shows every key's number, name and address;
  `create [NAME]` locks a key made elsewhere; `import PATH [NAME]` brings in a key file made
  before, with the SDK's note of its owner, after its password unlocks it, and leaves the file
  where it was. A key already in the folder is refused. In code: `new_delegate`,
  `create_delegate`, `import_delegate`, `delegates`, `find`.
- yiedl.v3: no path and no environment variable for participants. `YiedlAPI()` uses delegate 1,
  and `YiedlAPI(delegate=2)` or `delegate="alice"` another; every link command takes
  `--delegate NAME_OR_NUMBER`. `keystore.load` takes a number or a name as well as a path. Each
  delegate keeps its own note of its owner, beside its own file. The order: `signer=`, then
  `delegate=`, then `YIEDL_PRIVATE_KEY` or `YIEDL_KEYSTORE`, then delegate 1; these routes, and
  `new(PATH)`, `create(PATH)` and `load(PATH)`, still work, for tests and servers. With no key at
  all the SDK still reads, and whatever needs the key says to run
  `python -m yiedl.v3.keystore new`.
- yiedl.v3: the participant sets only the key. `python -m yiedl.v3.link make` (or
  `make_link_string`, `YiedlAPI.make_link_string`) prints one link string, which the participant
  pastes on the website's Daily page; nothing goes back into the SDK. Each string holds a new
  one-time link key from the operating system's random source, kept nowhere, and the delegate
  key's signature, per competition asked for (both by default), of the registry's
  `DelegateLink` typed data, built by the SDK from the chain id and registry addresses it carries
  and compared with the registry's own digest before anything is signed. It is valid one hour by
  default, at most 7 days, counted from the chain's latest block, whose time must be within 5
  minutes of the computer's clock. The string is a secret until used or expired, and is printed
  with the delegate's address, its expiry and that warning; it is never logged or stored. Its
  encoding is the contract repository's own, byte for byte.
- yiedl.v3: the SDK reads from the registry which owner its key is linked to (`ownerOfDelegate`)
  and lists that owner's subaccounts by the owner's number, never by a wallet and never anyone
  else's. `status()` says whether the key is linked and, once it is, gives the owner's number and
  wallet and its subaccounts, numbered from 1 in the registry's order, with their free and locked
  balances and whether each has a submission in the open round, all answered by one call
  through Multicall3 (HyperEVM's public node answers every read at its latest block, whatever
  block is named, so separate reads naming one block would not agree), read again if the chain
  moved in between, and keeping only those the key may submit for. The participant picks a subaccount by its number
  (`subaccount=`, `YIEDL_SUBACCOUNT`), never by an address: the only one when there is one,
  refused with the list when there are several and none is chosen. `get_subaccounts()` and
  `for_subaccount(n)` as before. The owner is never given: no argument or environment variable
  names it.
- yiedl.v3: the first owner found for a key is written down in a small note, never secret,
  beside the key file (or in `~/.yiedl` for a key given without a file, or at `pin_file=` /
  `YIEDL_PIN_FILE`), with a line naming the owner's wallet. If the chain ever names another owner
  for the key, everything stops (`OwnerChanged`) until `forget_owner()`
  (`python -m yiedl.v3.link forget-owner`) clears the note on purpose; an owner's move to a new
  wallet only prints a notice. The note also keeps the highest link nonce the SDK signed.
- yiedl.v3: `revoke_link_offers()` (`python -m yiedl.v3.link revoke`) cancels the key's unused
  link strings, then checks that the registry's nonce is above the highest the SDK signed and
  revokes again if not; `remove_self_as_delegate()` (`python -m yiedl.v3.link leave`) unlinks the
  key. Both are sent by the key itself, checked field by field before signing like a submission.
- yiedl.v3: before a submission or its withdrawal is signed, the owner the key is linked to is
  read again and held to the note, the subaccount's address is taken from that owner's list in
  the registry, and the chain must show that it is one of this competition's subaccounts, that
  it names this competition and that registry, and that the key may submit for it. For a
  built-in competition the competition's scoring engine and price oracle must also be the ones
  carried (`SigningRefused` names which changed). A submission and its withdrawal go to the
  subaccount, with no value, carrying exactly the call data worked out by the SDK; the commitment
  is computed with the subaccount's address as the staker.
- yiedl.v3: `release_stake` returns the stake still locked on an aborted round to the
  subaccount's free balance; any key may send it. The competition now skips a stake already
  returned instead of refusing it, so the SDK checks first and sends nothing when nothing is
  locked.
- yiedl.v3: the upgrade checks (`yiedl.v3.upgrades`). Yiedl's Safe holds the six upgrade rights
  directly (for UpDown and Neutral, the competition's and the registry's proxy administrators,
  and the subaccounts' beacon), so an upgrade is one Safe transaction and takes effect at once.
  The SDK carries, per network, the Safe, its owners and its guards (none), and per competition
  its proxies, their administrators, the programs behind them, the beacon and the subaccounts'
  program. Before every submission it reads them from the chain: who holds each of the six
  rights, each program, each registry's beacon, the Safe's modules (none) and guards, and its
  owners, compared as a set (nothing else about the Safe's owners is read). When the programs,
  the upgrade rights or the Safe's owners differ from what this release carries, submissions
  stop (`UpgradeChanged`, naming each difference) until a release that carries the change is
  installed; `python -m yiedl.v3.upgrades show` and `api.upgrades()` list the differences.
  Taking a submission back is never stopped by these checks: it prints what they found and goes
  on. Releasing a stake, revoking link strings, leaving the owner, the status, the balances and
  the other views make no upgrade read. A competition that is not built in is given its record
  with `upgrade_state=`; without one, a line says the upgrade checks were not made. After the
  upgrade rights are given up for good, a release carries that state (the zero address as the
  Safe, with no owners and no guards), and the SDK then expects nobody to hold them, checks
  every program as before and no longer reads the Safe.
- yiedl.v3: the competition's interface is the contract repository's build at 3214122: two
  errors added (`AllEvaluated`, `NotChallengeParticipant`, which only an owner's cancellation
  of a round can raise) and two removed; the registry's and the subaccount's are unchanged.
  Since then the competition's and the subaccount's follow f6b09e5 (see compact predictions
  below); the registry's is unchanged.
- yiedl.v3: the built-in table (`yiedl.v3.deployments`) holds, per competition, its address,
  its subaccount registry, the token and its decimals, its scoring engine and its price oracle,
  and the block it was created in, and per network the upgrade record above, with a marker
  beside them (`NETWORK`) naming which deployment they are. In this version they are
  production's on HyperEVM (`"production"`; deployed on 27 Nov 2026, token YIEDL with 6
  decimals, each address and the upgrade record checked on chain; it replaced the staging4 test
  deployment), so that a participant needs a key and nothing else; `status()` shows `network`.
  While the marker is `"staging"` (a test table, development versions only) the SDK says once
  per process, on stderr, which test deployment it talks to. The tests
  refuse a release unless the marker is `"production"`, no staging address or rehearsal token
  remains in the table or the record, and the version is not a development one; the README's
  release procedure replaces the table and the marker together. A competition, registry and
  token given explicitly (or by environment) still work as before, for other deployments and
  tests: their scoring engine and oracle are not checked, a link string is made only for a
  registry given explicitly, and `status()` shows `"not built in"`.
- yiedl.v3: `download_latest_dataset()` (every day, about 72 MB) and
  `download_historical_dataset()` (about once a month, an 11.7 GB zip, unpacked by default) in
  `yiedl.v3.datasets`. An interrupted download continues where it stopped, in the same call or
  the next one; what is handed back always matches the server's MD5, whole file, and a file
  already current is not downloaded again (the latest file is hashed again on every call; the
  historical one when its size or modification time changed, or with `verify=True`). Status
  lines and progress bars go to the terminal unless `show_progress=False`. Both raise
  `DatasetDownloadError` with a plain message, a full disk included. `yiedl.v3` does not re-export
  the weekly package's `download_*_yiedl_dataset` functions; they are unchanged in `yiedl.tools`.
- yiedl.v3: an RPC that says it is rate-limiting (HyperEVM's public one allows about 100
  requests a minute) is waited for and asked again, up to a minute, instead of failing. So is
  a node that is a block behind ("invalid block height", which that endpoint gives now and
  then even for the latest block).
- yiedl.v3: transactions are signed only for HyperEVM (chain 999) and refused above a fee limit
  (YIEDL_MAX_FEE, default 0.01). An optional stake cap: YIEDL_MAX_STAKE.
- yiedl.v3: the RPC address is never shown in an error, even when the RPC's answer repeats it.
  The SDK takes the default stake and the round's data from the RPC: use one you trust.
- yiedl.v3: `get_account` shows the subaccount, its owner's number and wallet, its balances, and the gas
  of the key that pays (`gas`, `gas_address`), about how many submissions it covers
  (`gas_covers`) and whether that is low (`gas_low`).
- yiedl.v3: `verify_round` says whether the operator invalidated the submission
  (`invalidated`, `invalidation_reason`) and whether the published key is the round's
  (`published_key_is_the_rounds`), with a `note` when the two do not fit what it opened, and
  `invalidated_unknown` saying why when it cannot tell. "Not invalidated" is only said on
  evidence. It does not fetch prices or work the score out again.
- yiedl.v3: before anything is sent, a submission is checked as the operator will open it after
  the deadline, as far as can be done without the round's private key: the sealed key is the 137
  bytes the operator expects and starts with a valid public key, the encrypted prediction decrypts
  with its own key to the prediction, and the commitment, both the SDK's and the contract's own
  `computeSubmissionHash`, is the prediction's. A failure raises `SealCheckFailed` (an
  `OpenError`) with the operator's invalidation reason, and nothing is sent. Whether the sealed key
  opens with the round's key is known only after the deadline (`verify_round`).
- yiedl.v3: compact predictions, for the contracts at f6b09e5 (the ABIs of the competition and
  the subaccount regenerated from them). Only the held assets, the values that are not zero, are
  encrypted, each as its 2-byte position in the round's asset list and its 16-byte value, in
  increasing position: `18 × held + 28` bytes. A prediction holding nothing is the one entry
  position 0, value 0. The commitment is still on the full list, an asset not listed being zero.
  An asset left out, `None`, NaN or pandas' NA is now zero (it was `MISSING`); `MISSING` given as
  a value, exactly -2^127 (also as a CSV's float, a `Decimal` or a string), is kept and listed.
  Before sending, `upload_predictions` reads `maxHeldAssets` and refuses a cap of 0 or a
  prediction holding more, and `seal` refuses anything the operator would invalidate (no entry, a
  repeated position or one outside the list: reason 1) and anything not written as it writes it.
  `seal` takes the round's number of assets (`assets=`, required) and refuses a list of another
  length. `Competition.submit` and `submit_calldata`, given sealed bytes, check only their shape (a
  compact length, no more entries than the round's assets, the cap): neither the full list behind
  the commitment nor what the encrypted prediction holds can be checked there, so a list of the
  wrong length sealed elsewhere, bytes of the old format or a repeated position pass them. A
  round whose symbols are not one per asset id, as the RPC gives them, is refused everywhere.
  `open_sealed` and `decrypt_prediction` take the round's number of assets and give the full list
  back, reason 1 for no entry or fewer than one asset; `verify_round` shows a zero where it showed
  `None` for an asset not held. The shared vectors are the operator's `sealed_by_operator.json`
  and the SDK's `sealed_by_sdk.json`, in the operator's layout.
- yiedl.v3: in the Neutral competition, `upload_predictions` (dry runs too) now refuses, with a
  `ValueError` saying the sum, the total size and the sum allowed, a prediction whose longs and
  shorts do not cancel out, which `NeutralYiedlScoring` scores 0; it was only a warning. The rule
  is the engine's own, on the 18-decimal integers sent: over the values that are not `MISSING`,
  the sum may be at most `total × 10^15 / 10^18` from zero, rounded toward zero
  (`payload.check_neutral`). Sizes adding up to more than 1 (scaled down to 1) are still a
  warning. The check needs the competition
  type: a Neutral competition given by an address that is not built in needs
  `competition_type="neutral"`, and `seal` with `Competition.submit` do not make it.
- yiedl.v3: in both competitions, `upload_predictions` (dry runs too) now refuses, with a
  `ValueError`, a prediction that takes no position: every value 0 or `MISSING` once written with
  18 decimals (left out, blank and values rounding to 0 included). Both engines score it 0, so it
  can never earn or lose anything; it was only a warning. Taking a submission back is
  `withdraw_submission()`, as before. `seal` and `Competition.submit` still take such a prediction
  (the single entry position 0, value 0), as the operator still opens one.
- code restructure to allow python packaging
- ci: add static code analysis (pylint)
- add requirements.txt to specify dependencies
- port to recent web3 version, which allows using newer Python versions
- code cleanup (import statements, type hints, pylint warning, ..)

## [0.2.0] - 2025-03-26
### Added
- Support for delegate-staking feature in new competition contracts.
- Support for performing ERC20 approvals.

### Changed
- Updated existing functions to support ERC20 approvals.
- No more need to place submission file in a particular directory. Submission file can be placed anywhere but this path must be provided to the `submit` or `stakeAndSubmit` function.

## [0.2.1] - 2026-01-09
### Changed
- More robust handling of polygon gas price calculations.

## [0.2.2] - 2026-01-14
### Changed
- Allow access to the `Delegate` module.

## [0.2.3] - 2026-01-22
### Added
- Support for downloading weekly datasets.

## [0.2.4] - 2026-01-22
### Added
- Support for downloading daily datasets.