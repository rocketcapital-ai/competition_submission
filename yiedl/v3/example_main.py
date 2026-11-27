"""An example script for the daily competition: each step of the guide as a small function.
Made with ``python -m yiedl.v3.example``, which writes it to main.py in the current folder.

Once, in a terminal:
    python -m yiedl.v3.keystore new my-delegate --save-password
        makes the delegate key and saves its password beside it, so that this script runs with
        nobody there to type (leave out --save-password to type it at each run)
    python -m yiedl.v3.link make --delegate my-delegate
        prints a link string: paste it on the website's Daily page
Then send the key's address (python -m yiedl.v3.keystore list) a little HYPE for gas.

Run the steps listed in RUN below, in order (python main.py, or the Run button of an IDE), or
name them: python main.py status submit submission_status
"""
import functools
import sys
import time
from pathlib import Path

from yiedl.v3 import CompetitionType, Datasets, YiedlAPI

DELEGATE = "my-delegate"  # the name given to keystore new; the key itself stays in its file
COMPETITION = CompetitionType.UPDOWN   # or .NEUTRAL: then longs and shorts must cancel out
SUBACCOUNT = 1            # the subaccount to submit for, by its number
STAKE = 10                # the minimum stake
PREDICTIONS = Path("predictions.csv")

RUN = ["status"]          # the steps to run, in order, when none are named on the command line


@functools.cache
def api() -> YiedlAPI:
    """The SDK for the chosen subaccount. It unlocks the key with its saved password, and says
    so; with none saved it asks for the password, once per run."""
    return YiedlAPI(delegate=DELEGATE, subaccount=SUBACCOUNT, competition_type=COMPETITION)


def show(label, value):
    """Prints ``value`` under ``label``, a list one item a line."""
    print(f"\n== {label}")
    for item in value if isinstance(value, list) else [value]:
        print(item)
    return value


# ── The link and the account ─────────────────────────────────────────────────────────────────

def status():
    """Whether the key is linked, your owner wallet (the website's controller wallet), your
    subaccounts with their balances, and the key's gas."""
    show("status()", api().status())
    show("get_account()", api().get_account())


# ── The data ─────────────────────────────────────────────────────────────────────────────────

def data():
    """The rolling weekly dataset, suitable for the new daily competition: rebuilt every day, a
    zip of approx. 1 GB."""
    show("rolling weekly", Datasets.ROLLING_WEEKLY.download("data"))


# ── Submit, look, replace, take back ─────────────────────────────────────────────────────────

def wait_for_round() -> int:
    """The open round's number, waiting for one to open."""
    while not api().check_round_open():
        print("no round open yet; checking again in 30 s")
        time.sleep(30)
    return show("get_current_round()", api().get_current_round())


def demo_predictions(round_num, values=(0.2, -0.1)):
    """DEMO ONLY: writes a two-asset prediction on the round's own symbols. Replace this with
    your model's output, a CSV with a symbol and a prediction column."""
    symbols = list(api().round_details(round_num).symbols)
    print(f"\n== round {round_num} has {len(symbols)} symbols: {symbols[:10]} ...")
    picked = [s for s in ("BTC", "ETH") if s in symbols] or symbols[:2]
    if COMPETITION == CompetitionType.NEUTRAL:
        values = (values[0], -values[0])   # longs and shorts cancel out
    PREDICTIONS.write_text("symbol,prediction\n" + "".join(
        f"{symbol},{value}\n" for symbol, value in zip(picked, values)), encoding="utf-8")
    print(f"wrote {PREDICTIONS}:\n{PREDICTIONS.read_text(encoding='utf-8')}")


def submit():
    """Submits to the open round, staking STAKE from the subaccount's free balance."""
    round_num = wait_for_round()
    demo_predictions(round_num)
    show(f'upload_predictions("{PREDICTIONS}", stake={STAKE})',
         api().upload_predictions(str(PREDICTIONS), stake=STAKE))


def submission_status():
    """This round's submission: its stake and, once scored, its score; None if there is none."""
    show("submission_status()", api().submission_status())


def replace():
    """Submitting again to the same round replaces the submission, stake included."""
    round_num = wait_for_round()
    demo_predictions(round_num, values=(0.3, -0.05))
    show(f'upload_predictions("{PREDICTIONS}", stake={STAKE + 2})  # replaces it',
         api().upload_predictions(str(PREDICTIONS), stake=STAKE + 2))
    submission_status()


def withdraw_submission():
    """Takes this round's submission back; its stake returns to the free balance."""
    show("withdraw_submission()", api().withdraw_submission())
    submission_status()
    show("get_balance()", api().get_balance())


# ── Several models: subaccounts and moves ────────────────────────────────────────────────────

def create_subaccount():
    """A new subaccount of your owner wallet: its number and address."""
    show("create_subaccount()", api().create_subaccount())


def move(from_number=1, to_number=2, amount=5):
    """Free balance from one of your subaccounts to another; a locked stake never moves."""
    show(f"move({from_number}, {to_number}, {amount})", api().move(from_number, to_number, amount))


def get_subaccounts():
    """Each subaccount's number, address, and free and locked balance."""
    show("get_subaccounts()", api().get_subaccounts())


# ── Results ──────────────────────────────────────────────────────────────────────────────────

def round_prices(round_num=None):
    """The start and end prices a round is scored with: the open round's, else the latest's."""
    prices = api().round_prices(round_num)
    table = prices.pop("prices")
    show("round_prices()", prices)
    for symbol in list(table)[:5]:
        print(symbol, table[symbol])
    print(f"... {len(table)} symbols")


def verify_round(round_num=None):
    """Once a round is scored: opens your submission and checks it against what you committed
    to, with its score and settlement. Give the round number submit showed."""
    if round_num is None:
        round_num = int(input("round number to verify: "))
    show(f"verify_round({round_num})", api().verify_round(round_num))
    show(f"submission_status({round_num})", api().submission_status(round_num))
    show("get_balance()", api().get_balance())


STEPS = {step.__name__: step for step in (
    status, data, submit, submission_status, replace, withdraw_submission, create_subaccount,
    move, get_subaccounts, round_prices, verify_round)}


def main(names):
    """Runs the steps ``names``, in order, once each is known to be one."""
    unknown = [name for name in names if name not in STEPS]
    if unknown:
        raise SystemExit(f"no step {', '.join(unknown)}; the steps are: {', '.join(STEPS)}")
    for name in names:
        STEPS[name]()


if __name__ == "__main__":
    main(sys.argv[1:] or RUN)
