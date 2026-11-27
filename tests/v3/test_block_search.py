"""Finding the block at a time without reading old blocks, which many providers no longer keep."""
from types import SimpleNamespace

import pytest

from yiedl.v3 import YiedlAPI


class PrunedChain:  # pylint: disable=too-few-public-methods
    """Blocks 0..latest, one every two seconds from time 1,000; refuses blocks below ``oldest``."""

    def __init__(self, latest: int, oldest: int):
        self.latest, self.oldest, self.read = latest, oldest, []

    def get_block(self, number: int) -> dict:
        """The block, as web3 returns it; an error for one the provider does not keep."""
        assert 0 <= number <= self.latest
        self.read.append(number)
        if number < self.oldest:
            raise ValueError("invalid block height")
        return {"timestamp": 1_000 + 2 * number}


def block_at(chain: PrunedChain, timestamp: int) -> int:
    """``YiedlAPI._block_at`` on ``chain``."""
    api = YiedlAPI.__new__(YiedlAPI)
    api.competition = SimpleNamespace(w3=SimpleNamespace(eth=chain))
    return api._block_at(timestamp, chain.latest)  # pylint: disable=protected-access


@pytest.mark.parametrize("target", [0, 1, 2, 3, 500, 999, 1_000, 1_001, 1_022, 1_023])
def test_it_finds_the_last_block_at_or_before_the_time(target):
    """The block at its own time, and still it one second later."""
    chain = PrunedChain(latest=1_023, oldest=0)
    assert block_at(chain, 1_000 + 2 * target) == target
    assert block_at(chain, 1_000 + 2 * target + 1) == target


def test_a_time_before_the_first_block_is_block_0_and_after_the_last_is_the_last():
    """The ends of the chain."""
    assert block_at(PrunedChain(latest=50, oldest=0), 999) == 0
    assert block_at(PrunedChain(latest=50, oldest=0), 10**9) == 50
    assert block_at(PrunedChain(latest=0, oldest=0), 10**9) == 0


def test_a_recent_time_reads_only_recent_blocks():
    """A provider keeping only the last 10,000 of 10 million blocks still answers."""
    chain = PrunedChain(latest=10_000_000, oldest=9_990_000)
    assert block_at(chain, 1_000 + 2 * 9_999_000) == 9_999_000
    assert min(chain.read) >= 9_998_000  # never more than twice as far back as the answer
