"""``Datasets``: every dataset as one fixed object, described with no network call."""
import dataclasses

import pytest

from yiedl.v3 import Dataset, Datasets

SIX = [
    ("LATEST", "latest",
     "The latest days of this month, up to yesterday. One row per asset per day. A parquet file "
     "of up to approx. 100 MB.", "Every day", "latest_dataset.parquet"),
    ("HISTORICAL", "historical",
     "Every day from 2013 to the end of last month. One row per asset per day. A zip of "
     "approx. 12 GB.", "Once a month", "historical_dataset.zip"),
    ("WEEKLY", "weekly", "One row per asset per week, from 2018. A zip of approx. 1 GB.",
     "Every Monday", "weekly_dataset.zip"),
    ("DAILY", "daily",
     "The weekly dataset's features, one row per asset per day, from 2018. A zip of approx. 9 GB.",
     "Every Monday", "daily_dataset.zip"),
    ("ROLLING_WEEKLY", "rolling_weekly",
     "The weekly dataset, rebuilt every day. A zip of approx. 1 GB.",
     "Every day", "rolling_weekly_dataset.zip"),
    ("ROLLING_DAILY", "rolling_daily",
     "The daily dataset, rebuilt every day. A zip of approx. 9 GB.",
     "Every day", "rolling_daily_dataset.zip"),
]


def test_the_six_and_their_texts(monkeypatch):
    """Each one exactly as approved, in this order, with no network call."""
    def no_network(*_, **__):
        raise AssertionError("a network call")
    monkeypatch.setattr("requests.get", no_network)
    assert [dataset.name for dataset in Datasets] == [entry[1] for entry in SIX]
    for member, name, description, published, file in SIX:
        dataset = getattr(Datasets, member)
        assert isinstance(dataset, Dataset)
        assert (dataset.name, dataset.description, dataset.published, dataset.file) == (
            name, description, published, file)


def test_no_fixed_text_says_v2_yet_or_how_to_use_it():
    """Shown text stays true the day a dataset is first published, and gives no advice."""
    for dataset in Datasets:
        shown = f"{dataset!r} {dataset.name} {dataset.description} {dataset.published}".lower()
        for word in ("v2", "yet", "to predict", "for training"):
            assert word not in shown


def test_fixed_objects():
    """A dataset cannot be changed, nor can Datasets."""
    with pytest.raises(dataclasses.FrozenInstanceError):
        Datasets.WEEKLY.published = "never"  # type: ignore[misc]
    with pytest.raises(AttributeError):
        setattr(Datasets, "WEEKLY", Datasets.DAILY)
    assert Datasets.WEEKLY.published == "Every Monday"


def test_show_prints_every_dataset(capsys):
    """A few readable lines per dataset."""
    Datasets.show()
    out = capsys.readouterr().out
    for dataset in Datasets:
        assert f"{dataset.name}  ({dataset.file})" in out
        assert dataset.description in out
        assert f"Published: {dataset.published}" in out
