"""Every Yiedl dataset as one fixed object, written into the SDK: no network call to describe
them.

    from yiedl.v3 import Datasets

    Datasets.show()                            # prints all six
    Datasets.ROLLING_WEEKLY.description        # its text
    Datasets.ROLLING_WEEKLY.published          # "Every day"
    Datasets.ROLLING_WEEKLY.download("data")   # downloads it

``download`` goes through the verified downloads of ``yiedl/v3/datasets.py``: checked against
the server's MD5, resumed if interrupted, a zip unpacked with every member's CRC checked.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from yiedl import settings
from yiedl.v3 import datasets


@dataclass(frozen=True)
class Dataset:
    """One dataset: its ``name``, a ``description``, when it is ``published``, and the ``file``
    it downloads to."""

    name: str
    description: str
    published: str
    file: str
    _api_type: str = field(repr=False)  # the API's type, used only in the request

    def download(self, directory=None, **options) -> Path:
        """Downloads it into ``directory`` (the current folder if left out) and returns its
        path: the parquet file, or the folder a zip was unpacked into (``unzip=False`` keeps
        the zip). Options as for ``download_latest_dataset`` (the parquet file) or
        ``download_historical_dataset`` (a zip): ``force``, ``verify``, ``show_progress``.
        Raises ``DatasetDownloadError`` when it cannot be downloaded and verified, or when the
        server does not offer it."""
        if self._api_type == settings.LATEST_DATASET_TYPE:
            return datasets.download_latest_dataset(directory, **options)
        if self._api_type == settings.HISTORICAL_DATASET_TYPE:
            return datasets.download_historical_dataset(directory, **options)
        return datasets.download_zip_dataset(self._api_type, self.file, self.name, directory,
                                             **options)


class _Datasets:
    """The six datasets, as attributes and in this order when iterated."""

    __slots__ = ()

    LATEST = Dataset(
        "latest",
        "The latest days of this month, up to yesterday. One row per asset per day. A parquet "
        "file of up to approx. 100 MB.",
        "Every day", settings.LATEST_DATASET_FILENAME, settings.LATEST_DATASET_TYPE)
    HISTORICAL = Dataset(
        "historical",
        "Every day from 2013 to the end of last month. One row per asset per day. A zip of "
        "approx. 12 GB.",
        "Once a month", settings.HISTORICAL_DATASET_FILENAME, settings.HISTORICAL_DATASET_TYPE)
    WEEKLY = Dataset(
        "weekly",
        "One row per asset per week, from 2018. A zip of approx. 1 GB.",
        "Every Monday", settings.WEEKLY_DATASET_FILENAME, settings.WEEKLY_DATASET_TYPE)
    DAILY = Dataset(
        "daily",
        "The weekly dataset's features, one row per asset per day, from 2018. A zip of "
        "approx. 9 GB.",
        "Every Monday", settings.DAILY_DATASET_FILENAME, settings.DAILY_DATASET_TYPE)
    ROLLING_WEEKLY = Dataset(
        "rolling_weekly",
        "The weekly dataset, rebuilt every day. A zip of approx. 1 GB.",
        "Every day", settings.ROLLING_WEEKLY_DATASET_FILENAME,
        settings.ROLLING_WEEKLY_DATASET_TYPE)
    ROLLING_DAILY = Dataset(
        "rolling_daily",
        "The daily dataset, rebuilt every day. A zip of approx. 9 GB.",
        "Every day", settings.ROLLING_DAILY_DATASET_FILENAME,
        settings.ROLLING_DAILY_DATASET_TYPE)

    def __iter__(self):
        return iter((self.LATEST, self.HISTORICAL, self.WEEKLY, self.DAILY,
                     self.ROLLING_WEEKLY, self.ROLLING_DAILY))

    def show(self) -> None:
        """Prints every dataset, a few lines each."""
        for dataset in self:
            print(f"{dataset.name}  ({dataset.file})\n  {dataset.description}\n"
                  f"  Published: {dataset.published}\n")


# A class-like name, as approved: Datasets.WEEKLY reads like an enum.
Datasets = _Datasets()  # pylint: disable=invalid-name
