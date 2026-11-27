"""The v3 daily competition.

Needs the optional dependencies: ``pip install "yiedl-ai[v3]"``. The weekly competition
(``yiedl.Submitter``, ``yiedl.Delegate``) is separate and unchanged.
"""
import importlib
from typing import TYPE_CHECKING

try:
    import ecies as _ecies  # noqa: F401  pylint: disable=unused-import
except ImportError as error:  # pragma: no cover
    raise ImportError('yiedl.v3 needs extra packages: pip install "yiedl-ai[v3]"') from error

# Each name below is imported when it is first used (PEP 562), not when the package is: so that
# ``python -m yiedl.v3.link`` and ``python -m yiedl.v3.keystore`` run their module without the
# package having imported it first, which Python warns about (runpy's RuntimeWarning).
_FROM = {
    "yiedl.v3.api": ("YiedlAPI",),
    "yiedl.v3.client": ("Competition", "ContractRefused", "LinkRefused", "LocalKeySigner",
                        "NotConfirmed", "NotEnoughGas", "NotLinked", "OwnerChanged",
                        "QuietHTTPProvider", "Round", "RPCUnavailable", "Signer", "SigningRefused",
                        "SubaccountRefused", "TransactionFailed", "UpgradeChanged"),
    "yiedl.v3.crypto": ("MISSING", "OpenError", "SealCheckFailed", "SealedSubmission",
                        "open_sealed", "seal", "submission_hash"),
    "yiedl.v3.convert": ("ConversionError",),
    "yiedl.v3.deployments": ("CompetitionType",),
    "yiedl.v3.catalog": ("Dataset", "Datasets"),
    "yiedl.v3.datasets": ("DatasetDownloadError", "download_historical_dataset",
                          "download_latest_dataset"),
    "yiedl.v3.link": ("LinkString", "make_link_string"),
    "yiedl.v3.weekly": ("convert_weekly",),
}
_MODULE_OF = {name: module for module, names in _FROM.items() for name in names}

if TYPE_CHECKING:  # what editors and type checkers see; at run time __getattr__ imports these
    from yiedl.v3.api import YiedlAPI
    from yiedl.v3.deployments import CompetitionType
    from yiedl.v3.client import (
        Competition,
        ContractRefused,
        LinkRefused,
        LocalKeySigner,
        NotConfirmed,
        NotEnoughGas,
        NotLinked,
        OwnerChanged,
        QuietHTTPProvider,
        Round,
        RPCUnavailable,
        Signer,
        SigningRefused,
        SubaccountRefused,
        TransactionFailed,
        UpgradeChanged,
    )
    from yiedl.v3.crypto import (
        MISSING,
        OpenError,
        SealCheckFailed,
        SealedSubmission,
        open_sealed,
        seal,
        submission_hash,
    )
    from yiedl.v3.catalog import Dataset, Datasets
    from yiedl.v3.datasets import (
        DatasetDownloadError,
        download_historical_dataset,
        download_latest_dataset,
    )
    from yiedl.v3.link import LinkString, make_link_string
    from yiedl.v3.convert import ConversionError
    from yiedl.v3.weekly import convert_weekly


def __getattr__(name: str):
    module = _MODULE_OF.get(name)
    if module is None:
        raise AttributeError(f"module 'yiedl.v3' has no attribute {name!r}")
    value = getattr(importlib.import_module(module), name)
    globals()[name] = value
    return value


def __dir__():
    return sorted(set(globals()) | set(_MODULE_OF))


__all__ = [
    "YiedlAPI",
    "CompetitionType",
    "make_link_string",
    "LinkString",
    "Competition",
    "ContractRefused",
    "LinkRefused",
    "NotConfirmed",
    "NotEnoughGas",
    "NotLinked",
    "OwnerChanged",
    "QuietHTTPProvider",
    "RPCUnavailable",
    "SigningRefused",
    "SubaccountRefused",
    "TransactionFailed",
    "UpgradeChanged",
    "LocalKeySigner",
    "Round",
    "Signer",
    "MISSING",
    "OpenError",
    "SealCheckFailed",
    "SealedSubmission",
    "open_sealed",
    "seal",
    "submission_hash",
    "DatasetDownloadError",
    "download_historical_dataset",
    "download_latest_dataset",
    "Dataset",
    "Datasets",
    "convert_weekly",
    "ConversionError",
]
