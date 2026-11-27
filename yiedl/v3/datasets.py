"""The daily competition's datasets, downloaded so that what is handed back is exactly the
file the server published. ``yiedl.v3.Datasets`` lists them all and downloads each one.

- ``download_latest_dataset()``: before each round, every day. A parquet file of up to
  approx. 100 MB.
- ``download_historical_dataset()``: once a month. A zip of approx. 12 GB, unpacked by default
  into a folder of the same size. The first time it needs over 23 GB free (the zip and the
  folder side by side while it unpacks; the zip is deleted after). A monthly update keeps
  last month's folder usable until the new one is ready if there are over 35 GB free; with
  less (but over 23 GB counting last month's folder), last month's folder is removed just
  before unpacking, once the new zip is downloaded and verified. The files grow over time:
  these sizes are floors.
- The weekly, daily, rolling weekly and rolling daily datasets (``download_zip_dataset``,
  through ``Datasets``): zips unpacked like the historical one.

All need no key, no wallet and no chain. Each first asks the server, with a one-byte read, which
version of the file it publishes now and that version's MD5. A file already downloaded and
verified against that same MD5 is not downloaded again, after this check of what is on disk:

- a file under ``HASH_ALWAYS_BELOW`` (1 GB; the latest dataset) is hashed again, every call;
- a bigger one (the historical dataset) is hashed again if its size or modification time is
  not what it was when it was verified. One left untouched is trusted: that does not notice
  silent damage that leaves the modification time alone (bit rot). ``verify=True`` hashes
  everything again.

What is handed back is always checked. The download goes into ``<name>.part``, with what was
asked for (size, ETag, generation, MD5) written beside it in ``<name>.part.json`` before the
first byte. Every answer from the server must name that same version, or the partial file is
thrown away and the download starts again from the beginning. When the last byte is in, the
whole file on disk is hashed and must match the server's MD5 before it gets its final name; a
file that does not match is never returned (it is downloaded once more from the start, then the
call fails). The historical zip is also unpacked with every member's CRC checked, into a
temporary folder that gets its final name only once complete.

An interrupted download (a dropped connection, Ctrl-C, a crash, a full disk) continues from the
bytes already on disk, in the same call after a short wait or in the next call. If the server
ever publishes no MD5, nothing is resumed: the file is downloaded in one go and its content read
in full instead, with a warning.

With ``show_progress`` (the default), progress bars and one-line status messages go to the
terminal (stderr); everything is also sent to ``logging``. Without it nothing is printed.

Not supported: two calls downloading into the same folder at the same time. A mixed file cannot
be handed back (it would fail the MD5), but the two calls get in each other's way.

No address is ever put in an error message or a log line: the server's answer may redirect to a
signed storage address.
"""
from __future__ import annotations

import base64
import errno
import functools
import hashlib
import json
import logging
import os
import re
import shutil
import stat
import sys
import time
import zipfile
import zlib
from dataclasses import asdict, dataclass, fields
from pathlib import Path, PurePosixPath

import requests
from tqdm import tqdm

from yiedl import settings

logger = logging.getLogger(__name__)
# Without logging set up, Python would print warnings on its own (its "last resort" handler):
# twice with show_progress, and at all without. What is printed is decided by show_progress.
logger.addHandler(logging.NullHandler())

CHUNK_SIZE = 1 << 20  # bytes read from the network, the disk or the zip at a time
CONNECT_TIMEOUT = 15  # seconds to connect
READ_TIMEOUT = 60  # seconds without a byte before a connection counts as stalled
# Seconds waited after each failure in a row that brought no new bytes. A failure after some
# progress starts the count again, so a long download survives many short interruptions.
RETRY_WAITS = (2, 5, 10, 20, 30, 60, 60, 60)
MAX_VERSION_CHANGES = 3  # new versions published during one call before it gives up
# A file on disk smaller than this is hashed again on every call before it is called current;
# a bigger one only when its size or modification time changed, or with ``verify=True``.
HASH_ALWAYS_BELOW = 1_000_000_000
MARKER = ".yiedl-dataset.json"  # in an unpacked folder: what it was unpacked from, file by file

_RETRYABLE_STATUS = {408, 425, 429, 500, 502, 503, 504}
_CONTENT_RANGE = re.compile(r"bytes (\d+)-(\d+)/(\d+)")


class DatasetDownloadError(Exception):
    """A dataset could not be downloaded, checked or unpacked. The message says why in plain
    words and never holds an address."""


class _Transient(Exception):
    """A failure worth trying again: the connection, a timeout, a server error."""


class _Changed(Exception):
    """The server now publishes another version of the file than the one being downloaded."""

    def __init__(self, remote: _Remote):
        super().__init__("a new version was published")
        self.remote = remote


@dataclass(frozen=True)
class _Remote:
    """One version of a file as the server describes it. ``md5`` is base64, as published;
    ``None`` when the server gives none."""

    total: int
    md5: str | None
    etag: str | None
    generation: str | None
    last_modified: str | None

    def same_version(self, other: _Remote) -> bool:
        """Whether ``other`` describes the same bytes: same size, MD5, ETag and generation."""
        mine = (self.total, self.md5, self.etag, self.generation)
        return mine == (other.total, other.md5, other.etag, other.generation)

    @classmethod
    def from_json(cls, data) -> _Remote | None:
        """The version recorded in a sidecar file, or ``None`` if it is not exactly one."""
        names = {field.name for field in fields(cls)}
        if not isinstance(data, dict) or set(data) != names or not _count(data["total"]):
            return None
        if not all(data[name] is None or isinstance(data[name], str) for name in names - {"total"}):
            return None
        return cls(**data)


@dataclass(frozen=True)
class _Verified:
    """A file on disk as it was when its content was verified: size, MD5 (base64) and
    modification time (ns)."""

    size: int
    md5: str
    mtime_ns: int

    @classmethod
    def of(cls, path: Path, md5: str) -> _Verified:
        """``path`` as it is now, whose content is known to have MD5 ``md5``."""
        info = path.stat()
        return cls(size=info.st_size, md5=md5, mtime_ns=info.st_mtime_ns)

    @classmethod
    def from_json(cls, data) -> _Verified | None:
        """The entry recorded in a record or a marker, or ``None`` if it is not exactly one."""
        if not isinstance(data, dict) or set(data) != {"size", "md5", "mtime_ns"}:
            return None
        if not (_count(data["size"]) and _count(data["mtime_ns"])
                and isinstance(data["md5"], str)):
            return None
        return cls(**data)


def _plain_disk_errors(function):
    """A failure of the disk (full, a file open in another program, not writable) comes out of
    ``function`` as ``DatasetDownloadError`` in plain words. Files already downloaded stay, so
    the next call continues. An interrupt is left alone."""
    @functools.wraps(function)
    def wrapper(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except OSError as error:
            message = _disk_message(error)
        raise DatasetDownloadError(message)  # outside the except: nothing chained
    return wrapper


def _disk_message(error: OSError) -> str:
    again = "Then run the same call again: a download continues where it stopped."
    if isinstance(error, requests.RequestException):
        return "The connection to the server failed. " + again
    if error.errno in (errno.ENOSPC, getattr(errno, "EDQUOT", errno.ENOSPC)):
        return "The disk is full: free some space. " + again
    if isinstance(error, PermissionError):
        return ("A file of the dataset could not be written or replaced: close any program that "
                "has it open, and check that the folder is writable. " + again)
    reason = error.strerror or type(error).__name__
    return f"A file of the dataset could not be written or read ({reason}). " + again


@_plain_disk_errors
def download_latest_dataset(directory=None, *, force: bool = False, verify: bool = False,
                            show_progress: bool = True, base_url: str | None = None) -> Path:
    """Downloads the latest dataset (this month's days so far, up to yesterday; a parquet file
    of up to approx. 100 MB) into ``directory`` (the
    current folder if left out) as ``latest_dataset.parquet``, and returns its path.

    If the file there is already the server's current version it is not downloaded again; it
    is hashed (under 0.1 s) and must still match the server's MD5, or it is downloaded again.
    ``force=True`` downloads it again in any case. ``verify`` changes nothing for this file,
    which is always hashed. ``show_progress=False`` prints nothing (messages still go to
    ``logging``). ``base_url`` is for tests only.

    Raises ``DatasetDownloadError`` when the file cannot be downloaded and verified."""
    show = show_progress
    target = _folder(directory) / settings.LATEST_DATASET_FILENAME
    url = _address(base_url, settings.LATEST_DATASET_TYPE)
    label = "latest dataset"
    remote = _probe(url, show, label)
    if not force and _file_is_current(target, remote, verify, show):
        _say(show, f"The {label} is already current (published %s) and matches its "
             "checksum.", remote.last_modified)
        return target
    _say(show, f"Downloading the {label} (%s).", _size(remote.total))
    _download(url, target, remote, _check_parquet, show=show)
    _say(show, f"The {label} is downloaded and verified: %s", target)
    return target


@_plain_disk_errors
def download_historical_dataset(directory=None, *, unzip: bool = True, force: bool = False,
                                verify: bool = False, show_progress: bool = True,
                                base_url: str | None = None) -> Path:
    """Downloads the historical dataset (every day from 2013 to the end of last month; a zip of
    approx. 12 GB) into ``directory`` (the current
    folder if left out) and returns the path of what is ready to use: the folder
    ``historical_dataset`` it was unpacked into, or with ``unzip=False`` the zip
    ``historical_dataset.zip`` itself.

    Unpacking needs as much free space again as the zip while it runs; the zip is deleted once
    its content is unpacked and checked. If last month's folder is there and there is not room
    for both, it is removed just before unpacking (see the module's notes).

    A folder or zip that is already the server's current version is not downloaded again. By
    default a file in it is hashed again only if its size or modification time changed since it
    was verified (or if it is under 1 GB); a file left untouched is trusted, so silent damage
    that leaves the modification time alone is not noticed. ``verify=True`` hashes every file
    (about a minute per 10 GB on an SSD). ``force=True`` downloads it again in any case.
    ``show_progress=False`` prints nothing (messages still go to ``logging``). ``base_url`` is
    for tests only.

    Raises ``DatasetDownloadError`` when it cannot be downloaded, verified or unpacked, or when a
    folder ``historical_dataset`` that this function did not make is in the way."""
    return _download_archive(settings.HISTORICAL_DATASET_TYPE,
                             settings.HISTORICAL_DATASET_FILENAME,
                             "historical dataset", directory,
                             unzip=unzip, force=force, verify=verify, show=show_progress,
                             base_url=base_url)


@_plain_disk_errors
def download_zip_dataset(  # pylint: disable=too-many-arguments
        kind: str, filename: str, name: str, directory=None, *, unzip: bool = True,
        force: bool = False, verify: bool = False, show_progress: bool = True,
        base_url: str | None = None) -> Path:
    """Downloads a zipped dataset as ``download_historical_dataset`` does (checked against the
    server's MD5, resumed if interrupted, unpacked with every member's CRC checked) into
    ``directory`` (the current folder if left out), and returns the folder named after
    ``filename`` it was unpacked into, or with ``unzip=False`` the zip itself. ``kind`` is the
    API's type, used only in the request; ``name`` names the dataset in messages. Nothing in
    the zip is checked against today's date.

    Raises ``DatasetDownloadError`` when it cannot be downloaded, verified or unpacked, or when
    the server does not offer it."""
    return _download_archive(kind, filename, name.replace("_", " ") + " dataset", directory,
                             unzip=unzip, force=force, verify=verify, show=show_progress,
                             base_url=base_url)


def _download_archive(  # pylint: disable=too-many-arguments,too-many-locals
        kind: str, filename: str, label: str, directory, *, unzip: bool, force: bool,
        verify: bool, show: bool, base_url: str | None) -> Path:
    """A zipped dataset: downloaded, verified and (with ``unzip``) unpacked into the folder
    named after the zip. ``label`` names it in messages ("historical dataset")."""
    place = _folder(directory)
    archive = place / filename
    unpacked = place / Path(filename).stem
    url = _address(base_url, kind)
    remote = _probe(url, show, label)
    if unzip and not force and _folder_is_current(unpacked, remote, verify, show):
        _say(show, f"The {label} is already current (published %s).", remote.last_modified)
        return unpacked
    if unzip and unpacked.exists() and not (unpacked / MARKER).is_file():
        clash = (" (the weekly download uses the same name)"
                 if kind == settings.HISTORICAL_DATASET_TYPE else "")
        raise DatasetDownloadError(
            f"There is already a folder {unpacked} that this function did not make{clash}. "
            "Move or delete it, or pass another directory.")
    have_zip = not force and _file_is_current(archive, remote, verify, show)
    if have_zip and not unzip:
        _say(show, f"The {label} is already current (published %s).", remote.last_modified)
        return archive
    if not have_zip:
        # The room to unpack is taken to be the zip's own size (right for a stored member, too
        # little for a compressed one); the exact size is checked again before unpacking.
        _require_space(place, remote.total - _resumable(_part(archive), remote),
                       unpack=remote.total if unzip else 0,
                       reclaimable=_tree_size(unpacked) if unzip else 0)
        _say(show, f"Downloading the {label} (%s).", _size(remote.total))
        remote = _download(url, archive, remote, _check_zip, show=show)
        _say(show, f"The {label} is downloaded and verified.")
    if not unzip:
        return archive
    _unpack(archive, unpacked, remote, show, label)
    _remove(archive, _record(archive))
    _say(show, f"The {label} is unpacked and checked: %s", unpacked)
    return unpacked


# --- asking the server ---------------------------------------------------------------------

def _address(base_url: str | None, kind: str) -> str:
    return f"{base_url or settings.BASE_URL}?type={kind}"


def _folder(directory) -> Path:
    place = Path(os.path.expanduser(os.fspath(directory if directory is not None else ".")))
    place = place.absolute()
    place.mkdir(parents=True, exist_ok=True)
    return place


def _get(url: str, headers: dict) -> requests.Response:
    """A streamed GET that follows the redirect. A network failure becomes ``_Transient``,
    raised after the ``except`` block so that nothing holding the address is chained to it."""
    try:
        response = requests.get(url, headers={"Accept-Encoding": "identity", **headers},
                                stream=True, timeout=(CONNECT_TIMEOUT, READ_TIMEOUT))
    except requests.RequestException as error:
        reason = _plain(error)
    else:
        return response
    raise _Transient(reason)


def _plain(error: BaseException) -> str:
    if isinstance(error, requests.Timeout):
        return "the connection timed out"
    if isinstance(error, requests.ConnectionError):
        return "the connection failed"
    if isinstance(error, requests.exceptions.ChunkedEncodingError):
        return "the connection was cut"
    return "the request failed"


def _describe(response: requests.Response) -> _Remote:
    """The version an answer (200 or 206) is about. Refuses an answer that is not usable."""
    status = response.status_code
    if status in _RETRYABLE_STATUS:
        raise _Transient(f"the server answered {status}")
    if status not in (200, 206):
        raise DatasetDownloadError(f"The server answered {status} instead of sending the file.")
    headers = response.headers
    if headers.get("Content-Encoding", "identity").strip().lower() != "identity":
        raise DatasetDownloadError("The server sent the file encoded; it cannot be checked.")
    try:
        if status == 206:
            total = int(_CONTENT_RANGE.fullmatch(headers["Content-Range"].strip()).group(3))
        else:
            total = int(headers["Content-Length"])
    except (KeyError, AttributeError, ValueError):
        total = None
    if total is None or total <= 0:
        raise _Transient("the server did not say how big the file is")
    return _Remote(total=total, md5=_published_md5(headers.get("x-goog-hash")),
                   etag=headers.get("ETag"), generation=headers.get("x-goog-generation"),
                   last_modified=headers.get("Last-Modified"))


def _published_md5(value: str | None) -> str | None:
    """The MD5 in ``x-goog-hash`` (sent as two lines, ``crc32c=...`` and ``md5=...``, which
    arrive joined by a comma), as base64; ``None`` if there is none."""
    for item in (value or "").split(","):
        name, _, digest = item.strip().partition("=")
        if name.strip().lower() == "md5":
            digest = digest.strip()
            try:
                if len(base64.b64decode(digest, validate=True)) == 16:
                    return digest
            except ValueError:
                pass
            raise DatasetDownloadError("The server's checksum for the file could not be read.")
    return None


def _probe(url: str, show: bool, label: str) -> _Remote:
    """Which version the server publishes now, from a one-byte read; nothing else is read. A
    dataset not published (yet) is said plainly, without trying again: the API answers 400 for
    it, or redirects to a file that is not there (404)."""
    failures = 0
    while True:
        reason = ""
        try:
            with _get(url, {"Range": "bytes=0-0"}) as response:
                status = response.status_code
                if status != 400 and not (status == 404 and response.history):
                    return _describe(response)
        except _Transient as problem:
            reason = str(problem)
        else:
            raise DatasetDownloadError(
                f"The {label} is not published yet: the server does not offer it now (it "
                f"answered {status}). Nothing was downloaded; try again once it is published.")
        failures += 1
        _wait_or_fail(failures, reason, show)  # outside the except: nothing chained


def _wait_or_fail(failures: int, reason: str, show: bool) -> None:
    if failures > len(RETRY_WAITS):
        raise DatasetDownloadError(
            f"The download failed {failures} times in a row ({reason}). Run the same call "
            "again later: it continues from what is already on disk.")
    wait = RETRY_WAITS[failures - 1]
    _say(show, "The download was interrupted (%s); trying again in %s s.", reason, wait,
         level=logging.WARNING)
    time.sleep(wait)


# --- downloading one file ------------------------------------------------------------------

def _part(target: Path) -> Path:
    return target.with_name(target.name + ".part")


def _sidecar(part: Path) -> Path:
    return part.with_name(part.name + ".json")


def _record(target: Path) -> Path:
    return target.with_name(target.name + ".verified.json")


def _resumable(part: Path, remote: _Remote) -> int:
    """How many bytes of ``part`` a download of ``remote`` would keep."""
    if remote.md5 is None or _Remote.from_json(_read_json(_sidecar(part))) != remote:
        return 0
    size = _size_of(part)
    return size if size <= remote.total else 0


def _download(url: str, target: Path, expected: _Remote, check, *, show: bool) -> _Remote:
    """Downloads ``target`` and gives it its name only once its whole content is checked.
    Returns the version it is. ``check(path, full)`` reads the content: in full when there
    is no checksum, only enough to see it is the right kind of file otherwise."""
    part = _part(target)
    for attempt in (1, 2):
        got = _receive(url, part, expected, show=show, resume=attempt == 1)
        if got.md5 is None:
            _say(show, "The server published no checksum for this file: it was downloaded "
                 "without resuming and its content is now read in full instead.",
                 level=logging.WARNING)
            _check_or_discard(check, part, True)
            break
        _flush_to_disk(part)  # what is hashed is then what a power cut would leave
        if _md5(part, show) == got.md5:
            _check_or_discard(check, part, False)
            break
        _remove(part, _sidecar(part))
        if attempt == 2:
            raise DatasetDownloadError(
                "The downloaded file did not match the server's checksum, twice; nothing was "
                "kept. Try again later.")
        _say(show, "The downloaded file did not match the server's checksum: it was thrown "
             "away and is downloaded again from the beginning.", level=logging.WARNING)
        expected = got
    _remove(_record(target))  # a record must never describe a file it was not written for
    os.replace(part, target)
    if got.md5 is not None:
        _write_record(target, got, _Verified.of(target, got.md5))
    _remove(_sidecar(part))
    return got


def _check_or_discard(check, part: Path, full: bool) -> None:
    try:
        check(part, full)
    except DatasetDownloadError:
        _remove(part, _sidecar(part))
        raise


def _receive(url: str, part: Path, expected: _Remote, *, show: bool, resume: bool) -> _Remote:
    """Brings ``part`` to the full size of one version of the file and returns that version.
    Bytes already there are kept only if their sidecar names exactly ``expected``. One progress
    bar for the whole download, across retries."""
    resume = resume and expected.md5 is not None
    side = _sidecar(part)
    _prepare(part, expected, resume, show)
    failures = changes = 0
    with _bar(expected.total, "Download", show, initial=_size_of(part)) as progress:
        while True:
            offset = _size_of(part)
            if offset == expected.total:
                return expected
            if offset == 0:
                _write_json(side, asdict(expected))
            changed, reason = None, None
            try:
                _receive_once(url, part, offset, expected, progress, show=show)
            except _Changed as change:
                changed = change.remote
            except _Transient as problem:
                reason = str(problem)
            if changed is not None:
                changes += 1
                if changes > MAX_VERSION_CHANGES:
                    raise DatasetDownloadError("A new version of the dataset was published "
                                               "several times during the download. Try again "
                                               "later.")
                _say(show, "A new version of the dataset was published during the download: "
                     "starting again from the beginning.")
                _remove(part, side)
                expected, failures = changed, 0
                resume = resume and expected.md5 is not None
                progress.reset(total=expected.total)
            elif reason is not None:
                progressed = resume and _size_of(part) > offset
                failures = 1 if progressed else failures + 1
                _wait_or_fail(failures, reason, show)
                if not resume:
                    _remove(part, side)


def _prepare(part: Path, expected: _Remote, resume: bool, show: bool) -> None:
    """Throws away a partial file that is not resumable, checks the room for the rest, and
    says where the download resumes."""
    if not resume or not _resumable(part, expected):
        _remove(part, _sidecar(part))
    have = _size_of(part)
    _require_space(part.parent, expected.total - have)
    if 0 < have < expected.total:
        _say(show, "Resuming the download from %s of %s.", _size(have), _size(expected.total))


def _receive_once(url: str, part: Path, offset: int, expected: _Remote, progress: tqdm, *,
                  show: bool) -> None:
    """One request for the rest of the file, appended to ``part``."""
    headers = {}
    if offset:
        headers["Range"] = f"bytes={offset}-"
        if expected.etag:
            headers["If-Range"] = expected.etag
    with _get(url, headers) as response:
        got = _describe(response)
        if not got.same_version(expected):
            raise _Changed(got)
        if response.status_code == 206:
            _check_range(response, offset, expected.total)
        elif offset:
            _say(show, "The server sent the whole file instead of the rest: starting again "
                 "from the beginning.")
            offset = 0
        _write_body(response, part, offset, expected.total, progress)
    if _size_of(part) < expected.total:
        raise _Transient("the connection ended before the end of the file")


def _check_range(response: requests.Response, offset: int, total: int) -> None:
    match = _CONTENT_RANGE.fullmatch(response.headers["Content-Range"].strip())
    start, end = int(match.group(1)), int(match.group(2))
    length = response.headers.get("Content-Length")
    if start != offset or end != total - 1 or (length and int(length) != end - start + 1):
        raise _Transient("the server sent another part of the file than the one asked for")


def _write_body(response: requests.Response, part: Path, offset: int, total: int,
                progress: tqdm) -> None:
    if progress.n != offset:
        progress.n = offset
        progress.refresh()
    failure = None
    with open(part, "ab" if offset else "wb") as file:
        try:
            for chunk in response.iter_content(chunk_size=CHUNK_SIZE):
                offset += len(chunk)
                if offset > total:
                    failure = "the server sent more bytes than the file has"
                    break
                file.write(chunk)
                progress.update(len(chunk))
        except requests.RequestException as error:
            failure = _plain(error)
    if failure is not None:
        if offset > total:
            _remove(part)
        raise _Transient(failure)


# --- checking ------------------------------------------------------------------------------

def _md5(path: Path, show: bool) -> str:
    """The MD5 of the whole file as it is on disk, as base64."""
    digest = hashlib.md5()
    with open(path, "rb") as file, _bar(_size_of(path), "Checking", show) as progress:
        while chunk := file.read(CHUNK_SIZE):
            digest.update(chunk)
            progress.update(len(chunk))
    return base64.b64encode(digest.digest()).decode()


def _check_parquet(path: Path, full: bool) -> None:
    """The parquet footer reads; with ``full``, every row group reads too."""
    import pyarrow.parquet  # pylint: disable=import-outside-toplevel
    try:
        parquet = pyarrow.parquet.ParquetFile(path)
        try:
            if full:
                for group in range(parquet.metadata.num_row_groups):
                    parquet.read_row_group(group)
        finally:
            parquet.close()
    except Exception:  # pylint: disable=broad-exception-caught
        failure = "The downloaded file is not a readable parquet file."
    else:
        return
    raise DatasetDownloadError(failure)


def _check_zip(path: Path, full: bool) -> None:
    """The zip's directory opens and lists; with ``full``, every member's CRC is checked."""
    try:
        with zipfile.ZipFile(path) as archive:
            archive.infolist()
            damaged = archive.testzip() if full else None
    except (zipfile.BadZipFile, OSError, EOFError, zlib.error, NotImplementedError):
        failure = "The downloaded file is not a readable zip file."
    else:
        if damaged is None:
            return
        failure = "The downloaded zip file is damaged: a member's checksum does not match."
    raise DatasetDownloadError(failure)


def _still_good(path: Path, entry: _Verified, verify: bool, show: bool) -> _Verified | None:
    """Whether ``path`` still holds the content ``entry`` was verified with. It is hashed
    again with ``verify``, under ``HASH_ALWAYS_BELOW``, or when its size or modification time
    changed. Returns the entry to record from now on, or ``None`` if the file is not good."""
    try:
        info = path.stat()
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_size != entry.size:
        return None
    if (not verify and info.st_size >= HASH_ALWAYS_BELOW
            and info.st_mtime_ns == entry.mtime_ns):
        return entry
    if _md5(path, show) != entry.md5:
        _say(show, "A downloaded file no longer matches its checksum: downloading it again.",
             level=logging.WARNING)
        return None
    return _Verified.of(path, entry.md5)


def _file_is_current(target: Path, remote: _Remote, verify: bool, show: bool) -> bool:
    """Whether ``target`` is the version ``remote`` and still holds what was verified. A file
    with the right size but no usable record (a crash just after it got its name) is hashed to
    find out."""
    if remote.md5 is None or not target.is_file() or _size_of(target) != remote.total:
        return False
    record = _read_record(target)
    if record is None:
        entry = _Verified(size=remote.total, md5=remote.md5, mtime_ns=-1)  # always hashed
    elif record[0].md5 == remote.md5 and record[1].md5 == remote.md5:
        entry = record[1]
    else:
        return False
    checked = _still_good(target, entry, verify, show)
    if checked is None:
        return False
    if checked != entry or record is None or record[0] != remote:
        _write_record(target, remote, checked)
    return True


def _folder_is_current(folder: Path, remote: _Remote, verify: bool, show: bool) -> bool:
    """Whether ``folder`` was completely unpacked from the version ``remote``, with every file
    still there and still holding what was verified."""
    marker = _read_marker(folder)
    if remote.md5 is None or marker is None:
        return False
    source, files = marker
    if source.md5 != remote.md5 or source.total != remote.total:
        return False
    now = {}
    for name, entry in files.items():
        checked = _still_good(folder.joinpath(*PurePosixPath(name).parts), entry, verify, show)
        if checked is None:
            return False
        now[name] = checked
    if now != files:
        _write_marker(folder, source, now)
    return True


# --- unpacking -----------------------------------------------------------------------------

def _unpack(archive_path: Path, folder: Path, source: _Remote, show: bool,
            label: str) -> None:
    """Unpacks into a temporary sibling folder, checking every member's CRC and size, then
    gives it the name ``folder``. A folder without the marker is never taken as complete."""
    building = folder.with_name(folder.name + ".unpacking")
    shutil.rmtree(building, ignore_errors=True)
    try:
        with zipfile.ZipFile(archive_path) as archive:
            members = _safe_members(archive)
            _make_room_to_unpack(folder, sum(info.file_size for info in members), show)
            building.mkdir()
            _say(show, f"Unpacking the {label}.")
            files = _extract_all(archive, members, building, show)
    except (zipfile.BadZipFile, EOFError, zlib.error, NotImplementedError):
        failure = ("The zip file is damaged: a member did not unpack correctly (its checksum or "
                   "size is wrong). Nothing was unpacked.")
    except BaseException:  # an interrupt, a full disk: no half-unpacked folder is left
        shutil.rmtree(building, ignore_errors=True)
        raise
    else:
        failure = None
    if failure is not None:
        shutil.rmtree(building, ignore_errors=True)
        raise DatasetDownloadError(failure)
    _write_marker(building, source, files)
    _replace_folder(building, folder)


def _make_room_to_unpack(folder: Path, needed: int, show: bool) -> None:
    """Refuses if ``needed`` bytes do not fit. If they fit only without last month's folder
    (``folder``, ours: it has the marker), that folder is removed first."""
    free = shutil.disk_usage(folder.parent).free
    if needed <= free:
        return
    old = _tree_size(folder)
    _require_space(folder.parent, 0, unpack=needed, reclaimable=old)
    _say(show, "Not enough room to unpack beside the previous version: removing the previous "
         "version first (%s). The new one is downloaded and verified.", _size(old))
    # Moved aside in one step first, so that a deletion stopped half way (a file held open on
    # Windows) never leaves a folder of the final name without all its files.
    aside = folder.with_name(folder.name + ".old")
    shutil.rmtree(aside, ignore_errors=True)
    os.replace(folder, aside)
    shutil.rmtree(aside, ignore_errors=True)


def _unsafe_name(name: str) -> bool:
    """A name that could land outside the folder: absolute, a drive, ``..``, a backslash."""
    parts = PurePosixPath(name).parts
    return (not parts or name.startswith("/") or "\\" in name or ":" in name
            or ".." in parts)


def _safe_members(archive: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    """Every member, refused all together if one would land outside the folder, is a link, or
    has a name used twice."""
    members, seen = [], set()
    for info in archive.infolist():
        name = info.filename
        if (_unsafe_name(name) or stat.S_ISLNK(info.external_attr >> 16)
                or name.rstrip("/").lower() in seen):
            raise DatasetDownloadError(
                "The zip file has a member that would be written outside its folder, or as a "
                "link; nothing was unpacked.")
        seen.add(name.rstrip("/").lower())
        members.append(info)
    return members


def _extract_all(archive: zipfile.ZipFile, members: list[zipfile.ZipInfo], building: Path,
                 show: bool) -> dict:
    """Copies every member out, reading each to its end so that zipfile checks its CRC.
    Returns each file as verified."""
    files = {}
    total = sum(info.file_size for info in members)
    with _bar(total, "Unpacking", show) as progress:
        for info in members:
            path = building.joinpath(*PurePosixPath(info.filename).parts)
            if info.is_dir():
                path.mkdir(parents=True, exist_ok=True)
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            digest, written = hashlib.md5(), 0
            with archive.open(info) as source, open(path, "xb") as out:
                while chunk := source.read(CHUNK_SIZE):
                    out.write(chunk)
                    digest.update(chunk)
                    written += len(chunk)
                    progress.update(len(chunk))
                out.flush()
                os.fsync(out.fileno())
            if written != info.file_size:
                raise zipfile.BadZipFile("member size")
            files[info.filename] = _Verified.of(path, base64.b64encode(digest.digest()).decode())
    return files


def _replace_folder(building: Path, folder: Path) -> None:
    """Puts ``building`` in place of ``folder``: the old one is moved aside first, because a
    folder cannot be renamed over another one on Windows. If the new one cannot be moved in,
    the old one is put back and the new one removed."""
    old = folder.with_name(folder.name + ".old")
    shutil.rmtree(old, ignore_errors=True)
    moved = False
    try:
        if folder.exists():
            os.replace(folder, old)
            moved = True
        os.replace(building, folder)
    except OSError:
        if moved and not folder.exists():
            try:
                os.replace(old, folder)
            except OSError:
                pass
        shutil.rmtree(building, ignore_errors=True)
        raise
    shutil.rmtree(old, ignore_errors=True)


# --- records -------------------------------------------------------------------------------

def _write_record(target: Path, remote: _Remote, entry: _Verified) -> None:
    _write_json(_record(target), {"source": asdict(remote), "file": asdict(entry)})


def _read_record(target: Path) -> tuple[_Remote, _Verified] | None:
    """The record of a completed file, or ``None`` if there is none of exactly that shape."""
    data = _read_json(_record(target))
    if not isinstance(data, dict) or set(data) != {"source", "file"}:
        return None
    source, entry = _Remote.from_json(data["source"]), _Verified.from_json(data["file"])
    return None if source is None or entry is None else (source, entry)


def _write_marker(folder: Path, source: _Remote, files: dict) -> None:
    _write_json(folder / MARKER, {"source": asdict(source),
                                  "files": {name: asdict(entry) for name, entry in files.items()}})


def _read_marker(folder: Path) -> tuple[_Remote, dict] | None:
    """The marker of an unpacked folder, or ``None`` if there is none of exactly that shape."""
    data = _read_json(folder / MARKER)
    if not isinstance(data, dict) or set(data) != {"source", "files"}:
        return None
    source, files = _Remote.from_json(data["source"]), data["files"]
    if source is None or not isinstance(files, dict) or not files:
        return None
    entries = {name: _Verified.from_json(entry) for name, entry in files.items()}
    if any(entry is None or _unsafe_name(name) for name, entry in entries.items()):
        return None
    return source, entries


# --- small things --------------------------------------------------------------------------

def _say(show: bool, message: str, *args, level: int = logging.INFO) -> None:
    """A status line: to ``logging`` always, and to the terminal (stderr) with ``show``."""
    logger.log(level, message, *args)
    if show:
        tqdm.write(message % args if args else message, file=sys.stderr)


def _require_space(place: Path, download: int, *, unpack: int = 0, reclaimable: int = 0) -> None:
    """Refuses unless ``download`` bytes fit now and ``download + unpack`` fit once
    ``reclaimable`` bytes (last month's unpacked folder) are freed before unpacking."""
    free = shutil.disk_usage(place).free
    if download <= free and download + unpack <= free + reclaimable:
        return
    counted = (f" (counting the {_size(reclaimable)} of the previous version, which would be "
               "removed)") if reclaimable else ""
    raise DatasetDownloadError(
        f"Not enough free disk space in {place}: this needs {_size(download + unpack)} more and "
        f"{_size(free)} is free{counted}.")


def _tree_size(folder: Path) -> int:
    """Bytes of the files under ``folder``; 0 if there is no such folder."""
    total = 0
    for root, _, names in os.walk(folder):
        for name in names:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                pass
    return total


def _size(count: int) -> str:
    for unit, scale in (("GB", 10**9), ("MB", 10**6), ("kB", 10**3)):
        if count >= scale:
            return f"{count / scale:.1f} {unit}"
    return f"{count} bytes"


def _count(value) -> bool:
    """Whether ``value`` is a whole number of at least 0 (not a bool)."""
    return type(value) is int and value >= 0  # pylint: disable=unidiomatic-typecheck


def _flush_to_disk(path: Path) -> None:
    with open(path, "rb+") as file:
        os.fsync(file.fileno())


def _size_of(path: Path) -> int:
    try:
        return path.stat().st_size
    except FileNotFoundError:
        return 0


def _remove(*paths: Path) -> None:
    for path in paths:
        try:
            path.unlink()
        except FileNotFoundError:
            pass


def _read_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _write_json(path: Path, data) -> None:
    """Written to a temporary sibling, then renamed: never half written."""
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(data, indent=1), encoding="utf-8")
    os.replace(temporary, path)


def _bar(total: int, label: str, show: bool, initial: int = 0) -> tqdm:
    return tqdm(total=total, initial=initial, desc=label, unit="B", unit_scale=True,
                unit_divisor=1000, disable=not show, leave=True)
