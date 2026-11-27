"""yiedl.v3.datasets against a local HTTP server that behaves like the real one (a 307 to Google
Cloud Storage), and against the ways it can go wrong. No internet, except the one live test,
which runs only with YIEDL_LIVE_DOWNLOAD=1."""
# pylint: disable=too-many-lines
import base64
import errno
import hashlib
import io
import logging
import os
import random
import re
import subprocess
import sys
import threading
import time
import zipfile
from collections import namedtuple
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from yiedl import settings, tools
from yiedl.v3 import (Datasets, DatasetDownloadError, download_historical_dataset,
                      download_latest_dataset)
from yiedl.v3 import datasets

LATEST = settings.LATEST_DATASET_TYPE
HISTORICAL = settings.HISTORICAL_DATASET_TYPE
MEMBER = "dataset_historical_20261101.parquet"


def make_parquet(seed: int = 1, rows: int = 2000) -> bytes:
    """A small parquet file with several row groups."""
    rng = random.Random(seed)
    table = pa.table({"symbol": [f"S{i % 50}" for i in range(rows)],
                      "feature": [rng.random() for _ in range(rows)],
                      "target": [rng.randint(0, 1) for _ in range(rows)]})
    buffer = io.BytesIO()
    pq.write_table(table, buffer, row_group_size=500)
    return buffer.getvalue()


def make_zip(members=None, seed: int = 2) -> bytes:
    """A small zip like the real one: a stored parquet, plus a compressed file in a folder."""
    if members is None:
        members = [(MEMBER, make_parquet(seed), zipfile.ZIP_STORED),
                   ("notes/readme.txt", b"hello " * 500, zipfile.ZIP_DEFLATED)]
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data, method in members:
            archive.writestr(zipfile.ZipInfo(name, (2026, 11, 1, 0, 0, 0)), data,
                             compress_type=method)
    return buffer.getvalue()


def flip(data: bytes, at: int) -> bytes:
    """``data`` with one byte changed."""
    return data[:at] + bytes([data[at] ^ 0xFF]) + data[at + 1:]


class Store:  # pylint: disable=too-many-instance-attributes
    """What the fake server publishes and how it misbehaves. Every list is used up one item
    per body request (a request other than the one-byte probe)."""

    def __init__(self):
        self.files, self.generations = {}, {}
        self.hash = True  # sends the two x-goog-hash lines
        self.honour_range = True
        self.honour_if_range = False  # Google Cloud Storage ignores If-Range (checked live)
        self.extra_length = 0  # claims this many bytes more than it sends
        self.drops = []  # bytes after which the connection is dropped
        self.stalls = []  # bytes after which the server stops sending for a second
        self.statuses = []  # error statuses answered instead of the file
        self.corrupt = 0  # body answers in which one byte is flipped
        self.shifts = []  # a 206 that starts this many bytes before the one asked for
        self.length_on_206 = True  # whether a 206 says its Content-Length
        self.before_body = None  # called with (store, kind, index) before each body answer
        self.log = []  # (kind, request headers, status) of every file request
        self.unpublished = set()  # types the API answers 400 for, as it does a type it lacks
        self.asked = []  # the type of every request to the API's address
        self.missing = set()  # types whose file answers 404 after the redirect, as storage does

    def publish(self, kind: str, data: bytes) -> None:
        """A new version of ``kind``: new bytes, new ETag, new generation."""
        self.files[kind] = data
        self.generations[kind] = self.generations.get(kind, 1000) + 1

    def etag(self, kind: str) -> str:
        """The ETag, as Google Cloud Storage makes it: the MD5 in hex, quoted."""
        return '"' + hashlib.md5(self.files[kind]).hexdigest() + '"'

    def bodies(self, kind: str):
        """The body requests made for ``kind``, without the probes."""
        return [entry for entry in self.log if entry[0] == kind
                and entry[1].get("Range") != "bytes=0-0"]


class Handler(BaseHTTPRequestHandler):
    """Answers like api.yiedl.ai and the storage behind it."""

    def log_message(self, format, *args):  # pylint: disable=redefined-builtin
        """Silent."""

    def do_GET(self):  # pylint: disable=invalid-name
        """The redirect, or (part of) a file."""
        store = self.server.store
        url = urlsplit(self.path)
        if url.path == "/downloadDataset":
            kind = parse_qs(url.query)["type"][0]
            store.asked.append(kind)
            if kind in store.unpublished:
                body = b'{"error":"No dataset of such type found."}\n'
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(307)
            self.send_header("Location", f"/file/{parse_qs(url.query)['type'][0]}")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        kind = url.path.rsplit("/", 1)[-1]
        if kind in store.missing:
            store.log.append((kind, dict(self.headers), 404))
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        probe = self.headers.get("Range") == "bytes=0-0"
        if not probe:
            if store.before_body:
                store.before_body(store, kind, len(store.bodies(kind)))
            if store.statuses:
                status = store.statuses.pop(0)
                store.log.append((kind, dict(self.headers), status))
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
        status, start, end, body = self._part(store, kind)
        store.log.append((kind, dict(self.headers), status))
        self._headers(store, kind, status, start, end)
        if not probe and store.corrupt and body:
            store.corrupt -= 1
            body = flip(body, len(body) // 2)
        cut = store.drops.pop(0) if store.drops and not probe else None
        stall = store.stalls.pop(0) if store.stalls and not probe else None
        if stall is not None:
            self.wfile.write(body[:stall])
            self.wfile.flush()
            time.sleep(0.5)
            return
        self.wfile.write(body if cut is None else body[:cut])

    def _part(self, store, kind):
        data = store.files[kind]
        total = len(data) + store.extra_length
        asked = re.fullmatch(r"bytes=(\d+)-(\d*)", self.headers.get("Range", ""))
        if_range = self.headers.get("If-Range")
        stale = store.honour_if_range and if_range is not None and if_range != store.etag(kind)
        if asked and store.honour_range and not stale:
            start = int(asked.group(1))
            if start > 0 and store.shifts:
                start -= store.shifts.pop(0)
            end = int(asked.group(2)) if asked.group(2) else total - 1
            return 206, start, end, data[start:end + 1]
        return 200, 0, total - 1, data

    def _headers(self, store, kind, status, start, end):
        data = store.files[kind]
        total = len(data) + store.extra_length
        self.send_response(status)
        self.send_header("Content-Type", "application/octet-stream")
        if status == 200 or store.length_on_206:
            self.send_header("Content-Length", str(end - start + 1))
        if status == 206:
            self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("ETag", store.etag(kind))
        self.send_header("x-goog-generation", str(store.generations[kind]))
        self.send_header("Last-Modified", "Tue, 17 Nov 2026 03:16:32 GMT")
        if store.hash:
            md5 = base64.b64encode(hashlib.md5(data).digest()).decode()
            self.send_header("x-goog-hash", "crc32c=wBOzzA==")
            self.send_header("x-goog-hash", f"md5={md5}")
        self.end_headers()


@pytest.fixture(name="server")
def fixture_server():
    """A running fake server with a small latest and historical dataset."""
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.store = Store()
    httpd.store.publish(LATEST, make_parquet())
    httpd.store.publish(HISTORICAL, make_zip())
    httpd.base_url = f"http://127.0.0.1:{httpd.server_address[1]}/downloadDataset"
    thread = threading.Thread(target=httpd.serve_forever, args=(0.01,), daemon=True)
    thread.start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    """No waiting between retries, small chunks so that a drop lands in the middle."""
    monkeypatch.setattr(datasets, "RETRY_WAITS", (0, 0, 0))
    monkeypatch.setattr(datasets, "CHUNK_SIZE", 1024)
    monkeypatch.setattr(datasets, "READ_TIMEOUT", 5)


def latest(server, place, **options):
    """``download_latest_dataset`` against the fake server, progress off unless asked."""
    options.setdefault("show_progress", False)
    return download_latest_dataset(place, base_url=server.base_url, **options)


def historical(server, place, **options):
    """``download_historical_dataset`` against the fake server, progress off unless asked."""
    options.setdefault("show_progress", False)
    return download_historical_dataset(place, base_url=server.base_url, **options)


def leftovers(place: Path):
    """Names of temporary files or folders left in ``place``."""
    return sorted(p.name for p in place.iterdir()
                  if p.name.endswith((".part", ".part.json", ".tmp", ".unpacking", ".old")))


# --- clean downloads -----------------------------------------------------------------------

def test_latest_clean_download(server, tmp_path):
    """The parquet file arrives whole, readable, with nothing temporary left beside it."""
    path = latest(server, tmp_path)
    assert path == tmp_path / settings.LATEST_DATASET_FILENAME
    assert path.read_bytes() == server.store.files[LATEST]
    assert pq.ParquetFile(path).metadata.num_rows == 2000
    assert not leftovers(tmp_path)
    assert (tmp_path / "latest_dataset.parquet.verified.json").is_file()


def test_historical_clean_download_unpacks(server, tmp_path):
    """The zip is unpacked into its folder, member by member, and then deleted."""
    path = historical(server, tmp_path)
    assert path == tmp_path / "historical_dataset"
    with zipfile.ZipFile(io.BytesIO(server.store.files[HISTORICAL])) as archive:
        for name in archive.namelist():
            assert (path / name).read_bytes() == archive.read(name)
    assert (path / datasets.MARKER).is_file()
    assert not (tmp_path / settings.HISTORICAL_DATASET_FILENAME).exists()
    assert not leftovers(tmp_path)


def test_historical_without_unzip_keeps_the_zip(server, tmp_path):
    """``unzip=False`` returns the zip itself and unpacks nothing."""
    path = historical(server, tmp_path, unzip=False)
    assert path == tmp_path / settings.HISTORICAL_DATASET_FILENAME
    assert path.read_bytes() == server.store.files[HISTORICAL]
    assert not (tmp_path / "historical_dataset").exists()


def test_parquet_is_never_unzipped(server, tmp_path, monkeypatch):
    """Nothing about the latest dataset touches zipfile, and no folder is made."""
    def refuse(*_args, **_kwargs):
        raise AssertionError("zipfile used")
    monkeypatch.setattr(zipfile, "ZipFile", refuse)
    latest(server, tmp_path)
    assert [p.name for p in tmp_path.iterdir() if p.is_dir()] == []


# --- resuming ------------------------------------------------------------------------------

def test_resume_after_a_dropped_connection(server, tmp_path):
    """The second request asks for the rest, pinned to the same version, and the bytes are
    identical to the source."""
    server.store.drops = [3072]
    path = latest(server, tmp_path)
    assert path.read_bytes() == server.store.files[LATEST]
    first, second = server.store.bodies(LATEST)
    assert "Range" not in first[1]
    assert second[1]["Range"] == "bytes=3072-"
    assert second[1]["If-Range"] == server.store.etag(LATEST)
    assert second[2] == 206


def test_resume_across_two_calls(server, tmp_path, monkeypatch):
    """A call that gives up leaves the partial file; the next call continues it."""
    monkeypatch.setattr(datasets, "RETRY_WAITS", ())
    server.store.drops = [3072]
    with pytest.raises(DatasetDownloadError, match="continues from what is already on disk"):
        latest(server, tmp_path)
    assert (tmp_path / "latest_dataset.parquet.part").stat().st_size == 3072
    assert not (tmp_path / "latest_dataset.parquet").exists()
    path = latest(server, tmp_path)
    assert path.read_bytes() == server.store.files[LATEST]
    assert server.store.bodies(LATEST)[-1][1]["Range"] == "bytes=3072-"


def test_stalled_connection_ends_and_resumes(server, tmp_path, monkeypatch):
    """A server that stops sending is given up on after the read timeout, then resumed."""
    monkeypatch.setattr(datasets, "READ_TIMEOUT", 0.2)
    server.store.stalls = [3072]
    path = latest(server, tmp_path)
    assert path.read_bytes() == server.store.files[LATEST]
    assert server.store.bodies(LATEST)[-1][1]["Range"] == "bytes=3072-"


def test_server_error_is_retried(server, tmp_path):
    """A 503 is waited for and asked again."""
    server.store.statuses = [503]
    assert latest(server, tmp_path).read_bytes() == server.store.files[LATEST]


def test_restart_when_range_is_ignored(server, tmp_path):
    """A server that answers 200 to a Range request gets the whole file written from zero."""
    server.store.honour_range = False
    server.store.drops = [3072]
    path = latest(server, tmp_path)
    assert path.read_bytes() == server.store.files[LATEST]
    second = server.store.bodies(LATEST)[1]
    assert second[1]["Range"] == "bytes=3072-" and second[2] == 200


def test_partial_is_thrown_away_when_the_dataset_changed(server, tmp_path, monkeypatch):
    """A partial file of a version the server no longer publishes is not continued."""
    monkeypatch.setattr(datasets, "RETRY_WAITS", ())
    server.store.drops = [3072]
    with pytest.raises(DatasetDownloadError):
        latest(server, tmp_path)
    server.store.publish(LATEST, make_parquet(seed=9))
    path = latest(server, tmp_path)
    assert path.read_bytes() == server.store.files[LATEST]
    assert "Range" not in server.store.bodies(LATEST)[-1][1]


@pytest.mark.parametrize("honour_if_range", [True, False])
def test_version_changes_in_the_middle_of_a_resume(server, tmp_path, honour_if_range):
    """The object changes between the first and the second half: the result is the new
    version, whole and verified, never a mixture. Whether the server answers the If-Range
    with a 200 (as it should) or ignores it and sends a 206 of the new version."""
    old = server.store.files[LATEST]
    new = make_parquet(seed=7)
    server.store.honour_if_range = honour_if_range
    server.store.drops = [3072]

    def publish_new(store, kind, index):
        if kind == LATEST and index == 1:
            store.publish(LATEST, new)
    server.store.before_body = publish_new
    path = latest(server, tmp_path)
    assert path.read_bytes() == new and old != new
    statuses = [entry[2] for entry in server.store.bodies(LATEST)]
    assert statuses == [200, 200 if honour_if_range else 206, 200]
    assert "Range" not in server.store.bodies(LATEST)[-1][1]


# --- checking what arrived -----------------------------------------------------------------

def test_corrupted_byte_in_the_resumed_part_is_caught(server, tmp_path, caplog):
    """A flipped byte in the second half fails the MD5; the file is downloaded again from
    zero, without Range, and only the right bytes are handed back."""
    server.store.drops = [3072]
    server.store.before_body = lambda store, kind, index: setattr(
        store, "corrupt", 1 if index == 1 else store.corrupt)
    with caplog.at_level(logging.WARNING, logger="yiedl"):
        path = latest(server, tmp_path)
    assert path.read_bytes() == server.store.files[LATEST]
    bodies = server.store.bodies(LATEST)
    assert len(bodies) == 3 and "Range" not in bodies[2][1]
    assert "did not match the server's checksum" in caplog.text


def test_corruption_every_time_is_never_handed_back(server, tmp_path):
    """When the bytes are wrong on both tries, the call fails and keeps nothing."""
    server.store.corrupt = 99
    with pytest.raises(DatasetDownloadError, match="checksum, twice"):
        latest(server, tmp_path)
    assert not list(tmp_path.iterdir())


def test_size_mismatch_is_refused(server, tmp_path):
    """A server that says the file is bigger than what it sends never completes it."""
    server.store.extra_length = 10
    with pytest.raises(DatasetDownloadError, match="times in a row"):
        latest(server, tmp_path)
    assert not (tmp_path / "latest_dataset.parquet").exists()


def test_answer_that_ends_short_without_saying_is_not_complete(server, tmp_path):
    """A 206 with no Content-Length whose connection closes cleanly before the end is a failure
    counted like any other, not an endless loop of requests."""
    server.store.extra_length = 10
    server.store.length_on_206 = False

    def give_up(store, _kind, index):
        if index > 10:
            store.statuses = [404]
    server.store.before_body = give_up
    with pytest.raises(DatasetDownloadError, match="before the end of the file"):
        latest(server, tmp_path)


def test_answer_for_another_part_is_refused(server, tmp_path, caplog):
    """A 206 that does not start where it was asked to is not appended."""
    server.store.drops = [3072]
    server.store.shifts = [1]
    with caplog.at_level(logging.WARNING, logger="yiedl"):
        path = latest(server, tmp_path)
    assert path.read_bytes() == server.store.files[LATEST]
    assert "another part of the file" in caplog.text
    assert "did not match" not in caplog.text


def test_part_longer_than_the_file_is_thrown_away(server, tmp_path):
    """A partial file longer than the server's file is not trusted."""
    data = server.store.files[LATEST]
    _download_partially(server, tmp_path)
    (tmp_path / "latest_dataset.parquet.part").write_bytes(data + b"extra")
    assert latest(server, tmp_path).read_bytes() == data
    assert "Range" not in server.store.bodies(LATEST)[-1][1]


def test_part_without_sidecar_is_thrown_away(server, tmp_path):
    """A partial file with no record of which version it is, is not continued."""
    data = server.store.files[LATEST]
    (tmp_path / "latest_dataset.parquet.part").write_bytes(data[:3072])
    assert latest(server, tmp_path).read_bytes() == data
    assert "Range" not in server.store.bodies(LATEST)[-1][1]


def _download_partially(server, place):
    """Leaves a 3072-byte partial file and its sidecar, as a call that gave up does."""
    saved = datasets.RETRY_WAITS
    datasets.RETRY_WAITS = ()
    server.store.drops = [3072]
    try:
        with pytest.raises(DatasetDownloadError):
            latest(server, place)
    finally:
        datasets.RETRY_WAITS = saved


def test_no_checksum_means_no_resume_and_a_full_read(server, tmp_path, caplog):
    """Without the MD5 header nothing is resumed, the content is read in full, and a warning
    says so."""
    server.store.hash = False
    server.store.drops = [3072]
    with caplog.at_level(logging.WARNING, logger="yiedl"):
        path = latest(server, tmp_path)
    assert path.read_bytes() == server.store.files[LATEST]
    assert all("Range" not in entry[1] for entry in server.store.bodies(LATEST))
    assert "no checksum" in caplog.text


def test_no_checksum_and_bad_content_is_refused(server, tmp_path):
    """Without the MD5 header, a file whose content does not read is not handed back."""
    server.store.hash = False
    server.store.publish(LATEST, b"PAR1" + b"x" * 5000 + b"PAR1")
    with pytest.raises(DatasetDownloadError, match="not a readable parquet"):
        latest(server, tmp_path)
    assert not list(tmp_path.iterdir())


def test_no_checksum_zip_member_crc_is_checked_before_keeping(server, tmp_path):
    """Without the MD5 header, every member's CRC is checked (testzip) before the zip is kept."""
    server.store.hash = False
    good = make_zip()
    server.store.publish(HISTORICAL, flip(good, good.index(b"PAR1") + 100))
    with pytest.raises(DatasetDownloadError, match="damaged"):
        historical(server, tmp_path, unzip=False)
    assert not list(tmp_path.iterdir())


# --- already current -----------------------------------------------------------------------

def test_already_current_reads_no_body(server, tmp_path, caplog):
    """A second call only probes, and says the file is already current."""
    latest(server, tmp_path)
    count = len(server.store.bodies(LATEST))
    with caplog.at_level(logging.INFO, logger="yiedl"):
        latest(server, tmp_path)
    assert len(server.store.bodies(LATEST)) == count
    assert "already current" in caplog.text


def test_historical_already_current_reads_no_body(server, tmp_path):
    """Also for the unpacked folder, and for the zip kept with ``unzip=False``."""
    historical(server, tmp_path)
    historical(server, tmp_path)
    other = tmp_path / "zip"
    historical(server, other, unzip=False)
    historical(server, other, unzip=False)
    assert len(server.store.bodies(HISTORICAL)) == 2


def test_force_downloads_again(server, tmp_path):
    """``force=True`` downloads even a current file."""
    latest(server, tmp_path)
    latest(server, tmp_path, force=True)
    assert len(server.store.bodies(LATEST)) == 2


def test_new_version_is_downloaded(server, tmp_path):
    """A file that was current is downloaded again once a new version is published."""
    latest(server, tmp_path)
    server.store.publish(LATEST, make_parquet(seed=5))
    assert latest(server, tmp_path).read_bytes() == server.store.files[LATEST]


def flip_in_place(path: Path, at: int = 100, keep_mtime: bool = False) -> None:
    """Changes one byte of ``path``; with ``keep_mtime``, as bit rot would: same modification
    time."""
    before = path.stat()
    path.write_bytes(flip(path.read_bytes(), at))
    if keep_mtime:
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))


def count_hashing(monkeypatch):
    """Counts the files hashed from now on."""
    hashed = []
    real = datasets._md5  # pylint: disable=protected-access

    def counting(path, show):
        hashed.append(Path(path).name)
        return real(path, show)
    monkeypatch.setattr(datasets, "_md5", counting)
    return hashed


def test_damaged_latest_file_is_caught_by_default(server, tmp_path):
    """A byte flipped in the finished latest file, same size and modification time, is caught
    with default arguments: the file is hashed on every call and downloaded again."""
    path = latest(server, tmp_path)
    flip_in_place(path, keep_mtime=True)
    assert latest(server, tmp_path).read_bytes() == server.store.files[LATEST]
    assert len(server.store.bodies(LATEST)) == 2


def test_historical_file_with_changed_mtime_is_hashed_and_replaced(server, tmp_path,
                                                                    monkeypatch):
    """Above the size where files are always hashed, a file whose modification time changed is
    hashed; damaged, the dataset is downloaded again."""
    monkeypatch.setattr(datasets, "HASH_ALWAYS_BELOW", 0)
    folder = historical(server, tmp_path)
    flip_in_place(folder / MEMBER)
    hashed = count_hashing(monkeypatch)
    historical(server, tmp_path)
    assert MEMBER in hashed
    assert len(server.store.bodies(HISTORICAL)) == 2
    with zipfile.ZipFile(io.BytesIO(server.store.files[HISTORICAL])) as archive:
        assert (folder / MEMBER).read_bytes() == archive.read(MEMBER)


def test_historical_file_touched_but_intact_is_hashed_once(server, tmp_path, monkeypatch):
    """A file whose modification time changed but whose content did not is kept, and its new
    time recorded, so the next call does not hash it again."""
    monkeypatch.setattr(datasets, "HASH_ALWAYS_BELOW", 0)
    folder = historical(server, tmp_path)
    os.utime(folder / MEMBER, ns=(0, 10**18))
    hashed = count_hashing(monkeypatch)
    historical(server, tmp_path)
    assert hashed == [MEMBER]
    historical(server, tmp_path)
    assert hashed == [MEMBER]
    assert len(server.store.bodies(HISTORICAL)) == 1


def test_untouched_historical_file_is_not_hashed(server, tmp_path, monkeypatch):
    """Above the size where files are always hashed, an unpacked file and a kept zip whose
    size and modification time are unchanged are trusted without hashing; bit rot that keeps
    the time is therefore missed by default and caught with ``verify=True``."""
    monkeypatch.setattr(datasets, "HASH_ALWAYS_BELOW", 0)
    folder = historical(server, tmp_path)
    archive = historical(server, tmp_path / "zip", unzip=False)
    flip_in_place(folder / MEMBER, keep_mtime=True)
    hashed = count_hashing(monkeypatch)
    historical(server, tmp_path)
    historical(server, tmp_path / "zip", unzip=False)
    assert not hashed
    assert len(server.store.bodies(HISTORICAL)) == 2
    historical(server, tmp_path, verify=True)
    assert len(server.store.bodies(HISTORICAL)) == 3
    with zipfile.ZipFile(archive) as kept:
        assert (folder / MEMBER).read_bytes() == kept.read(MEMBER)


def test_small_files_are_always_hashed(server, tmp_path, monkeypatch):
    """Under ``HASH_ALWAYS_BELOW``, even an untouched file is hashed on every call."""
    latest(server, tmp_path)
    hashed = count_hashing(monkeypatch)
    latest(server, tmp_path)
    assert hashed == ["latest_dataset.parquet"]


@pytest.mark.parametrize("text", ['[]', '{}', '{"source": 1, "file": 2}', '{"sou',
                                  '{"source": {}, "file": {"size": "1"}}'])
def test_odd_record_is_not_trusted_and_does_not_crash(server, tmp_path, text):
    """A record edited or truncated into another shape is as if there were none: the file is
    hashed, and kept if it matches."""
    path = latest(server, tmp_path)
    (tmp_path / "latest_dataset.parquet.verified.json").write_text(text)
    assert latest(server, tmp_path) == path
    assert len(server.store.bodies(LATEST)) == 1


MARKER_CHANGES = [
    lambda marker: "[]",
    lambda marker: '{"source"',
    lambda marker: marker.replace('"files": {', '"files": {"x": 1, '),
    lambda marker: marker.replace('"files": {', '"files": {"x": [], '),
    lambda marker: marker.replace(
        '"files": {', '"files": {"../x": {"size": 1, "md5": "", "mtime_ns": 1}, '),
    lambda marker: marker.replace('"size": ', '"size": -'),
    lambda marker: marker.replace('"total": ', '"total": 1.5, "x": '),
    lambda marker: marker.replace('"mtime_ns": ', '"mtime_ns": true, "y": '),
]


@pytest.mark.parametrize("change", range(len(MARKER_CHANGES)))
def test_odd_marker_is_not_current_and_is_replaced(server, tmp_path, change):
    """A marker edited or truncated into another shape does not crash: the folder is not
    current, and since the marker is ours, it is replaced."""
    folder = historical(server, tmp_path)
    marker = folder / datasets.MARKER
    marker.write_text(MARKER_CHANGES[change](marker.read_text()))
    assert historical(server, tmp_path) == folder
    assert len(server.store.bodies(HISTORICAL)) == 2
    assert datasets._read_marker(folder) is not None  # pylint: disable=protected-access


def test_final_file_without_record_is_hashed_not_downloaded(server, tmp_path):
    """A crash between the rename and the record: the file is hashed and kept if it matches."""
    path = latest(server, tmp_path)
    (tmp_path / "latest_dataset.parquet.verified.json").unlink()
    latest(server, tmp_path)
    assert len(server.store.bodies(LATEST)) == 1 and path.is_file()


def test_complete_part_after_a_crash_is_hashed_not_downloaded(server, tmp_path):
    """A crash after the last byte but before the rename: the next call only checks it."""
    data = server.store.files[LATEST]
    _download_partially(server, tmp_path)
    with open(tmp_path / "latest_dataset.parquet.part", "ab") as part:
        part.write(data[3072:])
    count = len(server.store.bodies(LATEST))
    assert latest(server, tmp_path).read_bytes() == data
    assert len(server.store.bodies(LATEST)) == count


# --- disk space ----------------------------------------------------------------------------

Usage = namedtuple("Usage", "total used free")


def test_not_enough_disk_space_is_refused_early(server, tmp_path, monkeypatch):
    """Before any body is asked for, a plain message says what is needed and what is free."""
    monkeypatch.setattr("shutil.disk_usage", lambda _path: Usage(10**9, 10**9, 1000))
    with pytest.raises(DatasetDownloadError, match=r"needs .* more and 1\.0 kB is free"):
        latest(server, tmp_path)
    assert server.store.bodies(LATEST) == []


def test_space_to_unpack_counts_before_the_download(server, tmp_path, monkeypatch):
    """With ``unzip``, the room to unpack is asked for up front, not only after the download."""
    size = len(server.store.files[HISTORICAL])
    monkeypatch.setattr("shutil.disk_usage", lambda _path: Usage(10**9, 10**9, size + 10))
    with pytest.raises(DatasetDownloadError, match="Not enough free disk space"):
        historical(server, tmp_path)
    historical(server, tmp_path, unzip=False)


def simulated_disk(monkeypatch, place: Path, capacity: int) -> None:
    """``shutil.disk_usage`` as if ``place`` were on a disk of ``capacity`` bytes."""
    def usage(_path):
        used = sum(p.stat().st_size for p in place.rglob("*") if p.is_file())
        return Usage(capacity, used, capacity - used)
    monkeypatch.setattr("shutil.disk_usage", usage)


def test_monthly_update_without_room_for_both_removes_the_old_folder(server, tmp_path,
                                                                     monkeypatch, capsys):
    """With room for the zip and one folder but not two, last month's folder is removed just
    before unpacking, after the new zip is verified, and the participant is told."""
    folder = historical(server, tmp_path)
    old_size = datasets._tree_size(folder)  # pylint: disable=protected-access
    server.store.publish(HISTORICAL, make_zip(seed=8))
    new_zip = len(server.store.files[HISTORICAL])
    # Room for the download only if last month's folder is counted as freed for the unpacking.
    simulated_disk(monkeypatch, tmp_path, old_size + new_zip + new_zip // 2)
    historical(server, tmp_path, show_progress=True)
    with zipfile.ZipFile(io.BytesIO(server.store.files[HISTORICAL])) as archive:
        assert (folder / MEMBER).read_bytes() == archive.read(MEMBER)
    assert "removing the previous version first" in capsys.readouterr().err
    assert not leftovers(tmp_path)


def test_monthly_update_with_room_keeps_the_old_folder_until_the_end(server, tmp_path,
                                                                     monkeypatch, capsys):
    """With room for everything, the old folder is replaced only once the new one is ready."""
    historical(server, tmp_path)
    server.store.publish(HISTORICAL, make_zip(seed=8))
    simulated_disk(monkeypatch, tmp_path, 10**9)
    historical(server, tmp_path, show_progress=True)
    assert "removing the previous version" not in capsys.readouterr().err


def test_monthly_update_without_room_even_without_the_old_folder_is_refused(server, tmp_path,
                                                                            monkeypatch):
    """When even removing last month's folder would not make room, nothing is downloaded and
    the old folder stays."""
    folder = historical(server, tmp_path)
    before = (folder / MEMBER).read_bytes()
    server.store.publish(HISTORICAL, make_zip(seed=8))
    new_zip = len(server.store.files[HISTORICAL])
    simulated_disk(monkeypatch, tmp_path, 2 * new_zip - 1000)  # the zip and its content
    with pytest.raises(DatasetDownloadError, match="counting the .* of the previous version"):
        historical(server, tmp_path)
    assert (folder / MEMBER).read_bytes() == before
    assert len(server.store.bodies(HISTORICAL)) == 1


# --- disk errors ---------------------------------------------------------------------------

def full_disk_after(monkeypatch, limit: int, modes=("wb", "ab")):
    """Writes in ``modes`` by the module fail with "no space left" once ``limit`` bytes in
    all were written."""
    written = [0]
    real_open = open

    class Full:
        """A file whose writes fail past the limit."""

        def __init__(self, file):
            self.file = file

        def write(self, data):
            """Writes up to the limit, then fails as a full disk does."""
            room = limit - written[0]
            if room < len(data):
                self.file.write(data[:max(room, 0)])
                written[0] = limit
                raise OSError(errno.ENOSPC, "No space left on device")
            written[0] += len(data)
            return self.file.write(data)

        def __getattr__(self, name):
            return getattr(self.file, name)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return self.file.__exit__(*exc)

    def opening(path, *args, **kwargs):
        mode = args[0] if args else kwargs.get("mode", "r")
        file = real_open(path, *args, **kwargs)  # pylint: disable=consider-using-with
        return Full(file) if mode in modes else file
    monkeypatch.setattr(datasets, "open", opening, raising=False)


def test_full_disk_during_the_download_is_plain_and_resumable(server, tmp_path, monkeypatch):
    """A full disk mid-download is a plain error, the partial file stays, and the next call
    continues from it."""
    full_disk_after(monkeypatch, 5000)
    with pytest.raises(DatasetDownloadError, match="The disk is full") as caught:
        latest(server, tmp_path)
    assert caught.value.__context__ is None
    kept = (tmp_path / "latest_dataset.parquet.part").stat().st_size
    assert kept > 0
    monkeypatch.undo()
    assert latest(server, tmp_path).read_bytes() == server.store.files[LATEST]
    assert server.store.bodies(LATEST)[-1][1]["Range"] == f"bytes={kept}-"


def test_full_disk_while_unpacking_is_plain_and_keeps_the_zip(server, tmp_path, monkeypatch):
    """A full disk while unpacking is a plain error, leaves no half folder, keeps the verified
    zip, and the next call unpacks without downloading."""
    full_disk_after(monkeypatch, 5000, modes=("xb",))
    with pytest.raises(DatasetDownloadError, match="The disk is full"):
        historical(server, tmp_path)
    assert not (tmp_path / "historical_dataset").exists() and not leftovers(tmp_path)
    assert (tmp_path / settings.HISTORICAL_DATASET_FILENAME).is_file()
    monkeypatch.undo()
    historical(server, tmp_path)
    assert len(server.store.bodies(HISTORICAL)) == 1


def test_file_open_elsewhere_is_plain_and_resumable(server, tmp_path, monkeypatch):
    """A target that cannot be replaced (Windows: open in another program) is a plain error;
    the verified download stays and the next call only checks it."""
    latest(server, tmp_path)
    server.store.publish(LATEST, make_parquet(seed=4))
    real_replace = os.replace

    def locked(source, destination):
        if Path(destination).name == "latest_dataset.parquet":
            raise PermissionError(13, "The process cannot access the file")
        return real_replace(source, destination)
    monkeypatch.setattr(datasets.os, "replace", locked)
    with pytest.raises(DatasetDownloadError, match="close any program"):
        latest(server, tmp_path)
    monkeypatch.undo()
    assert latest(server, tmp_path).read_bytes() == server.store.files[LATEST]
    assert len(server.store.bodies(LATEST)) == 2


# --- unpacking -----------------------------------------------------------------------------

def _link_zip() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        info = zipfile.ZipInfo("link")
        info.external_attr = 0o120777 << 16
        archive.writestr(info, "/etc/passwd")
    return buffer.getvalue()


@pytest.mark.parametrize("name", ["../evil.txt", "/abs.txt", "a/../../evil.txt",
                                  "a\\..\\evil.txt", "C:evil.txt", "link"])
def test_zip_slip_members_are_refused(server, tmp_path, name):
    """A member that would land outside the folder, or a link, stops the unpacking before
    anything is written."""
    data = _link_zip() if name == "link" else make_zip(
        [("good.txt", b"ok", zipfile.ZIP_STORED), (name, b"evil", zipfile.ZIP_STORED)])
    server.store.publish(HISTORICAL, data)
    place = tmp_path / "data"
    with pytest.raises(DatasetDownloadError, match="outside its folder"):
        historical(server, place)
    assert not (place / "historical_dataset").exists()
    assert not leftovers(place)
    assert sorted(p.name for p in tmp_path.rglob("*evil*")) == []


@pytest.mark.parametrize("method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
def test_damaged_member_fails_the_unpacking_cleanly(server, tmp_path, method):
    """A zip that matches its MD5 but whose member is damaged (a bit flipped inside) leaves no
    folder that looks complete."""
    good = make_zip([(MEMBER, make_parquet(3), method)])
    server.store.publish(HISTORICAL, flip(good, len(good) // 3))
    with pytest.raises(DatasetDownloadError, match="damaged"):
        historical(server, tmp_path)
    assert not (tmp_path / "historical_dataset").exists()
    assert not leftovers(tmp_path)


def test_truncated_member_fails_the_unpacking_cleanly(server, tmp_path):
    """A member whose recorded size is larger than its data stops the unpacking."""
    good = make_zip([(MEMBER, make_parquet(3), zipfile.ZIP_STORED)])
    with zipfile.ZipFile(io.BytesIO(good)) as archive:
        info = archive.getinfo(MEMBER)
    start = good.rindex(b"PK\x01\x02")  # the central directory's entry for the member
    sizes = info.compress_size.to_bytes(4, "little") + info.file_size.to_bytes(4, "little")
    bigger = (info.compress_size + 50).to_bytes(4, "little") + \
        (info.file_size + 50).to_bytes(4, "little")
    assert good[start + 20:start + 28] == sizes
    server.store.publish(HISTORICAL, good[:start + 20] + bigger + good[start + 28:])
    with pytest.raises(DatasetDownloadError, match="damaged"):
        historical(server, tmp_path)
    assert not (tmp_path / "historical_dataset").exists()


def test_interrupted_unpacking_is_not_taken_as_complete(server, tmp_path, monkeypatch):
    """Ctrl-C half way through unpacking leaves no folder; the next call unpacks again from
    the zip it kept, without downloading it again."""
    real_read = zipfile.ZipExtFile.read
    calls = []

    def interrupted(self, *args):
        calls.append(1)
        if len(calls) == 2:
            raise KeyboardInterrupt
        return real_read(self, *args)
    monkeypatch.setattr(zipfile.ZipExtFile, "read", interrupted)
    with pytest.raises(KeyboardInterrupt):
        historical(server, tmp_path)
    assert not (tmp_path / "historical_dataset").exists()
    assert not leftovers(tmp_path)
    monkeypatch.setattr(zipfile.ZipExtFile, "read", real_read)
    folder = historical(server, tmp_path)
    assert (folder / datasets.MARKER).is_file()
    assert len(server.store.bodies(HISTORICAL)) == 1


def test_folder_without_marker_is_neither_complete_nor_replaced(server, tmp_path):
    """A folder of the same name without the marker (the weekly download's, or the
    participant's own) is not taken as the dataset and not deleted: the call refuses before
    downloading anything."""
    folder = tmp_path / "historical_dataset"
    folder.mkdir()
    (folder / MEMBER).write_bytes(b"mine")
    with pytest.raises(DatasetDownloadError, match="did not make"):
        historical(server, tmp_path)
    assert (folder / MEMBER).read_bytes() == b"mine"
    assert not server.store.bodies(HISTORICAL)


def test_new_version_replaces_the_unpacked_folder(server, tmp_path):
    """A folder this function made is replaced whole when a new version is published."""
    folder = historical(server, tmp_path)
    server.store.publish(HISTORICAL, make_zip(seed=8))
    assert historical(server, tmp_path) == folder
    with zipfile.ZipFile(io.BytesIO(server.store.files[HISTORICAL])) as archive:
        assert (folder / MEMBER).read_bytes() == archive.read(MEMBER)
    assert not leftovers(tmp_path)


# --- what is said --------------------------------------------------------------------------

def test_no_address_in_errors_or_log_records(server, tmp_path, monkeypatch, caplog):
    """Neither an error message nor a log record of the SDK names an address, and nothing is
    chained to the error. (urllib3's own debug records do name the host: they are not the
    SDK's and are not checked here.)"""
    monkeypatch.setattr(datasets, "RETRY_WAITS", (0,))
    server.store.drops = [3072, 0]
    errors = []
    with caplog.at_level(logging.DEBUG, logger="yiedl"):
        with pytest.raises(DatasetDownloadError) as dropped:
            latest(server, tmp_path)
        errors.append(dropped.value)
        closed = server.base_url.replace(str(server.server_address[1]), "9")  # nothing there
        with pytest.raises(DatasetDownloadError) as refused:
            download_latest_dataset(tmp_path, base_url=closed, show_progress=False)
        errors.append(refused.value)
        server.store.statuses = [404]
        with pytest.raises(DatasetDownloadError) as missing:
            latest(server, tmp_path, force=True)
        errors.append(missing.value)
    texts = [str(error) for error in errors]
    texts += [record.getMessage() for record in caplog.records
              if record.name.startswith("yiedl")]
    assert texts
    for text in texts:
        assert "127.0.0.1" not in text and "http" not in text and "/file/" not in text, text
    for error in errors:
        assert error.__cause__ is None and error.__context__ is None


def test_progress_off_prints_nothing(server, tmp_path, capsys):
    """With ``show_progress=False``, a download that resumed and an unpacking print nothing."""
    server.store.drops = [3072]
    latest(server, tmp_path)
    historical(server, tmp_path)
    assert capsys.readouterr() == ("", "")


def test_progress_on_says_what_happened(server, tmp_path, capsys):
    """With progress on, one plain line for each thing that happened goes to stderr."""
    server.store.drops = [3072]
    latest(server, tmp_path, show_progress=True)
    latest(server, tmp_path, show_progress=True)
    historical(server, tmp_path, show_progress=True)
    historical(server, tmp_path, show_progress=True)
    err = capsys.readouterr().err
    for line in ["Downloading the latest dataset", "interrupted (the connection was cut)",
                 "The latest dataset is downloaded and verified",
                 "The latest dataset is already current (published Tue, 17 Nov 2026",
                 "Unpacking the historical dataset", "unpacked and checked",
                 "The historical dataset is already current"]:
        assert line in err, line


def test_progress_on_says_resuming_and_mismatch(server, tmp_path, capsys, monkeypatch):
    """Resuming in a new call, and a checksum mismatch, are said too."""
    monkeypatch.setattr(datasets, "RETRY_WAITS", ())
    server.store.drops = [3072]
    with pytest.raises(DatasetDownloadError):
        latest(server, tmp_path, show_progress=True)
    server.store.corrupt = 1
    latest(server, tmp_path, show_progress=True)
    err = capsys.readouterr().err
    assert "Resuming the download from 3.1 kB of" in err
    assert "did not match the server's checksum" in err


BARE_SCRIPT = """
import os, sys
from pathlib import Path
from yiedl.v3 import download_latest_dataset

def flip_byte(path):
    before = path.stat()
    data = bytearray(path.read_bytes())
    data[100] ^= 0xFF
    path.write_bytes(data)
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))

base, place = sys.argv[1], sys.argv[2]
path = download_latest_dataset(place, show_progress=False, base_url=base)
flip_byte(path)
download_latest_dataset(place, show_progress=False, base_url=base)
print("MARK", file=sys.stderr, flush=True)
flip_byte(path)
download_latest_dataset(place, base_url=base)
"""


def test_bare_interpreter_prints_only_what_progress_allows(server, tmp_path):
    """In a plain Python with no logging set up (most participants): with progress off,
    nothing is printed, warnings included; with it on, each line is printed once."""
    root = Path(__file__).resolve().parents[2]
    run = subprocess.run([sys.executable, "-c", BARE_SCRIPT, server.base_url, str(tmp_path)],
                         capture_output=True, text=True, timeout=120, check=True,
                         env={**os.environ, "PYTHONPATH": str(root)})
    quiet, _, loud = run.stderr.partition("MARK\n")
    assert run.stdout == "" and quiet == ""
    assert loud.count("no longer matches its checksum") == 1
    assert loud.count("downloaded and verified") == 1


def test_one_progress_bar_per_download_across_retries(server, tmp_path, monkeypatch):
    """Retries continue the same bar rather than stacking new ones."""
    labels = []
    real_bar = datasets._bar  # pylint: disable=protected-access

    def counting(total, label, show, initial=0):
        labels.append(label)
        return real_bar(total, label, show, initial)
    monkeypatch.setattr(datasets, "_bar", counting)
    server.store.drops = [3072, 2048]
    latest(server, tmp_path)
    assert labels.count("Download") == 1


def test_progress_on_shows_a_bar(server, tmp_path, capsys):
    """With progress on, the bar goes to stderr."""
    latest(server, tmp_path, show_progress=True)
    assert "Download" in capsys.readouterr().err


# --- every dataset through Datasets --------------------------------------------------------

ZIPS = [  # (the dataset, the API type it is asked for by, what it unpacks into)
    (Datasets.HISTORICAL, HISTORICAL, "historical_dataset"),
    (Datasets.WEEKLY, settings.WEEKLY_DATASET_TYPE, "weekly_dataset"),
    (Datasets.DAILY, settings.DAILY_DATASET_TYPE, "daily_dataset"),
    (Datasets.ROLLING_WEEKLY, settings.ROLLING_WEEKLY_DATASET_TYPE, "rolling_weekly_dataset"),
    (Datasets.ROLLING_DAILY, settings.ROLLING_DAILY_DATASET_TYPE, "rolling_daily_dataset"),
]


def dataset_zip(csv: bool) -> bytes:
    """A zip laid out as the dataset builds make them: the two files under ``dataset/`` (CSV
    compressed, or parquet stored) and ``run_date.txt``. The newest date is a Wednesday."""
    if csv:
        files = [("dataset/train_dataset.csv", b"date,symbol,f1,target\n2026-11-18,BTC,0.5,1\n",
                  zipfile.ZIP_DEFLATED),
                 ("dataset/validation_dataset.csv", b"date,symbol,f1\n2026-11-25,BTC,0.5\n",
                  zipfile.ZIP_DEFLATED)]
    else:
        files = [("dataset/train_dataset.parquet", make_parquet(5), zipfile.ZIP_STORED),
                 ("dataset/validation_dataset.parquet", make_parquet(6), zipfile.ZIP_STORED)]
    return make_zip(files + [("run_date.txt", b"2026-11-26\n", zipfile.ZIP_STORED)])


def test_the_latest_download_is_the_latest_parquet(server, tmp_path):
    """Asked for as ``latest``, written to ``latest_dataset.parquet`` as before."""
    path = Datasets.LATEST.download(tmp_path, base_url=server.base_url,
                                               show_progress=False)
    assert path == tmp_path / "latest_dataset.parquet"
    assert path.read_bytes() == server.store.files[LATEST]
    assert server.store.asked == [LATEST, LATEST]  # the probe and the download


@pytest.mark.parametrize("dataset, kind, folder", ZIPS, ids=lambda item: getattr(item, "name", ""))
def test_each_zip_is_asked_by_its_type_and_unpacked_under_its_file(  # pylint: disable=too-many-positional-arguments
        server, tmp_path, monkeypatch, dataset, kind, folder):
    """Asked for by the API's type, saved under the dataset's file, unpacked member by member;
    the old weekly download's check that the data ends on the latest Sunday is not applied."""
    def refuse(*_):
        raise AssertionError("the latest-Sunday check was called")
    monkeypatch.setattr(tools, "verify_weekly_dataset_is_latest", refuse)
    monkeypatch.setattr(tools, "verify_daily_dataset_is_latest", refuse)
    server.store.publish(kind, dataset_zip(csv=kind in ("weekly", "rolling_weekly")))
    server.store.asked.clear()
    path = dataset.download(tmp_path, base_url=server.base_url, show_progress=False)
    assert path == tmp_path / folder and dataset.file == folder + ".zip"
    assert server.store.asked == [kind, kind]
    with zipfile.ZipFile(io.BytesIO(server.store.files[kind])) as archive:
        for name in archive.namelist():
            assert (path / name).read_bytes() == archive.read(name)
    assert not leftovers(tmp_path)
    assert not [p for p in tmp_path.rglob("*") if "v2" in p.name]
    assert dataset.download(tmp_path, base_url=server.base_url, show_progress=False) == path
    assert len(server.store.bodies(kind)) == 1  # the second call found it current
    zipped = dataset.download(tmp_path, base_url=server.base_url, show_progress=False,
                              unzip=False)
    assert zipped == tmp_path / dataset.file


@pytest.mark.parametrize("dataset, kind, _folder", ZIPS[3:],
                         ids=lambda item: getattr(item, "name", ""))
def test_a_dataset_not_offered_is_said_plainly(server, tmp_path, dataset, kind, _folder, caplog):
    """The API's 400 (what it answered for the rolling types on 27 Nov 2026): one request, no
    retry, nothing written, no address in the message; a folder already unpacked is kept."""
    server.store.publish(kind, dataset_zip(csv=True))
    folder = dataset.download(tmp_path, base_url=server.base_url, show_progress=False)
    before = sorted(p.relative_to(tmp_path) for p in tmp_path.rglob("*"))
    server.store.unpublished.add(kind)
    server.store.asked.clear()
    with caplog.at_level(logging.DEBUG, logger="yiedl"), \
            pytest.raises(DatasetDownloadError) as caught:
        dataset.download(tmp_path, base_url=server.base_url, show_progress=False)
    message = str(caught.value)
    assert message.startswith(f"The {dataset.name.replace('_', ' ')} dataset is not published")
    assert "127.0.0.1" not in message and "http" not in message and "v2" not in message
    assert caught.value.__cause__ is None and caught.value.__context__ is None
    assert server.store.asked == [kind]
    assert sorted(p.relative_to(tmp_path) for p in tmp_path.rglob("*")) == before
    assert (folder / datasets.MARKER).is_file()
    assert "127.0.0.1" not in caplog.text


@pytest.mark.parametrize("dataset, kind, _folder", ZIPS[3:],
                         ids=lambda item: getattr(item, "name", ""))
def test_a_file_not_there_after_the_redirect_is_said_plainly(server, tmp_path, dataset, kind,
                                                             _folder):
    """The API redirects to the file, and storage answers 404 (both rolling files, 27 Nov 2026):
    said as for the API's 400, after one request each, with nothing written and no address."""
    server.store.publish(kind, dataset_zip(csv=True))
    server.store.missing.add(kind)
    with pytest.raises(DatasetDownloadError) as caught:
        dataset.download(tmp_path, base_url=server.base_url, show_progress=False)
    message = str(caught.value)
    assert message.startswith(f"The {dataset.name.replace('_', ' ')} dataset is not published")
    assert "answered 404" in message
    assert "127.0.0.1" not in message and "http" not in message and "/file/" not in message
    assert caught.value.__cause__ is None and caught.value.__context__ is None
    assert server.store.asked == [kind] and len(server.store.log) == 1
    assert not list(tmp_path.iterdir())


def test_the_latest_dataset_not_published_is_said_too(server, tmp_path):
    """The same answer for any type names that dataset."""
    server.store.unpublished.add(LATEST)
    with pytest.raises(DatasetDownloadError, match="^The latest dataset is not published yet"):
        latest(server, tmp_path)
    assert not list(tmp_path.iterdir())


# --- the real server -----------------------------------------------------------------------

@pytest.mark.skipif(os.environ.get("YIEDL_LIVE_DOWNLOAD") != "1",
                    reason="downloads over 100 MB from the real server: set YIEDL_LIVE_DOWNLOAD=1")
def test_live_latest_dataset(tmp_path, caplog, monkeypatch):
    """The real latest dataset: its size is the server's, it reads, and a second call finds
    it already current."""
    monkeypatch.setattr(datasets, "CHUNK_SIZE", 1 << 20)
    started = time.monotonic()
    path = download_latest_dataset(tmp_path, show_progress=False)
    took = time.monotonic() - started
    remote = datasets._probe(  # pylint: disable=protected-access
        datasets._address(None, LATEST),  # pylint: disable=protected-access
        False, "latest dataset")
    assert path.stat().st_size == remote.total
    schema = pq.read_schema(path)
    print(f"\nlatest: {remote.total} bytes in {took:.1f} s, {len(schema.names)} columns, "
          f"first {schema.names[:8]}, last {schema.names[-3:]}")
    with caplog.at_level(logging.INFO, logger="yiedl"):
        download_latest_dataset(tmp_path, show_progress=False)
    assert "already current" in caplog.text
