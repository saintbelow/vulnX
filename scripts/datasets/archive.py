"""Extract untrusted members into an inert SQLite store. Names never reach OS path APIs."""

from __future__ import annotations

import bz2
import contextlib
import gzip
import hashlib
import lzma
import re
import sqlite3
import stat
import tarfile
import zipfile
import zlib
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import BinaryIO, Iterator

from common import BLOCK, Budget, CapacityError

MAX_MEMBERS = 2_000_000
MAX_DIRECTORY = 256 * BLOCK


class TarHeaders(tarfile.TarInfo):
    @classmethod
    def frombuf(cls, buf, encoding, errors):
        info = super().frombuf(buf, encoding, errors)
        if (
            info.type
            in (
                tarfile.XHDTYPE,
                tarfile.XGLTYPE,
                tarfile.GNUTYPE_LONGNAME,
                tarfile.GNUTYPE_LONGLINK,
            )
            and info.size > 8 * BLOCK
        ):
            raise ValueError("oversized TAR metadata record")
        return info


class TarStream:
    def __init__(self, source: BinaryIO, limit: int):
        self.source = source
        self.remaining = limit

    def read(self, n: int) -> bytes:
        data = self.source.read(min(n, self.remaining + 1))
        self.remaining -= len(data)
        if self.remaining < 0:
            raise CapacityError("TAR stream exceeds expansion budget")
        return data


def checked_name(name: str) -> str:
    name = name.replace("\\", "/")
    path = PurePosixPath(name)
    if (
        "\0" in name
        or path.is_absolute()
        or PureWindowsPath(name).drive
        or ".." in path.parts
        or len(name.encode()) > 8192
    ):
        raise ValueError(f"unsafe archive member {name[:100]!r}")
    return str(path)


class MemberStore:
    """Deduplicate 1 MiB blocks; retain original byte content, names, and whole-file hashes."""

    def __init__(self, conn: sqlite3.Connection, budget: Budget, path: Path):
        self.c = conn
        self.budget = budget
        self.path = path
        self.total = self.count = self.skipped = self.charged = 0
        self.c.executescript("""
            PRAGMA journal_mode=OFF;
            PRAGMA synchronous=OFF;
            PRAGMA cache_size=-8192;
            CREATE TABLE member(path TEXT PRIMARY KEY, size INTEGER, sha256 TEXT, chunks BLOB) WITHOUT ROWID;
            CREATE TABLE chunk(hash BLOB PRIMARY KEY, data BLOB NOT NULL) WITHOUT ROWID;
            CREATE TABLE omitted(path TEXT, kind TEXT);
        """)

    def account(self) -> None:
        current = self.path.stat().st_size
        if current > self.charged:
            self.budget.check(current - self.charged, charge=True)
            self.charged = current

    def add(self, name: str, stream: BinaryIO, expected: int | None) -> str:
        name = checked_name(name)
        if name == "." or (expected is not None and expected < 0):
            raise ValueError("invalid file entry")
        if (
            self.count >= MAX_MEMBERS
            or self.total + (expected or 0) > self.budget.limit
        ):
            raise CapacityError(
                "expanded archive exceeds the configured byte or member limit"
            )
        h = hashlib.sha256()
        parts = bytearray()
        n = 0
        for part in iter(lambda: stream.read(BLOCK), b""):
            n += len(part)
            if (
                self.total + n > self.budget.limit
                or expected is not None
                and n > expected
            ):
                raise CapacityError("member exceeds declared size or expansion budget")
            h.update(part)
            block = hashlib.sha256(part).digest()
            parts.extend(block)
            if not self.c.execute(
                "SELECT 1 FROM chunk WHERE hash=?", (block,)
            ).fetchone():
                self.budget.check(len(part) + 8192)
                self.c.execute(
                    "INSERT INTO chunk VALUES (?,?)", (block, zlib.compress(part, 1))
                )
            if n % (16 * BLOCK) < BLOCK:
                self.account()
        if expected is not None and n != expected:
            raise ValueError(f"short archive member {name!r}")
        checksum = h.hexdigest()
        row = self.c.execute(
            "SELECT sha256 FROM member WHERE path=?", (name,)
        ).fetchone()
        if row:
            if row[0] != checksum:
                raise ValueError(f"ambiguous duplicate member {name!r}")
            return checksum
        self.c.execute(
            "INSERT INTO member VALUES (?,?,?,?)", (name, n, checksum, bytes(parts))
        )
        self.count += 1
        self.total += n
        if self.count % 1024 == 0:
            self.c.commit()
            self.account()
        return checksum

    def omit(self, name: str, kind: str) -> None:
        self.c.execute("INSERT INTO omitted VALUES (?,?)", (checked_name(name), kind))
        self.skipped += 1


def members(conn: sqlite3.Connection, path: str) -> Iterator[bytes]:
    row = conn.execute("SELECT chunks FROM member WHERE path=?", (path,)).fetchone()
    if row is None:
        raise KeyError(path)
    chunks = row[0]
    for offset in range(0, len(chunks), 32):
        (data,) = conn.execute(
            "SELECT data FROM chunk WHERE hash=?", (chunks[offset : offset + 32],)
        ).fetchone()
        yield zlib.decompress(data)


def read_member(c: sqlite3.Connection, name: str, limit: int) -> bytes:
    row = c.execute("SELECT size FROM member WHERE path=?", (name,)).fetchone()
    if row is None or row[0] > limit:
        raise ValueError("missing member or member exceeds reader limit")
    return b"".join(members(c, name))


def extract(path: Path, out: Path, spec: dict, budget: Budget) -> dict:
    """Build a fresh unpublished database. Caller removes it if any member fails."""
    with contextlib.closing(sqlite3.connect(out)) as conn:
        store = MemberStore(conn, budget, out)
        if path.name.lower().endswith(".zip"):
            with path.open("rb") as f:
                end = zipfile._EndRecData(
                    f
                )  # inspect ZIP64 counts before allocating ZipInfo objects
                if not end or end[4] > MAX_MEMBERS or end[5] > MAX_DIRECTORY:
                    raise ValueError("invalid or oversized ZIP directory")
            with zipfile.ZipFile(path) as z:
                if sum(m.file_size for m in z.infolist()) > budget.limit:
                    raise CapacityError(
                        "expanded ZIP exceeds configured dataset budget"
                    )
                for m in z.infolist():
                    name = checked_name(m.orig_filename)
                    mode = stat.S_IFMT(m.external_attr >> 16)
                    if m.is_dir():
                        continue
                    if mode not in (0, stat.S_IFREG):
                        store.omit(name, "link or special file")
                        # Drain to exercise the ZIP member CRC, including inert link text.
                        with z.open(m) as src:
                            while src.read(BLOCK):
                                pass
                        continue
                    with z.open(m) as src:
                        store.add(name, src, m.file_size)
        elif re.search(r"\.(tar(\.(gz|xz|bz2))?|tgz)$", path.name):
            opener = (
                gzip.open
                if path.name.endswith((".gz", ".tgz"))
                else lzma.open
                if path.suffix == ".xz"
                else bz2.open
                if path.suffix == ".bz2"
                else open
            )
            with opener(path, "rb") as decoded:
                stream = TarStream(decoded, budget.limit)
                with tarfile.open(
                    fileobj=stream, mode="r|", bufsize=BLOCK, tarinfo=TarHeaders
                ) as tar:
                    for i, m in enumerate(tar):
                        if i >= MAX_MEMBERS:
                            raise ValueError("too many tar members")
                        name = checked_name(m.name)
                        if m.isdir():
                            continue
                        if not m.isfile() or m.issparse():
                            store.omit(name, "link, sparse or special file")
                            continue
                        with tar.extractfile(m) as src:
                            store.add(name, src, m.size)
                        tar.members.clear()
                while stream.read(BLOCK):
                    pass
        else:
            with gzip.open(path, "rb") as src:
                h = store.add(path.stem, src, spec.get("payload_size"))
                if spec.get("payload_sha256") and h != spec["payload_sha256"]:
                    raise ValueError("expanded payload SHA-256 differs from publisher")
        conn.commit()
        store.account()
        return dict(
            extracted_bytes=store.total,
            file_count=store.count,
            omitted_special=store.skipped,
            storage_bytes=out.stat().st_size,
        )
