"""Shared paths, persistent state, atomic publishing and storage limits."""

from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
from urllib.parse import urlsplit
import shutil
import sqlite3
import subprocess
import threading
from pathlib import Path
from typing import Any, Iterator

import yaml

ROOT = Path(
    os.environ.get("VULNX_DATASET_ROOT", Path(__file__).resolve().parents[2])
).resolve()
DATA = ROOT / "datasets"
META = DATA / "metadata"
STAGE = DATA / "quarantine"
MAN = DATA / "manifests"
BLOCK = 1024 * 1024
_log_lock = threading.Lock()


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def setup() -> None:
    for name in (
        "raw",
        "processed",
        "normalized",
        "manifests",
        "checksums",
        "metadata",
        "quarantine",
        "synthetic",
        "splits",
    ):
        (DATA / name).mkdir(exist_ok=True, parents=True)
    for name in (
        "nist",
        "juliet",
        "devign",
        "codexglue",
        "owasp",
        "svcomp",
        "cwe",
        "nvd",
    ):
        (DATA / "raw" / name).mkdir(exist_ok=True)
    (ROOT / "logs").mkdir(exist_ok=True)


@contextlib.contextmanager
def writer() -> Iterator[None]:
    setup()
    with (META / ".pipeline.lock").open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def db() -> sqlite3.Connection:
    c = sqlite3.connect(META / "acquisition.sqlite", timeout=90)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.execute(
        "CREATE TABLE IF NOT EXISTS asset (key TEXT PRIMARY KEY, data TEXT NOT NULL)"
    )
    c.execute(
        "CREATE TABLE IF NOT EXISTS event (seq INTEGER PRIMARY KEY, data TEXT NOT NULL)"
    )
    return c


def save(key: str, entry: dict) -> None:
    line = json.dumps(dict(entry, key=key, event_time=now()))
    with contextlib.closing(db()) as c, c:
        c.execute("INSERT OR REPLACE INTO asset VALUES (?,?)", (key, json.dumps(entry)))
        c.execute("INSERT INTO event(data) VALUES (?)", (line,))


def state() -> dict:
    with contextlib.closing(db()) as c:
        return {k: json.loads(v) for k, v in c.execute("SELECT key,data FROM asset")}


def config() -> list[dict]:
    catalog = yaml.safe_load((ROOT / "config/datasets.yaml").read_text())["datasets"]
    seen = set()
    for dataset in catalog:
        if (
            not all(
                re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", dataset[k])
                for k in ("id", "family")
            )
            or dataset["id"] in seen
        ):
            raise ValueError("invalid or duplicate dataset identifier")
        seen.add(dataset["id"])
        names = set()
        for asset in dataset["assets"]:
            name = asset["name"]
            if (
                not re.fullmatch(r"[A-Za-z0-9_. -]+", name)
                or name in (".", "..")
                or name in names
            ):
                raise ValueError(f"unsafe or duplicate asset name {name!r}")
            names.add(name)
            u = urlsplit(asset["url"])
            if u.scheme != "https" and not (
                u.scheme == "http" and u.hostname in {"localhost", "127.0.0.1", "::1"}
            ):
                raise ValueError("expected an HTTPS asset URL")
    return catalog


def tasks(datasets: list[dict]) -> Iterator[tuple[str, dict, dict]]:
    for d in datasets:
        for a in d.get("assets", []):
            yield d["id"] + "/" + a["name"], d, a


def atomic(path: Path, text: str) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text)
    tmp.replace(path)


def log(event: str, key: str, **details: Any) -> None:
    line = json.dumps(dict(time=now(), event=event, key=key, **details))
    with _log_lock:
        with (ROOT / "logs/acquisition.jsonl").open("a") as f:
            print(line, file=f)
        print(line, flush=True)


def digest(path: Path, algorithm: str = "sha256") -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, algorithm).hexdigest()


class CapacityError(Exception):
    """Work may be retried with more disk space."""


class Budget:
    def __init__(self, limit: int, reserve: int):
        self.limit = limit
        self.reserve = reserve
        self.used = (
            int(subprocess.check_output(["du", "-sk", str(DATA)]).split()[0]) * 1024
        )
        self.lock = threading.Lock()

    def check(self, n: int, charge: bool = False) -> None:
        with self.lock:
            if (
                self.used + n > self.limit
                or shutil.disk_usage(DATA).free - n < self.reserve
            ):
                raise CapacityError(
                    f"need {n:,} bytes; dataset charge {self.used:,}, limit {self.limit:,}, SSD reserve {self.reserve:,}"
                )
            if charge:
                self.used += n

    def refund(self, n: int) -> None:
        with self.lock:
            self.used -= n


def load_pins() -> dict:
    path = ROOT / "config/content-lock.json"
    return json.loads(path.read_text()) if path.exists() else {}
