"""Rehash immutable acquisitions and safely extract archives into read-only member stores."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import sqlite3
import threading

import ijson
import pyarrow.parquet as pq
from archive import extract, members
from common import (
    DATA,
    ROOT,
    STAGE,
    Budget,
    CapacityError,
    config,
    digest,
    load_pins,
    log,
    save,
    state,
    tasks,
    writer,
)
from index import publish

_lock = threading.Lock()
_archive_locks: dict[str, threading.Lock] = {}


def validate_one(key: str, a: dict, r: dict, budget: Budget, pin: str | None) -> dict:
    with _lock:
        archive_lock = _archive_locks.setdefault(r["sha256"], threading.Lock())
    with archive_lock:
        return validate_asset(key, a, r, budget, pin)


def validate_asset(key: str, a: dict, r: dict, budget: Budget, pin: str | None) -> dict:
    path = ROOT / r["local_path"]
    if (
        digest(path) != r["sha256"]
        or pin
        and pin != r["sha256"]
        or a.get("sha256", r["sha256"]) != r["sha256"]
    ):
        raise ValueError("archive SHA-256 mismatch")
    if a.get("md5") and digest(path, "md5") != a["md5"]:
        raise ValueError("publisher MD5 mismatch")
    folder = DATA / "processed" / "members"
    folder.mkdir(parents=True, exist_ok=True)
    final = folder / (r["sha256"] + ".sqlite")
    archive = path.name.endswith((".zip", ".gz", ".xz", ".tar", ".bz2", ".tgz"))
    result = dict(
        r,
        validation="verified",
        validation_error=None,
        checksum_status="sha256_verified",
    )
    if not archive:
        if path.suffix == ".parquet":
            n = sum(
                b.num_rows for b in pq.ParquetFile(path).iter_batches(batch_size=128)
            )
            result["source_rows"] = n
        elif path.suffix == ".json":
            with path.open("rb") as f:
                for _ in ijson.parse(f):
                    pass
        result.update(extracted_bytes=0, file_count=1)
        return result
    if final.exists():
        with contextlib.closing(
            sqlite3.connect(f"file:{final}?mode=ro", uri=True)
        ) as c:
            meta = dict(c.execute("SELECT key,value FROM metadata"))
            if (
                meta["archive_sha256"] != r["sha256"]
                or c.execute("PRAGMA quick_check").fetchone()[0] != "ok"
            ):
                raise ValueError("derived member database failed integrity check")
            stats = json.loads(meta["stats"])
    else:
        scratch = STAGE / (r["sha256"] + ".extracting")
        scratch.unlink(missing_ok=True)
        try:
            stats = extract(path, scratch, a, budget)
            with contextlib.closing(sqlite3.connect(scratch)) as c, c:
                c.execute("CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT)")
                c.executemany(
                    "INSERT INTO metadata VALUES (?,?)",
                    [("archive_sha256", r["sha256"]), ("stats", json.dumps(stats))],
                )
            scratch.chmod(0o400)
            scratch.replace(final)
        finally:
            scratch.unlink(missing_ok=True)
    if a.get("publisher_uncompressed_sha256"):
        # NVD hashes the concatenation of its numbered JSON chunks.
        payload = hashlib.sha256()
        length = 0
        with contextlib.closing(
            sqlite3.connect(f"file:{final}?mode=ro", uri=True)
        ) as c:
            for (name,) in c.execute("SELECT path FROM member ORDER BY path"):
                for chunk in members(c, name):
                    length += len(chunk)
                    payload.update(chunk)
        if (
            length != a["publisher_uncompressed_size"]
            or payload.hexdigest() != a["publisher_uncompressed_sha256"]
        ):
            raise ValueError(
                "NVD chunk concatenation differs from publisher digest or length"
            )
        result["publisher_check"] = "uncompressed chunk SHA-256"
    storage_hash = digest(final)
    if r.get("member_store_sha256") and r["member_store_sha256"] != storage_hash:
        raise ValueError("extracted member store SHA-256 mismatch")
    result.update(
        stats,
        member_store=str(final.relative_to(ROOT)),
        member_store_sha256=storage_hash,
    )
    if a.get("payload_sha256"):
        result["publisher_check"] = "uncompressed SHA-256"
    elif a.get("sha256") or a.get("md5"):
        result["publisher_check"] = (
            "archive SHA-256" if a.get("sha256") else "archive MD5"
        )
    return result


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--all", action="store_true")
    p.add_argument("--only", nargs="+")
    p.add_argument("--budget-gb", type=float, default=42)
    p.add_argument("--reserve-gb", type=float, default=24)
    args = p.parse_args()
    errors = 0
    with writer():
        records, pins = state(), load_pins()
        budget = Budget(int(args.budget_gb * 1e9), int(args.reserve_gb * 1e9))
        for key, d, a in tasks(config()):
            r = records.get(key, {})
            if (
                r.get("status") != "acquired"
                or args.only
                and not {d["id"], d["family"]}.intersection(args.only)
            ):
                continue
            try:
                new = validate_one(key, a, r, budget, pins.get(key))
            except Exception as exc:
                new = dict(
                    r,
                    validation="paused_storage"
                    if isinstance(exc, CapacityError)
                    else "failed",
                    validation_error=f"{type(exc).__name__}: {exc}",
                )
                errors += 1
            if new != r:
                save(key, new)
            log(new["validation"], key, error=new.get("validation_error"))
        publish()
    return int(errors > 0)


if __name__ == "__main__":
    raise SystemExit(main())
