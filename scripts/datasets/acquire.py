"""Acquire pinned static assets. Repository archives are immutable Git snapshots."""

from __future__ import annotations

import argparse
import concurrent.futures
import os
import threading
import time
from itertools import islice
from pathlib import Path

import pyarrow.parquet as pq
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
    now,
    save,
    state,
    tasks,
    writer,
)
from transport import transfer

commit_lock = threading.Lock()


def check_type(path: Path, name: str, kind: str | None) -> None:
    with path.open("rb") as source:
        prefix = source.read(512).lstrip()
    signatures = {
        ".zip": b"PK",
        ".gz": b"\x1f\x8b",
        ".xz": b"\xfd7zXZ",
        ".pdf": b"%PDF-",
    }
    for ext, sig in signatures.items():
        if name.lower().endswith(ext) and not prefix.startswith(sig):
            raise ValueError(f"expected {ext} signature")
    if kind == "json" or name.endswith(".json"):
        if prefix[:1] not in (b"[", b"{"):
            raise ValueError("expected JSON data")
    if name.endswith(".parquet"):
        pq.ParquetFile(path)
    if not name.endswith(".html") and prefix.lower().startswith(
        (b"<!doctype html", b"<html")
    ):
        raise ValueError("provider returned an HTML page in place of data")


def fetch(
    task: tuple, previous: dict, pins: dict, budget: Budget, objects: dict
) -> str:
    key, d, a = task
    before = previous.get(key, {})
    result = dict(before)
    target = DATA / "raw" / d["family"] / d["id"] / a["name"]
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = STAGE / (key.replace("/", "--") + ".part")
    try:
        if a.get("expanded_estimate", 0) > budget.limit:
            raise CapacityError(
                f"publisher container expands to {a['expanded_estimate']:,} bytes"
            )
        expected = a.get("sha256") or pins.get(key) or before.get("sha256")
        if (
            target.exists()
            and before.get("status") == "acquired"
            and before.get("sha256")
            and digest(target) == before["sha256"]
            and (not expected or expected == before["sha256"])
        ):
            if before.get("validation") != "verified":
                return verify(key, a, before, budget, pins.get(key))
            return "cached"
        if target.is_symlink() or not target.parent.resolve().is_relative_to(
            (DATA / "raw").resolve()
        ):
            raise ValueError("unexpected symlink in raw storage")
        if target.exists() and not expected:
            raise FileExistsError(
                "existing raw path has no publisher hash or local receipt"
            )
        if target.exists() and expected and digest(target) != expected:
            if not before.get("sha256"):
                raise FileExistsError(
                    "pre-existing raw path differs from the catalog pin"
                )
            damaged = STAGE / (key.replace("/", "--") + f".{time.time_ns()}.damaged")
            target.rename(damaged)
            log(
                "quarantined",
                key,
                reason="raw file differs from content pin",
                path=str(damaged.relative_to(ROOT)),
            )
        canonical = None
        if a.get("same_as"):
            with commit_lock:
                canonical = next(
                    (
                        p
                        for p in objects.values()
                        if p.parent.name == a["same_as"] and p.exists()
                    ),
                    None,
                )
            if canonical and (
                canonical.stat().st_size != a["size"]
                or digest(canonical, "md5") != a["md5"]
            ):
                canonical = None
        source = canonical or (target if target.exists() else tmp)
        if source == tmp:
            log("start", key, estimated_bytes=a.get("size"))
            info = transfer(a["url"], tmp, budget, key, a.get("size"))
            result.update(info)
        check_type(source, a["name"], a.get("kind"))
        h = digest(source)
        if (
            expected
            and expected != h
            or a.get("md5")
            and digest(source, "md5") != a["md5"]
        ):
            raise ValueError("publisher checksum or content lock mismatch")
        with commit_lock:
            stored = objects.get(h)
            if not target.exists():
                if (
                    stored
                    and stored.exists()
                    and (stored == source or digest(stored) == h)
                ):
                    os.link(stored, target)
                    if source == tmp:
                        budget.refund(tmp.stat().st_size)
                        tmp.unlink()
                else:
                    source.rename(target)
            target.chmod(0o400)
            objects[h] = target
        result.update(
            status="acquired",
            validation="pending",
            local_path=str(target.relative_to(ROOT)),
            sha256=h,
            archive_bytes=target.stat().st_size,
            timestamp=now(),
            error=None,
            downloaded_bytes=(0 if canonical else result.get("bytes", 0)),
            duplicate_of=str(stored.relative_to(ROOT))
            if stored and stored != target
            else None,
        )
        tmp.with_suffix(".http").unlink(missing_ok=True)
    except Exception as exc:
        result.update(
            status="paused_storage" if isinstance(exc, CapacityError) else "failed",
            error=f"{type(exc).__name__}: {str(exc).split('?')[0][:400]}",
            validation="pending",
        )
        if isinstance(exc, ValueError) and tmp.exists():
            tmp.replace(tmp.with_suffix(".rejected"))
            tmp.with_suffix(".http").unlink(missing_ok=True)
    save(key, result)
    log(result["status"], key, error=result.get("error"))
    if result["status"] == "acquired":
        return verify(key, a, result, budget, pins.get(key))
    return result["status"]


def verify(key: str, a: dict, record: dict, budget: Budget, pin: str | None) -> str:
    from validate import validate_one

    try:
        updated = validate_one(key, a, record, budget, pin)
    except Exception as exc:
        updated = dict(
            record,
            validation="paused_storage" if isinstance(exc, CapacityError) else "failed",
            validation_error=f"{type(exc).__name__}: {exc}",
        )
    save(key, updated)
    log(updated["validation"], key, error=updated.get("validation_error"))
    return updated["validation"]


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--all", action="store_true")
    p.add_argument(
        "--resume",
        action="store_true",
        help="reuse verified files and conditional partial transfers",
    )
    p.add_argument("--only", nargs="+", help="dataset IDs or family names")
    p.add_argument("--concurrency", type=int, default=3)
    p.add_argument("--budget-gb", type=float, default=42)
    p.add_argument("--reserve-gb", type=float, default=24)
    args = p.parse_args()
    if not 1 <= args.concurrency <= 12 or min(args.budget_gb, args.reserve_gb) <= 0:
        p.error("expected 1–12 workers and positive disk limits")
    with writer():
        budget = Budget(int(args.budget_gb * 1e9), int(args.reserve_gb * 1e9))
        previous, pins = state(), load_pins()
        objects = {
            r["sha256"]: ROOT / r["local_path"]
            for r in previous.values()
            if r.get("local_path") and r.get("sha256")
        }
        selected = [
            t
            for t in tasks(config())
            if not args.only or set(args.only) & {t[1]["family"], t[1]["id"]}
        ]
        if not selected:
            p.error("no matching downloadable assets")

        def order(t: tuple) -> tuple:
            _, d, a = t
            if a.get("same_as"):
                return (1, 0)
            primary = {
                "sard-110",
                "sard-111",
                "sard-112",
                "sard-116",
                "sate5",
                "sate6",
                "cwe-5.0",
            }
            if d["id"] in primary or d["family"] in {"codexglue", "owasp", "devign"}:
                return (0, a.get("size") or 0)
            if d["family"] in {"nvd", "cwe"} or d["id"] in {"sard-docs", "svcomp"}:
                return (1, a.get("size") or 0)
            return (2, a.get("size") or 0)

        pending = sorted(selected, key=order)
        failures = False
        from index import publish

        # A bounded queue leaves all workers available to other suites during a large transfer.
        for is_mirror in (False, True):
            source = iter(t for t in pending if bool(t[2].get("same_as")) == is_mirror)
            with concurrent.futures.ThreadPoolExecutor(args.concurrency) as pool:

                def submit(t):
                    return pool.submit(fetch, t, previous, pins, budget, objects)

                running = {submit(t) for t in islice(source, args.concurrency)}
                count = 0
                while running:
                    done, running = concurrent.futures.wait(
                        running, return_when=concurrent.futures.FIRST_COMPLETED
                    )
                    for future in done:
                        failures |= future.result() in ("paused_storage", "failed")
                        count += 1
                        if (item := next(source, None)) is not None:
                            running.add(submit(item))
                    if count >= 10:
                        publish()
                        count = 0
        publish()
    return int(failures)


if __name__ == "__main__":
    raise SystemExit(main())
