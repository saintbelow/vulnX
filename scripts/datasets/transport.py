"""Identity-encoded HTTP transport with safe byte-range continuation."""

from __future__ import annotations

import email.utils
import json
import re
import time
from pathlib import Path

import requests
from common import BLOCK, Budget, atomic, digest, log


class Retryable(Exception):
    def __init__(self, reason: str, delay: float = 0):
        super().__init__(reason)
        self.delay = delay


def retry_after(value: str) -> float:
    if value.isdigit():
        return float(value)
    if value:
        try:
            return max(
                0, email.utils.parsedate_to_datetime(value).timestamp() - time.time()
            )
        except (TypeError, ValueError, OverflowError):
            pass
    return 0


def transfer(
    url: str, path: Path, budget: Budget, key: str, size: int | None = None
) -> dict:
    meta = path.with_suffix(".http")
    if meta.exists() and path.is_file():
        cached = json.loads(meta.read_text())
        if (
            cached.get("url") == url
            and cached.get("complete")
            and cached.get("size") == path.stat().st_size
            and size in (None, cached["size"])
            and cached["sha256"] == digest(path)
        ):
            return {"etag": cached.get("validator"), "bytes": cached["size"]}
    tries = 0
    last_progress = time.monotonic()
    with requests.Session() as session:
        session.headers.update(
            {
                "Accept-Encoding": "identity",
                "User-Agent": "VulnX-dataset-acquisition/1.0",
            }
        )
        while True:
            try:
                old = json.loads(meta.read_text()) if meta.exists() else {}
                offset = path.stat().st_size if path.exists() else 0
                validator = old.get("validator") if old.get("url") == url else None
                headers = {}
                if size is not None:
                    budget.check(max(0, size - offset))
                requested = offset if offset and validator else 0
                if requested:
                    headers["If-Range"] = validator
                if size and size > 128 * BLOCK and requested < size:
                    headers["Range"] = (
                        f"bytes={requested}-{min(size - 1, requested + 4 * BLOCK - 1)}"
                    )
                elif requested:
                    headers["Range"] = f"bytes={requested}-"
                with session.get(
                    url, headers=headers, stream=True, timeout=(15, 120)
                ) as r:
                    if r.status_code in (429, 408, 500, 502, 503, 504):
                        raise Retryable(
                            str(r.status_code),
                            retry_after(r.headers.get("Retry-After", "")),
                        )
                    if r.status_code == 416 and offset:
                        path.unlink()
                        budget.refund(offset)
                        raise Retryable("range rejected")
                    r.raise_for_status()
                    if (
                        r.headers.get("Content-Encoding", "identity").lower()
                        != "identity"
                    ):
                        raise ValueError("server returned a different content encoding")
                    etag = r.headers.get("ETag", "")
                    v = (
                        etag
                        if etag and not etag.startswith("W/")
                        else r.headers.get("Last-Modified")
                    )
                    response_length = r.headers.get("Content-Length")
                    partial = r.status_code == 206
                    if partial:
                        m = re.fullmatch(
                            r"bytes (\d+)-(\d+)/(\d+)",
                            r.headers.get("Content-Range", ""),
                        )
                        if "Range" not in headers or not m:
                            raise ValueError("invalid Content-Range")
                        start, end, total = map(int, m.groups())
                        if (
                            start != requested
                            or not start <= end < total
                            or response_length
                            and int(response_length) != end - start + 1
                        ):
                            raise ValueError("inconsistent partial response bounds")
                        if requested:
                            same = r.headers.get(
                                "ETag" if validator.startswith('"') else "Last-Modified"
                            )
                            if same != validator:
                                path.unlink()
                                meta.unlink(missing_ok=True)
                                budget.refund(offset)
                                raise Retryable("entity validator changed; restarting")
                        if end + 1 < total and not v:
                            raise ValueError("partial response lacks a validator")
                        goal = end + 1
                    else:
                        total = (
                            int(response_length)
                            if response_length is not None
                            else size
                        )
                        start = 0
                        goal = total
                    if size is not None and total is not None and size != total:
                        raise ValueError(f"publisher size mismatch: {total} != {size}")
                    if total is not None:
                        budget.check(max(0, total - offset))
                    if start == 0:
                        path.write_bytes(b"")
                        budget.refund(offset)
                    atomic(meta, json.dumps({"url": url, "validator": v}))
                    received = start
                    with path.open("ab") as out:
                        for block in r.iter_content(BLOCK):
                            if goal is not None and received + len(block) > goal:
                                raise ValueError("HTTP body exceeds declared size")
                            budget.check(len(block), charge=True)
                            out.write(block)
                            received += len(block)
                            if time.monotonic() - last_progress >= 25:
                                log("progress", key, bytes=received, total=total)
                                last_progress = time.monotonic()
                    if goal is not None and received != goal:
                        raise Retryable("short HTTP body")
                    if partial and received < total:
                        tries = 0
                        continue
                    atomic(
                        meta,
                        json.dumps(
                            {
                                "url": url,
                                "validator": v,
                                "complete": True,
                                "size": received,
                                "sha256": digest(path),
                            }
                        ),
                    )
                    return {"etag": v, "bytes": received}
            except (
                requests.ConnectionError,
                requests.Timeout,
                requests.exceptions.ChunkedEncodingError,
                Retryable,
            ) as exc:
                if tries >= 4:
                    raise
                delay = max(2**tries, getattr(exc, "delay", 0))
                log("retry", key, delay=delay, reason=str(exc).split("?")[0][:180])
                time.sleep(delay)
                tries += 1
