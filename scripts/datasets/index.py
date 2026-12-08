"""Publish a registry, audit trail, content lock and typed Arrow metadata."""

import contextlib
import json
import sqlite3

import pyarrow as pa
import pyarrow.parquet as pq
from common import DATA, MAN, META, ROOT, atomic, config, db, load_pins, state, writer


def publish() -> None:
    states = state()
    rows = []
    observed = {}
    labeled = set()
    quality = META / "quality.sqlite"
    if quality.exists():
        with contextlib.closing(
            sqlite3.connect(f"file:{quality}?mode=ro", uri=True)
        ) as q:
            labeled = {
                row[0]
                for row in q.execute(
                    "SELECT DISTINCT dataset FROM sample WHERE label IS NOT NULL"
                )
            }
            for dataset, cwe in q.execute(
                "SELECT DISTINCT dataset,cwe FROM sample JOIN cwe USING(id) ORDER BY dataset,cwe"
            ):
                observed.setdefault(dataset, []).append(cwe)
    pins = load_pins()
    for d in config():
        assets = []
        for a in d["assets"]:
            key = d["id"] + "/" + a["name"]
            r = states.get(key, {})
            assets.append(dict(a, acquisition=r))
            if r.get("sha256") and r.get("status") == "acquired":
                pins.setdefault(key, r["sha256"])
        results = [a["acquisition"] for a in assets]
        statuses = {r.get("status", "pending") for r in results}
        val = {r.get("validation", "pending") for r in results}

        def metric(field):
            values = [r[field] for r in results if r.get(field) is not None]
            return sum(values) if values else None

        hashes = [r.get("sha256") for r in results]
        row = dict(
            dataset_id=d["id"],
            dataset_name=d["name"],
            version=d.get("version"),
            source_url=d["official_url"],
            download_urls=[a["url"] for a in assets],
            organization=d["organization"],
            language=d.get("language"),
            license=d.get("license"),
            citation=d.get("citation") or d["official_url"],
            download_timestamp=max(
                (r["timestamp"] for r in results if r.get("timestamp")), default=None
            ),
            archive_size=metric("archive_bytes"),
            extracted_size=metric("extracted_bytes"),
            sha256=hashes[0] if len(hashes) == 1 else None,
            file_count=metric("file_count"),
            label_availability=True if d["id"] in labeled else d.get("labels"),
            supported_cwes=observed.get(d["id"]) or d.get("description_cwes"),
            original_splits=d.get("splits"),
            acquisition_status=next(iter(statuses))
            if len(statuses) == 1
            else "partial"
            if statuses
            else d.get("status", "unavailable"),
            validation_status=next(iter(val))
            if len(val) == 1
            else "partial"
            if val
            else "unavailable",
            local_paths=[r["local_path"] for r in results if r.get("local_path")],
            assets=assets,
            catalog_details={k: v for k, v in d.items() if k not in ("assets",)},
        )
        rows.append(row)
    atomic(MAN / "registry.json", json.dumps(rows, indent=2, ensure_ascii=False) + "\n")
    atomic(
        ROOT / "config/content-lock.json",
        json.dumps(pins, indent=2, sort_keys=True) + "\n",
    )
    with (
        contextlib.closing(db()) as c,
        (MAN / "download_manifest.jsonl.tmp").open("w") as f,
    ):
        for row in c.execute("SELECT data FROM event ORDER BY seq"):
            print(row[0], file=f)
    (MAN / "download_manifest.jsonl.tmp").replace(MAN / "download_manifest.jsonl")
    table = []
    for r in rows:
        table.append(
            {
                k: (json.dumps(v) if k in ("assets", "catalog_details") else v)
                for k, v in r.items()
            }
        )
    tmp = META / "dataset_index.parquet.tmp"
    pq.write_table(pa.Table.from_pylist(table), tmp, compression="zstd")
    tmp.replace(META / "dataset_index.parquet")
    paths = {
        r["local_path"]: r["sha256"]
        for r in states.values()
        if r.get("sha256") and r.get("local_path")
    }
    atomic(
        DATA / "checksums/SHA256SUMS",
        "".join(f"{h}  {p}\n" for p, h in sorted(paths.items())),
    )


if __name__ == "__main__":
    with writer():
        publish()
