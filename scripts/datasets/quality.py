"""Assign complete project/clone components to a separate evaluation view."""

import sqlite3
from pathlib import Path
from itertools import groupby

import pyarrow as pa
import pyarrow.parquet as pq


def publish_splits(c: sqlite3.Connection, dest: Path) -> None:
    parents = {p: p for (p,) in c.execute("SELECT DISTINCT project FROM sample")}

    def root(p: str) -> str:
        while p != parents[p]:
            parents[p] = parents[parents[p]]
            p = parents[p]
        return p

    for col in ("hash", "near"):
        rows = c.execute(
            f"SELECT {col},project FROM sample WHERE {col} IS NOT NULL GROUP BY {col},project ORDER BY {col}"
        )
        for _, group in groupby(rows, lambda r: r[0]):
            it = iter(group)
            first = root(next(it)[1])
            for _, p in it:
                first, other = sorted([root(first), root(p)])
                parents[other] = first
    c.executescript("""
        CREATE TABLE split_group(project TEXT PRIMARY KEY, component TEXT, split TEXT);
        CREATE TABLE chosen(hash TEXT PRIMARY KEY, near TEXT UNIQUE, id TEXT UNIQUE, split TEXT);
        CREATE TABLE conflict AS SELECT hash FROM sample WHERE label IS NOT NULL GROUP BY hash HAVING MIN(label)!=MAX(label);
        CREATE UNIQUE INDEX bad_hash ON conflict(hash);
        CREATE TABLE ambiguous AS SELECT near FROM sample WHERE near IS NOT NULL AND label IS NOT NULL
            GROUP BY near HAVING MIN(label)!=MAX(label);
        CREATE UNIQUE INDEX bad_near ON ambiguous(near);
    """)
    sizes = {}
    for project, n in c.execute(
        "SELECT project,count(DISTINCT hash) FROM sample WHERE label IS NOT NULL AND leak=0 GROUP BY project"
    ):
        component = root(project)
        sizes[component] = sizes.get(component, 0) + n
    totals = {"train": 0, "test": 0, "validation": 0}
    weights = {"train": 0.8, "test": 0.1, "validation": 0.1}
    assignment = {}
    for p in sorted(sizes, key=lambda k: (-sizes[k], k)):
        split = min(totals, key=lambda k: totals[k] / weights[k])
        assignment[p] = split
        totals[split] += sizes[p]
    c.executemany(
        "INSERT INTO split_group VALUES (?,?,?)",
        [(p, root(p), assignment.get(root(p))) for p in parents],
    )
    c.execute("""
        INSERT OR IGNORE INTO chosen SELECT s.hash,s.near,s.id,g.split FROM sample s JOIN split_group g USING(project)
        WHERE s.label IS NOT NULL AND s.leak=0 AND g.split IS NOT NULL
        AND NOT EXISTS (SELECT 1 FROM conflict b WHERE b.hash=s.hash)
        AND NOT EXISTS (SELECT 1 FROM ambiguous b WHERE b.near=s.near)
        ORDER BY (s.dataset='codexglue-hf') DESC,s.id
    """)
    tmp = dest.with_suffix(".tmp")
    schema = pa.schema(
        [
            (k, pa.string())
            for k in ("sample_id", "split", "component", "official_split")
        ]
    )
    cur = c.execute(
        "SELECT s.id,ch.split,g.component,s.split FROM chosen ch JOIN sample s ON s.id=ch.id JOIN split_group g ON g.project=s.project ORDER BY s.id"
    )
    with pq.ParquetWriter(tmp, schema, compression="zstd") as w:
        while rows := cur.fetchmany(2048):
            w.write_table(
                pa.Table.from_pylist(
                    [dict(zip(schema.names, v)) for v in rows], schema=schema
                )
            )
    tmp.replace(dest)
    c.commit()
