"""Stream verified functions and source files into Parquet, preserving vendor annotations."""

from __future__ import annotations

import contextlib
import csv
import hashlib
import io
import json
import re
import sqlite3
import os
import shutil
import tempfile
from pathlib import Path, PurePosixPath
from typing import Iterator

import ijson
import pyarrow as pa
import pyarrow.parquet as pq

from annotations import annotate, sarif, verification_tasks
from archive import read_member
from common import DATA, ROOT, META, Budget, config, digest, log, state, tasks, writer
from schema import CWE, LEAK, SCHEMA, lexical, validate_record

EXT = {
    ".c": "C",
    ".h": "C/C++",
    ".cpp": "C++",
    ".cc": "C++",
    ".cxx": "C++",
    ".hpp": "C++",
    ".i": "C",
    ".java": "Java",
    ".cs": "C#",
    ".py": "Python",
    ".php": "PHP",
    ".jsp": "JSP",
    ".svlib": "SV-LIB",
    ".smt2": "SMT-LIB",
}
SPLIT_NAMES = {"train.txt": "train", "valid.txt": "validation", "test.txt": "test"}


def originals(rows: dict) -> dict[int, str]:
    ids = {}
    for file, split in SPLIT_NAMES.items():
        r = rows.get("codexglue-partitions/" + file, {})
        if r.get("validation") != "verified":
            continue
        with (ROOT / r["local_path"]).open() as f:
            for line in f:
                k = int(line)
                if k in ids:
                    raise ValueError("duplicate original partition ID")
                ids[k] = split
    return ids


def ranges(d: dict, a: dict, r: dict, parts: dict) -> Iterator[dict]:
    """Emit code samples, never document text, fixtures, build products or inferred negatives."""
    path = ROOT / r["local_path"]
    if d["id"] in {"devign-original", "codexglue-hf"}:
        hf = d["id"] == "codexglue-hf"
        if hf and path.suffix != ".parquet":
            return
        with path.open("rb") as f:
            it = (
                (
                    row
                    for batch in pq.ParquetFile(f).iter_batches(batch_size=128)
                    for row in batch.to_pylist()
                )
                if hf
                else ijson.items(f, "item")
            )
            for idx, row in enumerate(it):
                uid = int(row["id"]) if hf else idx
                split = path.name.split("-")[0] if hf else parts.get(uid)
                if hf and parts and parts.get(uid) != split:
                    raise ValueError(f"official split mismatch at Devign ID {uid}")
                label = row.get("target")
                if label is not None and label not in (0, 1):
                    raise ValueError("unexpected Devign target")
                data = row["func"].encode()
                yield dict(
                    source_path=f"{a['name']}#id={uid}",
                    project_id=row["project"],
                    language="C",
                    data=data,
                    sha=hashlib.sha256(data).hexdigest(),
                    label=None if label is None else bool(label),
                    split=split,
                    uid=str(uid),
                    commit=row.get("commit_id"),
                    label_source="Devign target",
                )
        return
    if (
        "member_store" not in r
        or d["family"] not in {"juliet", "nist", "owasp", "svcomp"}
        or a.get("same_as")
    ):
        return
    with contextlib.closing(
        sqlite3.connect(f"file:{ROOT / r['member_store']}?mode=ro", uri=True)
    ) as c:
        has_manifest = c.execute(
            "SELECT 1 FROM member WHERE lower(path)='manifest.xml' OR lower(path) LIKE '%/manifest.xml' LIMIT 1"
        ).fetchone()
        if has_manifest:
            annotate(c)
        has_sarif = c.execute(
            "SELECT 1 FROM member WHERE lower(path) LIKE '%.sarif' LIMIT 1"
        ).fetchone()
        if has_sarif:
            sarif(c)
        if d["family"] == "svcomp":
            verification_tasks(c)
        expected = {}
        if d["family"] == "owasp":
            for (name,) in c.execute(
                "SELECT path FROM member WHERE path LIKE '%/expectedresults-%.csv'"
            ):
                for row in csv.reader(
                    io.StringIO(read_member(c, name, 8_000_000).decode("utf-8-sig"))
                ):
                    if not row or row[0].startswith("#"):
                        continue
                    if row[2].strip().lower() not in ("true", "false"):
                        raise ValueError("invalid OWASP expected result")
                    expected[row[0].strip()] = (
                        row[2].strip().lower() == "true",
                        "CWE-" + str(int(row[3])),
                        name,
                    )
        for name, n, h in c.execute(
            "SELECT path,size,sha256 FROM member ORDER BY path"
        ):
            p = PurePosixPath(name)
            lang = EXT.get(p.suffix.lower())
            if not lang:
                continue
            label = None
            label_source = None
            cwes = sorted({"CWE-" + (m[0] or m[1]) for m in CWE.findall(name)})
            group = d["name"].lower()
            if d["family"] == "owasp":
                if "/testcode/" not in name or p.stem not in expected:
                    continue
                label, cwe, label_source = expected.pop(p.stem)
                cwes = [cwe]
                group = "OWASP Benchmark"
            elif d["family"] == "juliet":
                if not cwes:
                    continue
                group = "Juliet"
            elif d["family"] == "svcomp":
                group = "SV-Benchmarks"
            else:
                group = re.sub(r"\s+v?\d+(?:\.\d+)+.*", "", group)
            annotations = []
            cves = set()
            ann = []
            if has_manifest:
                ann = c.execute(
                    "SELECT DISTINCT kind,cwe,line,document FROM annotation WHERE path=?",
                    (name,),
                ).fetchall()
            if has_sarif:
                for kind, cwe, line, doc, ids in c.execute(
                    "SELECT kind,cwe,line,doc,cves FROM sarif_result WHERE path=?",
                    (name,),
                ):
                    ann.append((kind, cwe, line, doc))
                    cves.update(json.loads(ids))
            if ann:
                kinds = {row[0] for row in ann}
                label = True if "flaw" in kinds else False if kinds == {"fix"} else None
                label_source = ann[0][3]
                cwes = sorted({row[1] for row in ann})
                annotations = [
                    f"{kind} {cwe} line {line or 'unknown'}"
                    for kind, cwe, line, _ in ann
                ]
            if d["family"] == "svcomp":
                annotations.extend(
                    f"{task} | {prop} | expected_verdict={bool(expected)}"
                    for prop, expected, task in c.execute(
                        "SELECT property,expected,task FROM verdict WHERE path=?",
                        (name,),
                    )
                )
            data = read_member(c, name, 2_000_000) if n <= 2_000_000 else None
            yield dict(
                source_path=name,
                project_id=group,
                language=lang,
                data=data,
                sha=h,
                label=label,
                label_source=label_source,
                cwes=cwes,
                annotations=annotations,
                cves=sorted(cves),
            )

        if expected:
            raise ValueError(
                f"{len(expected)} OWASP expected-result IDs have no matching source file"
            )


def record(
    d: dict, r: dict, s: dict, cached: tuple | None = None
) -> tuple[dict, str | None, bool]:
    name = s["source_path"]
    data = s["data"]
    flags = []
    if CWE.search(name) or re.search(
        r"(?i)(?:^|[/_])(?:good|bad|flaw|vuln)(?:[/_.]|$)", name
    ):
        flags.append("answer cue in source path")
    if data is None:
        flags.append("source exceeds lexical inspection limit")
    elif LEAK.search(data):
        flags.append("answer cue in source bytes")
    provenance = dict(
        archive=r["local_path"],
        archive_sha256=r["sha256"],
        member_store=r.get("member_store"),
        upstream_id=s.get("uid"),
        commit=s.get("commit"),
        label_source=s.get("label_source"),
    )
    uid = hashlib.sha256("\0".join([d["id"], r["sha256"], name]).encode()).hexdigest()
    obj = dict(
        schema_version="1.0",
        sample_id=uid,
        dataset_id=d["id"],
        project_id=s["project_id"],
        language=s["language"],
        source_path=name,
        source_hash=s["sha"],
        label=s["label"],
        cwe_ids=s.get("cwes", []),
        cve_ids=s.get("cves", []),
        split=s.get("split"),
        label_confidence=None,
        provenance=provenance,
        license=d.get("license"),
        analysis_evidence=flags + s.get("annotations", []),
    )
    validate_record(obj)
    return (
        obj,
        cached[0]
        if cached is not None
        else lexical(data, s["language"])
        if data is not None
        else None,
        bool(flags),
    )


def build(rows: dict, directory: Path) -> None:
    from quality import publish_splits
    from catalogs import metadata_tables

    parts = originals(rows)
    budget = Budget(42_000_000_000, 24_000_000_000)
    out = directory / "samples.parquet"
    temp = out.with_suffix(".tmp")
    qpath = directory / "quality.sqlite"
    qpath.unlink(missing_ok=True)

    def check_room() -> None:
        budget.check(
            sum(f.stat().st_size for f in directory.iterdir() if f.is_file())
            + 16_000_000
        )

    with (
        contextlib.closing(sqlite3.connect(qpath)) as q,
        pq.ParquetWriter(temp, SCHEMA, compression="zstd") as w,
    ):
        q.executescript("""
            PRAGMA journal_mode=OFF;
            CREATE TABLE sample(id TEXT PRIMARY KEY, dataset TEXT, project TEXT, hash TEXT, near TEXT,
                                label INTEGER, split TEXT, language TEXT, leak INTEGER);
            CREATE INDEX by_hash ON sample(hash);
            CREATE INDEX by_near ON sample(near);
            CREATE TABLE cwe(id TEXT, cwe TEXT);
            CREATE TABLE agreement(id INTEGER, source TEXT, fingerprint TEXT, PRIMARY KEY(id, source));
        """)
        batch = []
        for key, d, a in tasks(config()):
            r = rows.get(key, {})
            if r.get("validation") != "verified":
                continue
            n = 0
            for s in ranges(d, a, r, parts):
                cached = q.execute(
                    "SELECT near FROM sample WHERE hash=? AND language=? LIMIT 1",
                    (s["sha"], s["language"]),
                ).fetchone()
                rec, near, flag = record(d, r, s, cached)
                group = rec["project_id"].casefold().strip()
                q.execute(
                    "INSERT INTO sample VALUES (?,?,?,?,?,?,?,?,?)",
                    (
                        rec["sample_id"],
                        d["id"],
                        group,
                        s["sha"],
                        near,
                        s["label"],
                        s.get("split"),
                        s["language"],
                        flag,
                    ),
                )
                q.executemany(
                    "INSERT INTO cwe VALUES (?,?)",
                    [(rec["sample_id"], v) for v in rec["cwe_ids"]],
                )
                if s.get("uid") is not None:
                    fingerprint = json.dumps(
                        [
                            s["sha"],
                            s.get("commit"),
                            s["project_id"],
                            s["label"],
                            s.get("split"),
                        ]
                    )
                    q.execute(
                        "INSERT INTO agreement VALUES (?,?,?)",
                        (int(s["uid"]), d["id"], fingerprint),
                    )
                batch.append(rec)
                n += 1
                if len(batch) >= 1024:
                    w.write_table(pa.Table.from_pylist(batch, schema=SCHEMA))
                    batch.clear()
                    check_room()
            if n:
                log("normalized", key, records=n)
        if batch:
            w.write_table(pa.Table.from_pylist(batch, schema=SCHEMA))
        mismatches = q.execute(
            "SELECT COUNT(*) FROM (SELECT id FROM agreement GROUP BY id HAVING COUNT(DISTINCT fingerprint)>1)"
        ).fetchone()[0]
        if all(
            rows.get("codexglue-partitions/" + name, {}).get("validation") == "verified"
            for name in SPLIT_NAMES
        ) and all(
            rows.get("codexglue-hf/" + n + "-00000-of-00001.parquet", {}).get(
                "validation"
            )
            == "verified"
            for n in ("train", "validation", "test")
        ):
            count = q.execute(
                "SELECT COUNT(*) FROM agreement WHERE source='codexglue-hf'"
            ).fetchone()[0]
            if count != len(parts):
                raise ValueError(
                    "Hugging Face partitions differ in size from Microsoft's ID lists"
                )
        if mismatches:
            raise ValueError(f"{mismatches} inconsistent overlapping upstream records")
        q.commit()
        check_room()
        page_size = q.execute("PRAGMA page_size").fetchone()[0]
        remaining = budget.limit - budget.used - temp.stat().st_size - 16_000_000
        q.execute(f"PRAGMA max_page_count={max(1, remaining // page_size)}")
        publish_splits(q, directory / "family_holdout.parquet")
    temp.replace(out)
    metadata_tables(rows, directory, check_room)
    check_room()


def normalize() -> None:
    from index import publish

    rows = state()
    versions = DATA / "processed" / "snapshots"
    versions.mkdir(exist_ok=True)
    current = versions / "current"
    previous = current.resolve() if current.is_symlink() else None
    sources = {
        k: r["sha256"] for k, r in rows.items() if r.get("validation") == "verified"
    }
    recipe = hashlib.sha256()
    for filename in (
        "normalize.py",
        "archive.py",
        "annotations.py",
        "catalogs.py",
        "quality.py",
        "schema.py",
    ):
        recipe.update(Path(__file__).with_name(filename).read_bytes())
    recipe.update((ROOT / "config/datasets.yaml").read_bytes())
    recipe.update(
        (ROOT / "requirements-datasets.txt").read_bytes()
        if (ROOT / "requirements-datasets.txt").exists()
        else b""
    )
    if previous and (previous / "snapshot.json").is_file():
        receipt = json.loads((previous / "snapshot.json").read_text())
        if (
            receipt["recipe"] == recipe.hexdigest()
            and json.loads((previous / "sources.json").read_text()) == sources
            and all(
                (previous / n).is_file() and digest(previous / n) == h
                for n, h in receipt["outputs"].items()
            )
        ):
            log("normalized_cache_hit", "samples", verified_assets=len(sources))
            publish()
            return
    stage = Path(tempfile.mkdtemp(prefix="build-", dir=versions))
    try:
        build(rows, stage)
        outputs = {f.name: digest(f) for f in stage.iterdir() if f.is_file()}
        (stage / "sources.json").write_text(json.dumps(sources, sort_keys=True))
        (stage / "snapshot.json").write_text(
            json.dumps({"recipe": recipe.hexdigest(), "outputs": outputs}, indent=2)
        )
        links = [
            DATA / "normalized/samples.parquet",
            DATA / "splits/family_holdout.parquet",
            META / "quality.sqlite",
            META / "weaknesses.parquet",
            META / "vulnerabilities.parquet",
        ]
        for dest in links:
            target = os.path.relpath(current / dest.name, dest.parent)
            if dest.is_symlink() and os.readlink(dest) == target:
                continue
            if dest.exists() or dest.is_symlink():
                raise FileExistsError(f"unexpected existing output: {dest}")
            dest.symlink_to(target)
        link = versions / ".next"
        link.unlink(missing_ok=True)
        link.symlink_to(stage.name)
        link.replace(current)
    except BaseException:
        shutil.rmtree(stage)
        raise
    if (
        previous
        and previous.parent == versions
        and (previous / "sources.json").is_file()
    ):
        shutil.rmtree(previous)
    publish()


if __name__ == "__main__":
    with writer():
        normalize()
