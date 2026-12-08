"""Stream defensively relevant taxonomy, mitigation and CVE-to-CWE metadata to Arrow."""

import contextlib
import io
import json
from xml.etree.ElementTree import ParseError
import re
import sqlite3
from pathlib import Path

from defusedxml import ElementTree as ET
import ijson
import pyarrow as pa
import pyarrow.parquet as pq

from archive import members
from common import ROOT, config, tasks, log


class Chunks(io.RawIOBase):
    def __init__(self, it):
        self.iterator = iter(it)
        self.buffer = memoryview(b"")

    def readable(self) -> bool:
        return True

    def readinto(self, target) -> int:
        if not self.buffer:
            self.buffer = memoryview(next(self.iterator, b""))
        n = min(len(target), len(self.buffer))
        target[:n] = self.buffer[:n]
        self.buffer = self.buffer[n:]
        return n


def local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def cwe_rows(stream, dataset_id):
    for event, node in ET.iterparse(stream, events=("end",)):
        if local(node.tag) != "Weakness":
            continue
        num = node.get("ID") or node.get("id")
        if num and num.isdigit():
            desc = next(
                (
                    e
                    for e in node
                    if local(e.tag) in ("Description", "Description_Summary")
                ),
                None,
            )
            mitigations = [
                " ".join(" ".join(e.itertext()).split())
                for e in node.iter()
                if local(e.tag) in ("Mitigation", "Mitigation_Description")
                and "".join(e.itertext()).strip()
            ]
            yield dict(
                dataset_id=dataset_id,
                cwe_id="CWE-" + num,
                name=node.get("Name") or node.get("name"),
                description=" ".join(" ".join(desc.itertext()).split())
                if desc is not None
                else None,
                mitigations=mitigations,
            )
        node.clear()


def cve_rows(stream, dataset_id):
    for obj in ijson.items(stream, "vulnerabilities.item"):
        v = obj["cve"]
        cwes = sorted(
            {
                d["value"]
                for w in v.get("weaknesses", [])
                for d in w.get("description", [])
                if re.fullmatch(r"CWE-\d+", d["value"])
            }
        )
        yield dict(
            dataset_id=dataset_id,
            cve_id=v["id"],
            cwe_ids=cwes,
            modified=v.get("lastModified"),
            status=v.get("vulnStatus"),
            description=next(
                (d["value"] for d in v.get("descriptions", []) if d["lang"] == "en"),
                None,
            ),
        )


def catalog_stream(
    c: sqlite3.Connection, path: str, dataset_id: str
) -> io.BufferedReader:
    blocks = members(c, path)
    if dataset_id == "cwe-2.11":
        # This published revision uses xhtml:div without declaring the XHTML namespace.
        first = next(blocks, b"")
        marker = b"<Weakness_Catalog "
        if (
            marker in first
            and b"xmlns:xhtml=" not in first.split(marker, 1)[1].split(b">", 1)[0]
        ):
            first = first.replace(
                marker, marker + b'xmlns:xhtml="http://www.w3.org/1999/xhtml" ', 1
            )
        from itertools import chain

        blocks = chain((first,), blocks)
    return io.BufferedReader(Chunks(blocks))


def metadata_tables(states: dict, directory: Path, check_room=None) -> None:
    issues = []
    specs = [
        (
            "cwe",
            "weaknesses",
            cwe_rows,
            [
                ("cwe_id", pa.string()),
                ("name", pa.string()),
                ("description", pa.string()),
                ("mitigations", pa.list_(pa.string())),
            ],
        ),
        (
            "nvd",
            "vulnerabilities",
            cve_rows,
            [
                ("cve_id", pa.string()),
                ("cwe_ids", pa.list_(pa.string())),
                ("modified", pa.string()),
                ("status", pa.string()),
                ("description", pa.string()),
            ],
        ),
    ]
    for family, base, reader, fields in specs:
        schema = pa.schema([("dataset_id", pa.string()), *fields])
        dest = directory / (base + ".parquet")
        tmp = dest.with_suffix(".tmp")
        batch = []
        with pq.ParquetWriter(tmp, schema, compression="zstd") as w:
            for key, d, a in tasks(config()):
                r = states.get(key, {})
                if (
                    d["family"] != family
                    or r.get("validation") != "verified"
                    or not r.get("member_store")
                ):
                    continue
                with contextlib.closing(
                    sqlite3.connect(
                        f"file:{ROOT / r['member_store']}?mode=ro", uri=True
                    )
                ) as c:
                    for (p,) in c.execute("SELECT path FROM member"):
                        if not p.lower().endswith(
                            ".xml" if family == "cwe" else ".json"
                        ):
                            continue
                        if family == "cwe":
                            try:
                                with catalog_stream(c, p, d["id"]) as probe:
                                    for _, node in ET.iterparse(probe, events=("end",)):
                                        node.clear()
                            except ParseError as exc:
                                issues.append(
                                    dict(dataset_id=d["id"], member=p, error=str(exc))
                                )
                                log(
                                    "invalid_taxonomy_xml",
                                    key,
                                    member=p,
                                    error=str(exc),
                                )
                                continue
                        if d["id"] in {"nvd-cpe", "nvd-cpematch"}:
                            continue
                        with catalog_stream(c, p, d["id"]) as stream:
                            for v in reader(stream, d["id"]):
                                batch.append(v)
                                if len(batch) >= 512:
                                    w.write_table(
                                        pa.Table.from_pylist(batch, schema=schema)
                                    )
                                    batch.clear()
                                    if check_room:
                                        check_room()
            if batch:
                w.write_table(pa.Table.from_pylist(batch, schema=schema))
        tmp.replace(dest)

    (directory / "normalization_issues.json").write_text(
        json.dumps(issues, indent=2) + "\n"
    )
