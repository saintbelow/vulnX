"""Join SARD annotations by exact path or an unambiguous basename."""

import io
import posixpath
import re
import sqlite3
from pathlib import PurePosixPath
from xml.etree.ElementTree import ParseError

from defusedxml import ElementTree as ET

from archive import members
from catalogs import Chunks, local
from common import log


def store_file(c: sqlite3.Connection, doc: str, node) -> None:
    reported = node.get("path", "").replace("\\", "/")
    if not reported:
        return
    exact = posixpath.normpath(posixpath.join(posixpath.dirname(doc), reported))
    matches = c.execute(
        "SELECT path FROM member WHERE path IN (?,?)", (exact, reported)
    ).fetchall()
    if not matches:
        matches = c.execute(
            "SELECT path FROM source_name WHERE base=? LIMIT 2",
            (PurePosixPath(reported).name,),
        ).fetchall()
    if len(matches) != 1:
        return
    for child in node:
        kind = local(child.tag)
        match = re.search(r"CWE[- ]?(\d+)", child.get("name", ""), re.I)
        if kind in {"flaw", "fix", "mixed"} and match:
            c.execute(
                "INSERT INTO annotation VALUES (?,?,?,?,?)",
                (matches[0][0], kind, "CWE-" + match[1], child.get("line"), doc),
            )


def recover_cases(c: sqlite3.Connection, doc: str) -> tuple[int, int]:
    """Some Juliet releases have stray closing tags. Admit only fully parsed testcase fragments."""
    recovered = skipped = 0
    fragment = None
    with io.BufferedReader(Chunks(members(c, doc))) as stream:
        while line := stream.readline(1024 * 1024):
            stripped = line.strip()
            if re.fullmatch(rb"<testcase(?:\s[^<>]*)?>", stripped):
                if fragment is not None:
                    skipped += 1
                fragment = bytearray(line)
                continue
            if fragment is None:
                continue
            fragment.extend(line)
            if len(fragment) > 4 * 1024 * 1024:
                skipped += 1
                fragment = None
            elif stripped == b"</testcase>":
                try:
                    node = ET.fromstring(bytes(fragment))
                except ParseError:
                    skipped += 1
                else:
                    for file in node.iter("file"):
                        store_file(c, doc + " (complete testcase fragment)", file)
                    recovered += 1
                fragment = None
    return recovered, skipped + int(fragment is not None)


def annotate(c: sqlite3.Connection) -> None:
    c.create_function("base", 1, lambda x: x.rsplit("/", 1)[-1], deterministic=True)
    c.executescript("""
        CREATE TEMP TABLE source_name AS SELECT path,base(path) AS base FROM member;
        CREATE INDEX temp.basename ON source_name(base);
        CREATE TEMP TABLE annotation(path TEXT, kind TEXT, cwe TEXT, line TEXT, document TEXT);
        CREATE INDEX temp.by_source ON annotation(path);
    """)
    for (doc,) in c.execute(
        "SELECT path FROM member WHERE lower(path)='manifest.xml' OR lower(path) LIKE '%/manifest.xml'"
    ):
        c.execute("SAVEPOINT annotations")
        try:
            with io.BufferedReader(Chunks(members(c, doc))) as stream:
                for _, node in ET.iterparse(stream, events=("end",)):
                    if local(node.tag) == "file":
                        store_file(c, doc, node)
                        node.clear()
                    elif local(node.tag) == "testcase":
                        node.clear()
        except ParseError as exc:
            c.execute("ROLLBACK TO annotations")
            recovered, skipped = recover_cases(c, doc)
            log(
                "malformed_manifest",
                doc,
                reason=str(exc),
                recovered_cases=recovered,
                skipped_cases=skipped,
            )
        finally:
            c.execute("RELEASE annotations")


def sarif(c: sqlite3.Connection) -> None:
    """Use publisher findings only at locations linked to an archived source artifact."""
    import json
    from urllib.parse import unquote
    from archive import read_member

    c.executescript("""
        CREATE TEMP TABLE sarif_result(path TEXT,kind TEXT,cwe TEXT,line INTEGER,doc TEXT,cves TEXT);
        CREATE INDEX temp.sarif_path ON sarif_result(path);
    """)
    for doc, size in c.execute(
        "SELECT path,size FROM member WHERE lower(path) LIKE '%.sarif'"
    ):
        if size > 8_000_000:
            log("annotation_size_limit", doc, bytes=size)
            continue
        try:
            report = json.loads(read_member(c, doc, 8_000_000))
        except (ValueError, UnicodeError) as exc:
            log("invalid_sarif", doc, error=str(exc))
            continue
        for run in report.get("runs", []):
            art = run.get("artifacts", [])
            properties = run.get("properties", {})
            case_cves = [
                v
                for v in properties.get("cves", [])
                if isinstance(v, str) and re.fullmatch(r"CVE-\d{4}-\d{4,}", v)
            ]
            for result in run.get("results", []):
                kind = result.get("kind", "fail")
                cwe = result.get("ruleId", "")
                if kind not in ("fail", "pass") or not re.fullmatch(r"CWE-\d+", cwe):
                    continue
                for loc in result.get("locations", []):
                    physical = loc.get("physicalLocation", {})
                    location = physical.get("artifactLocation", {})
                    i = location.get("index")
                    item = art[i] if type(i) is int and 0 <= i < len(art) else {}
                    uri = location.get("uri") or item.get("location", {}).get("uri")
                    if not uri:
                        continue
                    name = posixpath.normpath(
                        posixpath.join(posixpath.dirname(doc), unquote(uri))
                    )
                    row = c.execute(
                        "SELECT sha256 FROM member WHERE path=?", (name,)
                    ).fetchone()
                    if (
                        row is None
                        or item.get("hashes", {}).get("sha-256", row[0]).lower()
                        != row[0]
                    ):
                        continue
                    c.execute(
                        "INSERT INTO sarif_result VALUES (?,?,?,?,?,?)",
                        (
                            name,
                            "flaw" if kind == "fail" else "fix",
                            cwe,
                            physical.get("region", {}).get("startLine"),
                            doc,
                            json.dumps(case_cves),
                        ),
                    )


def verification_tasks(c: sqlite3.Connection) -> None:
    """Retain SV-COMP property verdicts for explicit, locally present task inputs."""
    import yaml
    from archive import read_member

    c.executescript("""
        CREATE TEMP TABLE verdict(path TEXT, property TEXT, expected INTEGER, task TEXT);
        CREATE INDEX temp.verdict_path ON verdict(path);
    """)
    for doc, size in c.execute(
        "SELECT path,size FROM member WHERE lower(path) LIKE '%.yml'"
    ):
        if size > 65536:
            continue
        try:
            obj = yaml.load(read_member(c, doc, 65536), Loader=yaml.CSafeLoader)
        except yaml.YAMLError:
            continue
        if not isinstance(obj, dict) or not isinstance(obj.get("properties"), list):
            continue
        inputs = obj.get("input_files")
        inputs = [inputs] if isinstance(inputs, str) else inputs
        if not isinstance(inputs, list):
            continue
        for source in inputs:
            if not isinstance(source, str):
                continue
            path = posixpath.normpath(posixpath.join(posixpath.dirname(doc), source))
            if not c.execute("SELECT 1 FROM member WHERE path=?", (path,)).fetchone():
                continue
            for prop in obj["properties"]:
                if (
                    not isinstance(prop, dict)
                    or type(prop.get("expected_verdict")) is not bool
                ):
                    continue
                name = prop.get("property_file")
                if isinstance(name, str):
                    c.execute(
                        "INSERT INTO verdict VALUES (?,?,?,?)",
                        (path, name, int(prop["expected_verdict"]), doc),
                    )
