"""Version 1.0 source record and bounded lexical clone fingerprint."""

import hashlib
import re
from typing import Any

import pyarrow as pa

PROVENANCE = pa.struct(
    [
        (x, pa.string())
        for x in (
            "archive",
            "archive_sha256",
            "member_store",
            "upstream_id",
            "commit",
            "label_source",
        )
    ]
)
SCHEMA = pa.schema(
    [
        ("schema_version", pa.string()),
        ("sample_id", pa.string()),
        ("dataset_id", pa.string()),
        ("project_id", pa.string()),
        ("language", pa.string()),
        ("source_path", pa.string()),
        ("source_hash", pa.string()),
        ("label", pa.bool_()),
        ("cwe_ids", pa.list_(pa.string())),
        ("cve_ids", pa.list_(pa.string())),
        ("split", pa.string()),
        ("label_confidence", pa.float64()),
        ("provenance", PROVENANCE),
        ("license", pa.string()),
        ("analysis_evidence", pa.list_(pa.string())),
    ]
)
HEX = re.compile(r"[0-9a-f]{64}")
CWE = re.compile(r"(?i)\bCWE[-_ ]?(\d+)\b|(?i:\bCWE)(\d+)_")
LEAK = re.compile(
    rb"(?i)\b(?:CWE[-_ ]?\d+|(?:POTENTIAL |INCIDENTAL )?FLAW\b|FIX:\s|good(?:G2B|B2G)|OMIT(?:GOOD|BAD)|vuln-code|safe-code)|\b(?:good|bad)\s*\("
)
TOKEN = re.compile(
    rb"""//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[a-zA-Z_$][\w$]*|\d+(?:\.\d+)?|[^\s]"""
)
KEYWORDS = set(
    b"if else while for do break case switch default return continue include define const void int unsigned long char float double struct class def import from try catch except finally public private static new delete null nullptr None True False true false sizeof assert throw throws".split()
)


def lexical(data: bytes, language: str) -> str | None:
    """Type-2 clone candidates share all normalized tokens; identifiers keep equality patterns."""
    if len(data) > 2_000_000:
        return None
    if language == "Python":
        # Preserve Python indentation; retain comments to avoid stripping '#' inside strings.
        data = re.sub(
            rb"(?m)^([ \t]+)",
            lambda m: b"__indent" + str(len(m[1].expandtabs(8))).encode() + b" ",
            data,
        )
    names = {}
    h = hashlib.sha256(language.encode())
    n = 0
    for m in TOKEN.finditer(data):
        token = m[0]
        if token.startswith((b"//", b"/*")) and language != "Python":
            continue
        if token[:1] in (b"'", b'"'):
            token = b"$str"
        elif token[:1].isdigit():
            token = b"$number"
        elif (
            token[:1].isalpha() or token[:1] in (b"_", b"$")
        ) and token not in KEYWORDS:
            token = names.setdefault(token, str(len(names)).encode())
        h.update(token + b"\0")
        n += 1
    return h.hexdigest() if n >= 12 else None


def validate_record(r: dict[str, Any]) -> None:
    if set(r) != set(SCHEMA.names) or r["schema_version"] != "1.0":
        raise ValueError("schema version or fields")
    if not all(
        isinstance(r[k], str) and r[k]
        for k in ("dataset_id", "project_id", "source_path", "language")
    ):
        raise ValueError("missing identity")
    if not all(
        isinstance(r[k], str) and HEX.fullmatch(r[k])
        for k in ("sample_id", "source_hash")
    ):
        raise ValueError("invalid SHA-256")
    if r["label"] is not None and type(r["label"]) is not bool:
        raise ValueError("label must be Boolean or null")
    if r["split"] not in (None, "train", "validation", "test"):
        raise ValueError("unexpected split")
    conf = r["label_confidence"]
    if conf is not None and (type(conf) not in (float, int) or not 0 <= conf <= 1):
        raise ValueError("invalid confidence")
    for k, pattern in (("cwe_ids", r"CWE-\d+"), ("cve_ids", r"CVE-\d{4}-\d{4,}")):
        if not isinstance(r[k], list) or not all(
            re.fullmatch(pattern, v) for v in r[k]
        ):
            raise ValueError(k)
    if (
        not isinstance(r["provenance"], dict)
        or not r["provenance"].get("archive")
        or not HEX.fullmatch(r["provenance"].get("archive_sha256", ""))
    ):
        raise ValueError("missing provenance")
    if not isinstance(r["analysis_evidence"], list) or any(
        not isinstance(v, str) for v in r["analysis_evidence"]
    ):
        raise ValueError("invalid analysis evidence")
    if r["license"] is not None and not isinstance(r["license"], str):
        raise ValueError("invalid license")
