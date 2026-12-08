"""Report storage, checksums, corpus coverage and leakage from the local snapshot."""

import collections
import contextlib
import json
import shutil
import sqlite3
import subprocess

from common import DATA, MAN, META, atomic, now, state, writer


def statistics() -> dict:
    registry = json.loads((MAN / "registry.json").read_text())
    assets = state()
    verified = {
        r["sha256"]: r for r in assets.values() if r.get("validation") == "verified"
    }
    summary = dict(
        generated=now(),
        datasets_by_status=dict(
            collections.Counter(d["acquisition_status"] for d in registry)
        ),
        assets_by_status=dict(
            collections.Counter(a.get("status") for a in assets.values())
        ),
        validation=dict(
            collections.Counter(a.get("validation") for a in assets.values())
        ),
        acquired_bytes=sum(
            a.get("downloaded_bytes", 0)
            for a in assets.values()
            if a.get("status") == "acquired"
        ),
        unique_raw_bytes=sum(
            {
                a["sha256"]: a["archive_bytes"]
                for a in assets.values()
                if a.get("status") == "acquired"
            }.values()
        ),
        extracted_bytes=sum(r.get("extracted_bytes", 0) for r in verified.values()),
        verified_unique_assets=len(verified),
        duplicate_assets=sum(a.get("status") == "acquired" for a in assets.values())
        - len({a["sha256"] for a in assets.values() if a.get("status") == "acquired"}),
        partial_bytes=sum(
            p.stat().st_size for p in (DATA / "quarantine").glob("*.part")
        ),
        dataset_disk_bytes=int(
            subprocess.check_output(["du", "-sk", str(DATA)]).split()[0]
        )
        * 1024,
        disk_free_bytes=shutil.disk_usage(DATA).free,
        failures=[
            dict(
                asset=k,
                status=a.get("status"),
                validation=a.get("validation"),
                reason=a.get("error") or a.get("validation_error"),
            )
            for k, a in assets.items()
            if a.get("status") != "acquired" or a.get("validation") != "verified"
        ],
    )
    checksum_kinds = collections.Counter()
    for d in registry:
        for a in d["assets"]:
            r = a["acquisition"]
            if r.get("status") != "acquired":
                continue
            if a.get("sha256") and a["sha256"] == r.get("sha256"):
                checksum_kinds["publisher_archive_sha256"] += 1
            elif a.get("md5") and r.get("validation") == "verified":
                checksum_kinds["publisher_archive_md5_and_local_sha256"] += 1
            elif (
                a.get("payload_sha256") or a.get("publisher_uncompressed_sha256")
            ) and r.get("validation") == "verified":
                checksum_kinds["publisher_uncompressed_sha256"] += 1
            else:
                checksum_kinds["local_sha256"] += 1
    summary["checksum_basis"] = dict(checksum_kinds)
    summary["catalog_only"] = [
        d["dataset_id"] for d in registry if d["acquisition_status"] == "catalog_only"
    ]
    path = META / "quality.sqlite"
    if path.exists():
        with contextlib.closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as c:

            def scalar(sql):
                return c.execute(sql).fetchone()[0]

            summary.update(
                records=scalar("SELECT count(*) FROM sample"),
                unique_samples=scalar("SELECT count(DISTINCT hash) FROM sample"),
                duplicate_records=scalar(
                    "SELECT count(*)-count(DISTINCT hash) FROM sample"
                ),
                near_duplicate_extra_hashes=scalar(
                    "SELECT coalesce(sum(n-1),0) FROM (SELECT count(DISTINCT hash) n FROM sample WHERE near IS NOT NULL GROUP BY near)"
                ),
                conflicting_label_hashes=scalar("SELECT count(*) FROM conflict"),
                leakage_flagged_records=scalar(
                    "SELECT count(*) FROM sample WHERE leak"
                ),
                original_cross_split_hashes=scalar(
                    "SELECT count(*) FROM (SELECT hash FROM sample GROUP BY hash HAVING count(DISTINCT split)>1)"
                ),
                original_cross_split_clone_groups=scalar(
                    "SELECT count(*) FROM (SELECT near FROM sample WHERE near IS NOT NULL GROUP BY near HAVING count(DISTINCT split)>1)"
                ),
                official_mirror_ids_compared=scalar(
                    "SELECT count(*) FROM (SELECT id FROM agreement GROUP BY id HAVING count(*)=2)"
                ),
                languages=dict(
                    c.execute("SELECT language,count(*) FROM sample GROUP BY language")
                ),
                labels={
                    str(k): n
                    for k, n in c.execute(
                        "SELECT CASE WHEN label=1 THEN 'positive' WHEN label=0 THEN 'negative' ELSE 'unknown' END,count(*) FROM sample GROUP BY 1"
                    )
                },
                cwes=dict(
                    c.execute(
                        "SELECT cwe,count(*) FROM cwe GROUP BY cwe ORDER BY count(*) DESC,cwe"
                    )
                ),
                family_holdout=dict(
                    c.execute("SELECT split,count(*) FROM chosen GROUP BY split")
                ),
                per_dataset=dict(
                    c.execute("SELECT dataset,count(*) FROM sample GROUP BY dataset")
                ),
            )
    return summary


if __name__ == "__main__":
    with writer():
        report = statistics()
        atomic(META / "statistics.json", json.dumps(report, indent=2) + "\n")
        print(json.dumps(report, indent=2))
