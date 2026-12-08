import contextlib
import hashlib
import http.server
import io
import json
import os
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/datasets"))
import archive
import yaml
from common import CapacityError, digest
from normalize import record
from schema import lexical, validate_record
from transport import transfer


class Allow:
    limit = 100_000_000

    def check(self, n, charge=False):
        pass

    def refund(self, n):
        pass


class HTTP(http.server.BaseHTTPRequestHandler):
    content = b"abcdef" * 10000

    def do_GET(self):
        if self.path == "/alias":
            self.send_response(302)
            self.send_header("Location", "/data")
            self.end_headers()
            return
        if self.path == "/retry" and not self.server.retried:
            self.server.retried = True
            self.send_response(429)
            self.send_header("Retry-After", "1")
            self.end_headers()
            return
        offset = 0
        if self.path != "/full" and "Range" in self.headers:
            offset = int(self.headers["Range"][6:-1])
        self.send_response(206 if offset else 200)
        self.send_header("ETag", '"v1"')
        self.send_header("Content-Length", str(len(self.content) - offset))
        if offset:
            self.send_header(
                "Content-Range",
                f"bytes {offset}-{len(self.content) - 1}/{len(self.content)}",
            )
        self.end_headers()
        self.wfile.write(self.content[offset:])

    def log_message(self, *args):
        pass


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    @contextlib.contextmanager
    def server(self):
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), HTTP)
        s.retried = False
        t = threading.Thread(target=s.serve_forever, daemon=True)
        t.start()
        try:
            yield f"http://127.0.0.1:{s.server_port}"
        finally:
            s.shutdown()
            s.server_close()
            t.join()

    def test_transport(self):
        with (
            self.server() as base,
            patch("transport.log"),
            patch("transport.time.sleep") as sleep,
        ):
            for endpoint in ("alias", "data", "full", "retry"):
                p = self.root / (endpoint + ".part")
                p.write_bytes(HTTP.content[:29])
                u = base + "/" + endpoint
                p.with_suffix(".http").write_text(
                    json.dumps(dict(url=u, validator='"v1"'))
                )
                transfer(u, p, Allow(), "fixture", len(HTTP.content))
                self.assertEqual(p.read_bytes(), HTTP.content)
            sleep.assert_called_once_with(1)

    def test_paths_and_links(self):
        for bad in (
            "../out",
            "folder/../../escape",
            "/outside",
            "C:\\outside",
            "dir\\..\\bad",
            "\\\\server\\share",
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                archive.checked_name(bad)
        src = self.root / "case.tar"
        with tarfile.open(src, "w") as t:
            link = tarfile.TarInfo("unsafe")
            link.type = tarfile.SYMTYPE
            link.linkname = "/etc"
            t.addfile(link)
            file = tarfile.TarInfo("unsafe/child")
            file.size = 3
            t.addfile(file, io.BytesIO(b"abc"))
        out = self.root / "db"
        stats = archive.extract(src, out, {}, Allow())
        self.assertEqual(stats["omitted_special"], 1)
        with contextlib.closing(sqlite3.connect(out)) as c:
            self.assertEqual(archive.read_member(c, "unsafe/child", 5), b"abc")
        self.assertFalse((self.root / "unsafe").exists())

    def test_zip_traversal_and_limit(self):
        for name in ("../escape", "large"):
            p = self.root / (name.split("/")[-1] + ".zip")
            with zipfile.ZipFile(p, "w") as z:
                z.writestr(name, b"data")
            budget = Allow()
            budget.limit = 3 if name == "large" else 1000
            with self.assertRaises((ValueError, CapacityError)):
                archive.extract(p, self.root / (p.name + ".sqlite"), {}, budget)

    def test_crc_and_checksum(self):
        p = self.root / "files.zip"
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("file", b"ABCDEF")
        original = digest(p)
        p.write_bytes(p.read_bytes().replace(b"ABCDEF", b"XBCDEF", 1))
        self.assertNotEqual(digest(p), original)
        with self.assertRaises(zipfile.BadZipFile):
            archive.extract(p, self.root / "db", {}, Allow())

    def test_schema(self):
        r = {"sha256": "a" * 64, "local_path": "a/b"}
        s = dict(
            source_path="func",
            data=b"int x;",
            sha="b" * 64,
            label=None,
            project_id="project",
            language="C",
        )
        obj, _, _ = record({"id": "fixture"}, r, s)
        self.assertIsNone(obj["label"])
        for k, v in [
            ("label", 0),
            ("schema_version", "2.0"),
            ("split", "bad"),
            ("cwe_ids", ["bogus"]),
        ]:
            with self.assertRaises(ValueError):
                validate_record(dict(obj, **{k: v}))
        self.assertEqual(
            lexical(b"int x(int a){ return a + 1; }", "C"),
            lexical(b"int y(int b){ /* comment */ return b+2; }", "C"),
        )

    def test_holdout_component_and_conflict_rules(self):
        from quality import publish_splits

        with sqlite3.connect(":memory:") as c:
            c.execute(
                "CREATE TABLE sample(id,dataset,project,hash,near,label,split,language,leak)"
            )
            rows = [
                ("a", "x", "first", "h1", "n1", 1, "test", "C", 0),
                ("b", "x", "second", "h1", "n1", 1, "train", "C", 0),
                ("c", "y", "other", "h2", "n1", 1, None, "C", 0),
                ("d", "x", "first", "h3", "n3", 0, "train", "C", 0),
                ("e", "y", "second", "h3", "n4", 1, "test", "C", 0),
                ("f", "z", "third", "h4", "n5", 1, "train", "C", 1),
                ("g", "z", "fourth", "h5", "n6", 0, "test", "C", 0),
            ]
            c.executemany("INSERT INTO sample VALUES (?,?,?,?,?,?,?,?,?)", rows)
            publish_splits(c, self.root / "holdout.parquet")
            self.assertEqual(c.execute("SELECT count(*) FROM chosen").fetchone()[0], 2)
            self.assertEqual(
                c.execute(
                    "SELECT count(DISTINCT component) FROM split_group WHERE project IN ('first','second','other')"
                ).fetchone()[0],
                1,
            )
            self.assertEqual(
                c.execute(
                    "SELECT count(*) FROM chosen WHERE hash IN ('h3','h4')"
                ).fetchone()[0],
                0,
            )
            self.assertEqual(
                c.execute("SELECT split FROM sample WHERE id='b'").fetchone()[0],
                "train",
            )

    def test_normalized_snapshot_round_trip(self):
        import pyarrow.parquet as pq

        cfg = self.root / "config"
        cfg.mkdir()
        catalog = {
            "datasets": [
                dict(
                    id="owasp-python",
                    name="Fixture",
                    family="owasp",
                    official_url="https://example.org/project",
                    organization="fixture",
                    assets=[
                        dict(name="sources.zip", url="https://example.org/sources.zip")
                    ],
                )
            ]
        }
        (cfg / "datasets.yaml").write_text(yaml.safe_dump(catalog))
        raw = self.root / "datasets/raw/owasp/owasp-python/sources.zip"
        raw.parent.mkdir(parents=True)
        with zipfile.ZipFile(raw, "w") as z:
            z.writestr(
                "fixture/expectedresults-1.csv",
                "# header\nBenchmarkTest00001,example,false,22\n",
            )
            z.writestr(
                "fixture/testcode/BenchmarkTest00001.py",
                "def answer():\n    return 42\n",
            )
        h = digest(raw)
        (cfg / "content-lock.json").write_text(
            json.dumps({"owasp-python/sources.zip": h})
        )
        env = dict(os.environ, VULNX_DATASET_ROOT=str(self.root))

        def run(name, *args):
            result = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts/datasets" / (name + ".py")),
                    *args,
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            return result.stdout

        run("acquire", "--all")
        run("normalize")
        rec = pq.read_table(
            self.root / "datasets/normalized/samples.parquet"
        ).to_pylist()[0]
        validate_record(rec)
        self.assertIs(rec["label"], False)
        self.assertEqual(rec["cwe_ids"], ["CWE-22"])
        self.assertIsNone(rec["split"])
        self.assertIn("normalized_cache_hit", run("normalize"))
        summary = json.loads(run("stats"))
        self.assertEqual(summary["unique_samples"], 1)
        self.assertEqual(summary["labels"], {"negative": 1})

    def test_cli_manifest_recovery(self):
        with self.server() as u:
            cfg = self.root / "config"
            cfg.mkdir()
            url = u + "/data"
            h = hashlib.sha256(HTTP.content).hexdigest()
            catalog = {
                "datasets": [
                    dict(
                        id="fixture",
                        name="fixture",
                        family="nist",
                        official_url=url,
                        organization="test",
                        assets=[dict(name="data.txt", url=url, sha256=h)],
                    )
                ]
            }
            (cfg / "datasets.yaml").write_text(yaml.safe_dump(catalog))
            env = dict(os.environ, VULNX_DATASET_ROOT=str(self.root))

            def run(script, *args, success=True):
                res = subprocess.run(
                    [
                        sys.executable,
                        str(ROOT / "scripts/datasets" / (script + ".py")),
                        *args,
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode == 0, success, res.stdout + res.stderr)

            run("acquire", "--all")
            run("validate", "--all")
            run("acquire", "--resume")
            reg = json.loads(
                (self.root / "datasets/manifests/registry.json").read_text()
            )[0]
            self.assertEqual((reg["sha256"], reg["validation_status"]), (h, "verified"))
            events = [
                json.loads(l)
                for l in (self.root / "datasets/manifests/download_manifest.jsonl")
                .read_text()
                .splitlines()
            ]
            self.assertEqual(len(events), 2)
            path = self.root / reg["local_paths"][0]
            path.chmod(0o600)
            path.write_bytes(b"wrong")
            run("validate", "--all", success=False)
            self.assertEqual(
                json.loads(
                    (self.root / "datasets/manifests/registry.json").read_text()
                )[0]["validation_status"],
                "failed",
            )
            run("acquire", "--resume")
            self.assertEqual(digest(path), h)
            self.assertEqual(
                len(list((self.root / "datasets/quarantine").glob("*.damaged"))), 1
            )


if __name__ == "__main__":
    unittest.main()
