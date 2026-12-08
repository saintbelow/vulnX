# VulnX datasets

The local corpus supports static-analysis evaluation, defect classification and remediation research. Acquisition, validation, indexing and normalization run on the CPU. The pipeline uses Python 3.12, SQLite and Apache Arrow on the ARM64 Mac. It requires network access for acquisition. The remaining stages operate on local files.

## Reproduce the snapshot

Run from the workspace root. The environment used for this snapshot was CPython 3.12.11. The requirements file pins direct and transitive dependencies.

```sh
uv venv --python 3.12.11 .venv
uv pip sync --python .venv/bin/python requirements-datasets.txt
source .venv/bin/activate
python -m unittest discover -s tests -v
python scripts/datasets/acquire.py --all --concurrency 3
python scripts/datasets/validate.py --all
python scripts/datasets/index.py
python scripts/datasets/normalize.py
python scripts/datasets/stats.py
```

Use `python scripts/datasets/acquire.py --resume` after an interruption. Both acquisition modes recheck existing raw hashes and reuse verified assets. Use `--only codexglue-hf owasp-java` to select dataset identifiers, or `--only nvd` to select a family. Acquisition and validation return a nonzero status for selected failures or storage pauses. The other verified assets remain available for normalization.

The default dataset budget is 42,000,000,000 bytes. The independent filesystem reserve is 24,000,000,000 bytes. Acquisition and validation accept `--budget-gb` and `--reserve-gb`. The VM in SARD suite 113 alone contains a 48,123,688,960-byte expanded TAR stream, measured from its XZ index. It exceeds the default limit before accounting for its compressed archive.

## Files and provenance

| Path | Contents |
| --- | --- |
| `config/datasets.yaml` | Pinned catalog, publisher URLs, revisions, sizes and available publisher checksums |
| `config/content-lock.json` | SHA-256 of each accepted transport artifact |
| `datasets/raw/<family>/<id>/` | Immutable publisher bytes, stored read-only |
| `datasets/processed/members/<sha256>.sqlite` | Extracted member names, sizes, hashes and compressed data blocks |
| `datasets/quarantine/` | Partial transfers, rejected responses and unpublished extraction work |
| `datasets/manifests/registry.json` | Catalog entries, asset-level outcomes, provenance and local paths |
| `datasets/manifests/download_manifest.jsonl` | Chronological SQLite-backed acquisition and validation events |
| `datasets/checksums/SHA256SUMS` | Raw-file hashes with paths relative to the workspace root |
| `datasets/metadata/dataset_index.parquet` | One row per catalog entry with detailed assets serialized as JSON |
| `datasets/normalized/samples.parquet` | Typed source-file and function records |
| `datasets/splits/family_holdout.parquet` | Derived membership for a project- and clone-grouped evaluation |
| `datasets/metadata/weaknesses.parquet` | Versioned CWE definitions and available mitigations |
| `datasets/metadata/vulnerabilities.parquet` | CVEs, status, modification dates, descriptions and mapped CWEs by feed |
| `datasets/metadata/statistics.json` | Coverage, byte counts, distributions, duplicates, failures and available disk |
| `logs/acquisition.jsonl` | Transfers, retries, validation outcomes and normalization warnings |

Each raw SHA-256 addresses at most one extracted store. Its `member` table maps the archive path to the file's byte length, SHA-256 and ordered chunk hashes. The `chunk` table stores zlib-compressed bytes. `archive.members(connection, path)` streams the original bytes of one member. Open the SQLite database in read-only mode. Identical chunks share storage inside a store. A NIST/Zenodo mirror match also shares its raw inode and extracted store. Logical extracted bytes can therefore exceed physical disk consumption.

Archive member paths never become filesystem destinations. The extractor rejects absolute paths and parent traversal, enforces size and member-count limits, checks ZIP CRCs while streaming, and reads compressed TAR streams through their trailers. Links, sparse entries and special files are recorded in `omitted`. Original headers remain in the immutable archive. Nested data containers remain inert members. Registry validation covers the outer archive and its extracted regular members.

The catalog uses publisher-delivered Git tree snapshots at exact commits for OWASP and SV-COMP. It retrieves Hugging Face Parquet shards by revision and checks LFS SHA-256 values. Repository history, environments, build scripts and inference services are unnecessary. The Zenodo mirror can reuse the NIST Juliet bytes after matching Zenodo's byte count and MD5. Every acquired raw artifact also has a local SHA-256. [OWASP Benchmark](https://owasp.org/projects/benchmark/) · [SV-COMP repository](https://gitlab.com/sosy-lab/benchmarking/sv-benchmarks) · [CodeXGLUE dataset card](https://huggingface.co/datasets/google/code_x_glue_cc_defect_detection) · [Zenodo record](https://zenodo.org/records/4701387)

## Coverage and exclusions

The catalog includes NIST's listed SARD suites and documentation, the Ockham evaluation materials for SATE V and VI, both CodeXGLUE distributions and the linked Devign function corpus, both OWASP benchmarks, SV-COMP, historical and current full CWE XML catalogs, NVD CVE 2.0 annual and rolling feeds, the CPE dictionary and CPE match criteria. MITRE's named views are projections of the full taxonomy. NVD's rolling feeds overlap the annual feeds. Use dataset identifiers to select the relevant version and scope when counting CVEs or CWEs. [NIST SARD](https://samate.nist.gov/SARD/test-suites/) · [CWE releases](https://cwe.mitre.org/data/archive.html) · [NVD feeds](https://nvd.nist.gov/vuln/data-feeds)

Six SARD entries are catalog-only. Suites 29, 30, 32, 33 and 34 bundle vulnerability-triggering inputs. Suite 88 collects exploitable-overflow reproductions. Each catalog entry records its reason and publisher attribution. The bulk NVD HTML page returned HTTP 403 during discovery. The official public feed assets and checksum sidecars were accessible. Metadata snapshots have their own dates, preserved in the catalog.

The NIST archive for SARD suite 13 (Apache Lenya 2.0.4) matches the publisher's SHA-256 but lacks the ZIP end-of-central-directory record. Its raw bytes are retained and its validation failure excludes it from normalization. [Publisher record](https://samate.nist.gov/SARD/test-suites/13)

## Reading a result locally

```python
import pyarrow.parquet as pq

samples = pq.ParquetFile("datasets/normalized/samples.parquet")
print(samples.metadata.num_rows)
print(samples.schema_arrow)
for batch in samples.iter_batches(batch_size=128, columns=["dataset_id", "label", "split"]):
    print(batch.slice(0, 3).to_pylist())
    break
```

Source bytes and upstream partitions stay in their original archives. A single pointer switch publishes the normalized tables and holdout from one generation. See [the record schema](DATASET_SCHEMA.md) for label semantics, clone detection, recovery notes and split guarantees. Attribution and reuse terms are in [the license inventory](DATASET_LICENSES.md).

## Reproducibility limits

Keep the raw archives to reproduce an older snapshot when a publisher replaces a rolling feed. A fresh download is accepted only if it matches the pinned checksum and expected size. The locally measured acquisition byte count sums accepted asset payloads and excludes HTTP overhead, discarded partial transfers and hard-linked mirrors. Source-level language and label distributions use record occurrences, while the unique-sample count uses distinct source hashes.
