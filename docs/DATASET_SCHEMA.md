# Normalized training record, version 1.0

The Parquet file contains one occurrence of an upstream function or supported source file. Multiple releases and distributions can contain the same bytes. The source hash identifies byte-identical content across records. The sample identifier identifies an occurrence within a particular dataset artifact. See [the machine-readable schema](../config/sample-v1.0.schema.json).

| Field | Meaning |
| --- | --- |
| `schema_version` | String `1.0` |
| `sample_id` | Hexadecimal SHA-256 of dataset ID, raw artifact SHA-256 and source locator, separated by NUL |
| `dataset_id` | Foreign key to the dataset registry |
| `project_id` | Upstream project when available, otherwise a conservative source-family or suite group |
| `language` | Publisher language for functions, or source-extension mapping for files. C/C++ headers can be ambiguous |
| `source_path` | Archive-relative member name or a structured data filename and original function ID |
| `source_hash` | SHA-256 of file bytes, or of the upstream function string encoded as UTF-8 |
| `label` | Boolean publisher annotation. Null means unknown or insufficient evidence |
| `cwe_ids` | Annotated or path-associated CWE categories. For a negative benchmark result these can name the weakness being tested |
| `cve_ids` | Explicit CVE identifiers from a matched SARD case, where available |
| `split` | Original train, validation or test membership. Null if the publisher supplies none |
| `label_confidence` | Nullable number between zero and one. Uncalibrated upstream labels have null confidence |
| `provenance` | Raw path and SHA-256, optional extracted store, upstream ID, source commit and label source |
| `license` | Publisher terms or null when unresolved |
| `analysis_evidence` | Line annotations, verification properties and quality flags. These are audit fields |

## Label interpretation

CodeXGLUE and Devign use their published binary target. The importer compares original IDs with Microsoft's partition lists. It also checks the function hash, project, commit, label and split wherever the original corpus and Hugging Face records overlap. These labels can contain errors. OWASP records join benchmark test filenames with their expected-results CSV. Both positive and negative results retain their target CWE. [Microsoft defect-detection task](https://github.com/microsoft/CodeXGLUE/tree/main/Code-Code/Defect-detection) · [OWASP Benchmark](https://owasp.org/projects/benchmark/)

In SARD, a file-level positive means a matched finding identifies a location in the file. One file can contain both good and bad functions. An explicit fix or passing case is negative for its annotated target. Absence of a finding leaves the label unknown. XML joins require an exact path or a unique basename. SARIF joins use physical locations and available artifact hashes. SV-COMP property verdicts are retained as evidence for explicitly matched inputs. A verification property can describe a requirement unrelated to vulnerability classification.

The published Juliet Java 1.3 manifest has an unmatched closing tag. Recovery accepts complete XML testcase elements that parse independently, checks their file mappings and records the fragment origin in provenance. The log records the number accepted and skipped. The CWE 2.11 XML uses the XHTML prefix without declaring it. The derived parser supplies the XHTML namespace for that release. All publisher bytes retain their original hashes.

## Duplicates, leakage and splits

The original `split` field remains available even where upstream partitions share examples. Exact duplicates share a source hash. The lexical fingerprint identifies a subset of near duplicates with equivalent normalized tokens, repeated-identifier patterns and literal substitutions. It is language-scoped and limited to sources up to 2,000,000 bytes with at least twelve tokens. Semantically equivalent rewrites can escape detection. Generated symbols, comments and filenames can disclose benchmark answers, so the importer flags recognized patterns and large, uninspected sources.

The separate holdout groups whole projects and source families. Groups sharing an exact hash or lexical fingerprint belong to one component. Components get deterministic assignments weighted toward an 80/10/10 train/test/validation target. The number and size of independent components determine the realized ratios. The holdout includes labeled, inspected rows without detected answer cues, with one representative per exact hash and per available clone fingerprint. Conflicting label groups are excluded. The table contains both derived and original membership for each admitted sample.

The statistics file counts languages, CWEs and labels over all normalized occurrences. A file can contribute to multiple CWE categories. Unique samples count distinct source hashes. Duplicate records are occurrences beyond the first copy of each hash. The near-duplicate count measures additional distinct hashes within lexical clusters.
