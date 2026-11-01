# Source-review implementation and security contract

This slice implements source investigation for internal security reviewers. It does
not launch the target application, execute target installation/build/test scripts,
run PoCs, integrate ModelForge, orchestrate agents, or produce verified Findings.
The repository's longer-term runtime/verifier roadmap remains deferred.

## Deterministic boundary

`prepare` uses descriptor-based traversal and SHA-256 content fingerprints, with
limits on file count, bytes and traversal time. `inventory.json` schema v2 contains
`files[{path,sha256,size}]`. `reports/` and `work/` inside a target are now included;
these names are not assumed to be harness output. VCS/dependency/generated/cache
exclusions remain explicit in inventory and summary. Symlinks are recorded but not
followed into scanner inputs. Git HEAD/loose/packed refs are read as data; no target
Git command is invoked. Git commit is advisory, Git tree/dirty are unknown (`null`).
The native content fingerprint is the source identity.

Scanners receive private, temporary, verified copies of their applicable manifest
files. There is no Git metadata in those copies. They never mount the live target,
Docker socket, user home, or credential directories. Mounts are read-only, root FS
is read-only, network is `none`, UID/GID is non-root, capabilities are dropped,
no-new-privileges is set, pids=128, CPUs=2, memory=2GiB (Trivy 4GiB), wall time=300s,
and combined stdout/stderr is capped at 16MiB while streaming. Docker uses
`--pull never`. Timeout/output overflow kills the client and removes the named
container. Interrupt cleanup also attempts removal. A process/host crash cannot
guarantee cleanup; operators must check abandoned containers/private input copies.

Trivy 0.65.0 opens its Bolt DB for writing even for an offline scan. Its image's
`/bin/sh` executes a constant harness-controlled command to copy the read-only DB
into a bounded tmpfs, compare the copy, then `exec trivy "$@"`. Target values are
never interpolated into shell text. The host still invokes argv with `shell=False`.
Only Dockerfile and Kubernetes misconfiguration analyzers are enabled; Terraform,
Helm and downloaded modules are outside this initial profile.

Setup is the separate, explicitly networked operation. Official images are pinned
by digest in `config/scanners.json`; config and rules hashes are captured per tool.
DB SHA-256 and metadata are captured per run and checked before/after use. The
installed DB snapshot is reused until an explicit `--refresh-db`; save the old cache
if you need to reproduce old runs after refreshing. DB updates may change findings,
so online update tests are separate from offline snapshot acceptance. Images and
DBs are external analysis inputs, not assurances that a finding is exploitable.

## Scanner configuration and evidence

- Semgrep scans a focused harness-owned JS/TS/Python rule set, disables git ignores,
  inline suppression and target ignore files, and has strict parse handling. The
  pinned version uses its documented-as-internal ignore override; update testing
  must cover this option. No registry config, local build or autofix is enabled.
- zizmor runs offline with strict collection, all-input collection, no config,
  no ignores, and the auditor persona. No GitHub API token is provided. Online-only
  audits do not run.
- Gitleaks scans directories, not history, with harness config extending its bundled
  rules, full redaction, a trusted empty ignore file, and inline allow suppression
  disabled. Secret/Match/Author/etc fields are discarded before serialization.
- Trivy reads selected lockfiles/YAML/Dockerfiles, ignores target config/ignore policy,
  disables telemetry and every update path exposed by the pinned CLI, and emits JSON
  converted to Evidence via a strict adapter. No dependency is installed. A YAML
  input need not actually be a Kubernetes document; input selection is not a claim
  that every YAML or dependency ecosystem was analyzed.

Scanner stdout/stderr are not persisted. Sanitized SARIF drops source snippets,
context regions and fixes; Gitleaks and Trivy retain selected fields only. Regex
redaction is conservative and cannot recognize every possible secret format.
Inspect source excerpts before externally sharing artifacts. Evidence claims and
source text remain untrusted data. LLM assertions are not scanner observations.

Malformed JSON, duplicate keys, non-finite constants, wrong runs/results shapes,
conflicting duplicate fingerprints and missing DBs fail visibly. Optional SARIF
fields remain supported; partial normalization/failed execution diagnostics produce
`degraded`. Scanner diagnostics do not silently become a successful zero-result scan.
Evidence writes reject same-ID changes to content, severity or provenance; exact
repetition is idempotent. Run and evidence file locks prevent concurrent lost writes.
A busy lock is an explicit rejection, not a wait of unknown duration.

Source navigation uses manifest membership, no-follow file descriptors and hashes.
It supports bounded source ranges and bounded literal search with truncation and
skip metadata. `evidence add-source` records observed byte hashes and a redacted
excerpt; its claim is generated, not a user-supplied vulnerability verdict.

## Compatibility and findings

New runs use schema 2. Schema-1 Evidence/Invariant/Hypothesis records can be listed
without rewriting. Any operation that mutates a legacy run requires a fresh prepare.
There is no implicit migration. Existing host Semgrep code remains a legacy/test
adapter; public CLI scan routes only to the container profile.

A `proved` model requires observations and a violated oracle. Promotion to `verified`
requires a matching VerificationCase ID, hypothesis and tree hash. These are model
integrity constraints, not an independent verifier implementation or authentication
of arbitrary Python objects. Source-review imports remain hypotheses.

## Tests and acceptance

`make check` runs supply-chain validation, formatter, Ruff, mypy and offline unit/
security tests. Fake adapters exercise every tool, malicious configs/ignore files,
malformed output, output/time limits, missing tools/DB, and secret non-persistence.
The real suite is explicit: `make scanner-test` after `make scanner-setup`.
It checks vulnerable vs fixed rule/path/line expectations, safe controls, real
JS/Python taint rules and zizmor on the harness CI workflow. The expectation manifest
lives outside both target variants. Current real tests use the installed recorded DB
snapshot; the artifact `reports/source-review-integration.json` records that snapshot.
GitHub Actions unit checks are automatic; scanner downloads and real integration run
only on explicit workflow_dispatch. Hosted CI has not been executed merely by adding
its workflow file; local tests and zizmor validate the checked-in configuration.


## Upstream contracts checked during implementation

CLI options were checked against the pinned containers and the official
[zizmor usage](https://docs.zizmor.sh/usage/),
[Gitleaks documentation](https://github.com/gitleaks/gitleaks), and
[Trivy filesystem reference](https://trivy.dev/docs/latest/guide/references/configuration/cli/trivy_filesystem/).
Sample lodash tarball hashes come from npm's published
[4.17.20 metadata](https://registry.npmjs.org/lodash/4.17.20) and
[4.18.1 metadata](https://registry.npmjs.org/lodash/4.18.1); no target package was installed.
