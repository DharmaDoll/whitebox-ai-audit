# 15 - Requirements Traceability

This table links the first implementation milestone to executable checks. It will grow with each milestone.

| Requirement | Implementation | Test or check |
|---|---|---|
| FR-DOC-001 | `whitebox_audit.cli`, `Makefile` | `test_module_help`, `make doctor` |
| FR-DOC-002 | `whitebox_audit.doctor.Doctor` | fake toolchain tests, real doctor run |
| FR-DOC-003 | optional CodeQL capability | `test_fake_toolchain_succeeds_with_optional_codeql_missing` |
| FR-DOC-004 | human and JSON renderers | `test_doctor_json_output`, real doctor run |
| FR-DOC-005 | `DoctorReport.exit_code` | `test_required_error_makes_report_not_ready` |
| FR-DOC-006 | read-only diagnostic commands | no-write test and command review |
| SEC-005 | `minimal_env` | `test_minimal_env_uses_allowlist` |
| SEC-008 | `run_command(..., shell=False)` | code review and fake executable integration tests |
| SEC-015 | `redact_output` | `test_redact_output_bounds_and_redacts` |
| SEC-SC-001 | exact direct/build pins and 72-hour cooldown | `SC-DECLARED-DEPS`, `SC-DEPENDENCY-COOLDOWN` |
| SEC-SC-002 | approved registry/artifact sources and SHA-256 lock records | supply-chain source/hash tests |
| SEC-SC-003 | offline lock freshness and schema gate | `make supply-chain` |
| SEC-SC-004 | project-file confinement | `test_lock_symlink_outside_project_is_rejected` |
| SEC-SC-005 | executable provenance | fake toolchain executable SHA-256 assertion |
| SEC-SC-006 | CycloneDX harness inventory | `make sbom` and JSON structure check |
| FR-TGT-001/002/003 | `PrepareController`, `validate_target_root` | target relationship and CLI tests |
| FR-TGT-004/005 | content fingerprint and hardened Git metadata | deterministic/Git tests |
| FR-TGT-006/007 | directory-FD traversal, no-follow opens, before/after hash | symlink and no-write tests |
| FR-TGT-008 | staged canonical run persistence | persistence, overwrite, failure-cleanup tests |
| SEC-002/003 | target text remains data; no target execution | malicious fixture prepare test |
| SEC-006/007 | symlink/mount/path confinement | path, symlink, device boundary tests |
| FR-SCN-001/002 | `Scanner` protocol and Semgrep adapter | argv/ruleset and fake scanner integration tests |
| FR-SCN-003 | raw SARIF and `ScannerRun` persistence | success/failure/timeout/skipped tests |
| FR-SCN-004 | defensive SARIF parser | realistic, optional-field, multiple-run, external-URI fixtures |
| FR-SCN-005 | visible scanner/SARIF failures | exit 5/6 and final run-state tests |
| FR-SCN-006 | operator SARIF ingestion | ingest path/provenance/symlink tests |
| FR-SCN-009 | stable Evidence fingerprint and atomic deduplication | Evidence store merge/corruption/target-mismatch tests |
| SEC-005/008/015 | minimal env, argument arrays, redaction | fake scanner argv/log tests |
| SEC-003 | no target lifecycle execution | scanner adapter command review and fixture tests |
| SEC-007 | target mutation detection | malicious fake scanner mutation test |
| FR-INV-001/002 | `RunRecordStore.add_invariant_document`, strict JSON/YAML loader | operator Evidence, unknown field/schema, duplicate key/tag/symlink tests |
| FR-HYP-001/002/003 | `RunRecordStore.add_hypothesis_document` | required field, dangling/cross-role Evidence, CLI workflow tests |
| FR-HYP-004 | immutable content-derived IDs and append-only JSONL policy | repeat import and collision/revision tests |
| FR-NAV-001 (`show-evidence`) | `evidence list`, `show-evidence`, invariant/hypothesis list CLI | human/JSON CLI integration tests |
| FR-FND-001/002/003 | `FindingStatus`, `transition_finding` | invalid transition, not-proved, proved, static-trace gate tests |
| SEC-009 | strict relative `EvidenceLocation` and run confinement | absolute path, symlink input, target fingerprint mismatch tests |


## 2026-11 source-review acceptance

| Requirement | Implementation | Verification |
| --- | --- | --- |
| SR-01 No Git filter execution | target.py native reference reading | test_git_clean_filter_is_never_executed |
| SR-02 One content manifest | Inventory.files, source.py | test_manifest_source_bounds_hash_and_symlink_swap; reports/work regression |
| SR-03 Offline isolated scanners | container_runner.py, scanners/profile.py | Docker argv tests; two explicit real-scanner tests |
| SR-04 Visible malformed/partial/failing scans | SARIF + Gitleaks/Trivy adapters, summary | test_wrong_results_type_cannot_be_a_clean_scan; test_scanner_failures_are_not_clean_results |
| SR-05 Immutable evidence and concurrent writers | evidence_store.py, locking.py | collision/idempotency/lock tests |
| SR-06 Source observations distinct from assertions | source.py add_source_evidence | Quick Start CLI flow + secret non-persistence tests |
| SR-07 Legacy read-only and verifier model gate | schema v2, require_current_run, transition_finding | legacy mutation rejection; matching-case/oracle tests |
| SR-08 Vulnerable/fixed/control evaluation | examples/billing, external expectations.json | test_real_vulnerable_and_fixed: rule/path/line + safe controls |
| SR-09 Focused dataflow and safe CI | baseline.yaml, check.yml | test_real_ci_and_taint_rules: Semgrep taint + zizmor CI |
| SR-10 No automatic target install or runtime | manifest snapshots and fixed command builders | scanner argument tests; sample source-only contracts |

`make check` skips real scanners explicitly; `make scanner-test` runs them and fails
when tools/DB/Docker are unavailable. See the recorded results for the actual tested
environment. The hosted GitHub workflow requires a later push/run to verify its runner.
