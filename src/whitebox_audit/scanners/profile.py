"""Four deterministic tools over one manifest, in isolated offline containers."""

from __future__ import annotations

import hashlib
import json
import secrets
import tempfile
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

from whitebox_audit.container_runner import run_container
from whitebox_audit.errors import ExitCode, WhiteboxAuditError
from whitebox_audit.evidence_store import write_evidence_jsonl
from whitebox_audit.locking import exclusive_lock
from whitebox_audit.models import SCHEMA_VERSION, ManifestFile, RunStatus
from whitebox_audit.prepare import atomic_write_json, format_timestamp
from whitebox_audit.redaction import redact_json, redact_text
from whitebox_audit.sarif import normalize_sarif, strict_json, validate_sarif_structure
from whitebox_audit.scan import (
    load_audit_run,
    load_target,
    require_current_run,
    resolve_run_directory,
)
from whitebox_audit.source import assert_target_unchanged, manifest_files, read_manifest_file
from whitebox_audit.tool_setup import TOOLS, ToolSpec, db_fingerprint, file_hash, tool_specs

SOURCE_EXTENSIONS = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
LOCKFILES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "Pipfile.lock",
    "uv.lock",
    "go.sum",
    "Cargo.lock",
    "Gemfile.lock",
    "composer.lock",
    "packages.lock.json",
}


def applicable_files(tool: str, files: tuple[ManifestFile, ...]) -> tuple[ManifestFile, ...]:
    def included(path: Path) -> bool:
        if tool == "semgrep":
            return path.suffix in SOURCE_EXTENSIONS
        if tool == "zizmor":
            return (
                path.as_posix().startswith(".github/workflows/")
                and path.suffix in {".yml", ".yaml"}
            ) or path.name in {"action.yml", "action.yaml"}
        if tool == "trivy":
            return (
                path.name in LOCKFILES
                or path.name == "Dockerfile"
                or path.name.startswith("Dockerfile.")
                or path.suffix in {".yaml", ".yml"}
            )
        return True

    return tuple(entry for entry in files if included(Path(entry.path)))


def scanner_arguments(tool: str) -> tuple[str, ...]:
    if tool == "semgrep":
        return (
            "semgrep",
            "scan",
            "--config",
            "/rules",
            "--metrics",
            "off",
            "--disable-version-check",
            "--disable-nosem",
            "--no-git-ignore",
            "--x-ignore-semgrepignore-files",
            "--no-rewrite-rule-ids",
            "--strict",
            "--jobs",
            "2",
            "--max-target-bytes",
            "134217728",
            "--sarif",
            "--",
            "/src",
        )
    if tool == "zizmor":
        return (
            "--offline",
            "--strict-collection",
            "--no-config",
            "--no-ignores",
            "--collect",
            "all",
            "--persona",
            "auditor",
            "--no-exit-codes",
            "--format",
            "sarif",
            "--no-progress",
            "/src",
        )
    if tool == "gitleaks":
        return (
            "dir",
            "--config",
            "/config/gitleaks.toml",
            "--gitleaks-ignore-path",
            "/config/empty.ignore",
            "--ignore-gitleaks-allow",
            "--redact=100",
            "--report-format",
            "json",
            "--report-path",
            "/dev/stdout",
            "--exit-code",
            "0",
            "--no-banner",
            "--no-color",
            "/src",
        )
    if tool == "trivy":
        return (
            "-c",
            "mkdir -p /tmp/trivy-cache && cp -R /cache/db /tmp/trivy-cache/db && "
            'cmp -s /cache/db/trivy.db /tmp/trivy-cache/db/trivy.db && exec trivy "$@"',
            "whitebox-trivy",
            "fs",
            "--config",
            "/config/trivy.yaml",
            "--scanners",
            "vuln,misconfig",
            "--misconfig-scanners",
            "dockerfile,kubernetes",
            "--offline-scan",
            "--skip-db-update",
            "--skip-java-db-update",
            "--skip-check-update",
            "--skip-version-check",
            "--skip-vex-repo-update",
            "--disable-telemetry",
            "--include-dev-deps",
            "--ignorefile",
            "/config/empty.ignore",
            "--cache-dir",
            "/tmp/trivy-cache",
            "--format",
            "json",
            "--no-progress",
            "/src",
        )
    raise WhiteboxAuditError("unknown scanner", ExitCode.INVALID_INPUT)


def _result(
    rule: str, message: str, path: str, line: object = None, severity: str = "warning"
) -> dict[str, object]:
    physical: dict[str, object] = {"artifactLocation": {"uri": path.removeprefix("/src/")}}
    if type(line) is int and line > 0:
        physical["region"] = {"startLine": line}
    return {
        "ruleId": rule,
        "message": {"text": redact_text(message)},
        "level": severity,
        "locations": [{"physicalLocation": physical}],
    }


def normalized_payload(tool: str, payload: object) -> dict[str, object]:
    """Discard scanner snippets and secret fields before writing any report bytes."""
    if tool in {"semgrep", "zizmor"}:
        if not isinstance(payload, dict):
            raise ValueError("SARIF must be an object")
        validate_sarif_structure(payload)

        # Keep locations, rule definitions and execution diagnostics; strip snippets.
        def clean(value: object) -> object:
            if isinstance(value, list):
                return [clean(item) for item in value]
            if isinstance(value, dict):
                return {
                    str(key): clean(item)
                    for key, item in value.items()
                    if key not in {"snippet", "contextRegion", "fixes", "artifactContents"}
                }
            if isinstance(value, str):
                return redact_text(value).replace("file:///src/", "").replace("/src/", "")
            return value

        return cast(dict[str, object], clean(payload))
    results: list[dict[str, object]] = []
    if tool == "gitleaks":
        if not isinstance(payload, list):
            raise ValueError("Gitleaks must return an array")
        for item in payload:
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("RuleID"), str)
                or not isinstance(item.get("File"), str)
            ):
                raise ValueError("invalid Gitleaks finding")
            # No Secret, Match, Description, Commit, Author, Email or Entropy field.
            results.append(
                _result(
                    item["RuleID"],
                    "Potential secret detected; value withheld",
                    item["File"],
                    item.get("StartLine"),
                    "error",
                )
            )
    elif tool == "trivy":
        if not isinstance(payload, dict) or payload.get("SchemaVersion") != 2:
            raise ValueError("unsupported Trivy schema")
        records = payload.get("Results", [])
        if not isinstance(records, list):
            raise ValueError("invalid Trivy Results")
        for record in records:
            if not isinstance(record, dict) or not isinstance(record.get("Target"), str):
                raise ValueError("invalid Trivy target")
            path = record["Target"]
            for category in ("Vulnerabilities", "Misconfigurations"):
                findings = record.get(category)
                if findings is None:
                    findings = []
                if not isinstance(findings, list):
                    raise ValueError("invalid Trivy findings")
                for item in findings:
                    if not isinstance(item, dict):
                        raise ValueError("invalid Trivy finding")
                    rule = str(item.get("VulnerabilityID") or item.get("ID") or "unknown-rule")
                    message = " ".join(
                        str(item.get(key, ""))
                        for key in ("Title", "PkgName", "InstalledVersion", "FixedVersion")
                    )
                    severity = (
                        "error" if item.get("Severity") in {"HIGH", "CRITICAL"} else "warning"
                    )
                    cause = item.get("CauseMetadata", {})
                    line = cause.get("StartLine") if isinstance(cause, dict) else None
                    results.append(_result(rule, message, path, line, severity))
    else:
        raise ValueError("unknown scanner")
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": tool}}, "results": results}]}


def _scanner_warnings(payload: dict[str, object]) -> list[str]:
    warnings: list[str] = []
    for run in cast(list[dict[str, object]], payload["runs"]):
        invocations = run.get("invocations", [])
        if not isinstance(invocations, list):
            warnings.append("invalid invocation metadata")
            continue
        for invocation in invocations:
            if not isinstance(invocation, dict):
                warnings.append("invalid invocation")
            elif invocation.get("executionSuccessful") is False or invocation.get(
                "toolExecutionNotifications"
            ):
                warnings.append("scanner reported incomplete analysis; inspect sanitized SARIF")
    return warnings


def scan_profile(
    root: Path, run_id: str, *, selected: tuple[str, ...] = TOOLS
) -> dict[str, object]:
    if not selected or any(name not in TOOLS for name in selected):
        raise WhiteboxAuditError("unknown scanner selection", ExitCode.INVALID_INPUT)
    directory = resolve_run_directory(root, run_id)
    require_current_run(directory)
    tools_directory = root / "work/tools"
    tools_directory.mkdir(mode=0o700, exist_ok=True)
    with exclusive_lock(directory / "run.lock"), exclusive_lock(tools_directory / "setup.lock"):
        run = load_audit_run(directory)
        if run.status is not RunStatus.PREPARED:
            raise WhiteboxAuditError("scan requires a fresh prepared run", ExitCode.POLICY_REJECTED)
        assert_target_unchanged(directory)
        target = load_target(directory)
        files = manifest_files(directory)
        specs = {spec.name: spec for spec in tool_specs(root)}
        results: list[dict[str, object]] = []
        atomic_write_json(directory / "run.json", replace(run, status=RunStatus.RUNNING).to_dict())
        try:
            for name in selected:
                result = _scan_one(root, directory, specs[name], applicable_files(name, files))
                results.append(result)
            assert_target_unchanged(directory)
        except BaseException:
            atomic_write_json(
                directory / "run.json", replace(run, status=RunStatus.FAILED).to_dict()
            )
            raise
        complete = all(item["status"] in {"succeeded", "not-applicable"} for item in results)
        inventory = json.loads((directory / "inventory.json").read_text())
        summary: dict[str, object] = {
            "schema_version": SCHEMA_VERSION,
            "run_id": run_id,
            "profile": "source-review",
            "target_tree_hash": target.tree_hash,
            "manifest_sha256": file_hash(directory / "inventory.json"),
            "status": "completed" if complete else "degraded",
            "tools": results,
            "not_selected": sorted(set(TOOLS) - set(selected)),
            "excluded_directories": inventory["excluded_directories"],
            "unfollowed_symlinks": inventory["symlinks"],
            "limitations": [
                "Static source review only; no runtime verification",
                "No findings does not imply safety",
                "Secrets scan covers current manifest, not Git history",
                "zizmor online-only checks are disabled",
                "Semgrep CE baseline is focused, not exhaustive",
                "Trivy uses installed DB snapshot; no online updates",
                "Trivy misconfiguration scope: Dockerfile and Kubernetes YAML",
            ],
        }
        atomic_write_json(directory / "summary.json", summary)
        artifacts = tuple(
            dict.fromkeys(
                (
                    *run.artifacts,
                    "summary.json",
                    "evidence/evidence.jsonl",
                    *(f"scanner-runs/{name}/run.json" for name in selected),
                )
            )
        )
        artifacts = tuple(ref for ref in artifacts if (directory / ref).is_file())
        atomic_write_json(
            directory / "run.json",
            replace(
                run,
                status=RunStatus.COMPLETED if complete else RunStatus.DEGRADED,
                artifacts=artifacts,
            ).to_dict(),
        )
        return summary


def _scan_one(
    root: Path, directory: Path, spec: ToolSpec, files: tuple[ManifestFile, ...]
) -> dict[str, object]:
    target = load_target(directory)
    scanner_directory = directory / "scanner-runs" / spec.name
    scanner_directory.mkdir(parents=True, exist_ok=False)
    record: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "scanner_name": spec.name,
        "scanner_run_id": "SCAN-"
        + hashlib.sha256((directory.name + spec.name).encode()).hexdigest()[:20],
        "audit_run_id": directory.name,
        "target_id": target.target_id,
        "scanner_executable": "docker",
        "scanner_executable_sha256": None,
        "returncode": None,
        "argv": [],
        "stdout_ref": None,
        "stderr_ref": None,
        "raw_result_ref": None,
        "evidence_ref": "evidence/evidence.jsonl",
        "resource_policy": {
            "timeout_seconds": 300,
            "network_allowed": False,
            "network_enforcement": "container-network-none",
            "target_read_only": True,
            "target_write_enforcement": "manifest-snapshot-readonly-mount",
            "max_output_bytes": 16 * 1024 * 1024,
            "memory": "4g" if spec.name == "trivy" else "2g",
            "cpus": 2,
            "pids": 128,
        },
        "scanner_version": spec.version,
        "image": spec.image,
        "target_tree_hash": target.tree_hash,
        "started_at": format_timestamp(datetime.now(UTC)),
        "status": "not-applicable",
        "findings_count": 0,
        "reason": "no applicable files",
        "input_files": [entry.path for entry in files],
        "manifest_sha256": file_hash(directory / "inventory.json"),
        "config_sha256": {
            path.relative_to(root).as_posix(): file_hash(path)
            for path in sorted((root / "config").glob("*"))
            if path.is_file()
        },
        "rules_sha256": {
            path.relative_to(root).as_posix(): file_hash(path)
            for path in sorted((root / "rules/semgrep").glob("*.yaml"))
        },
    }
    try:
        if files:
            mounts: list[tuple[Path, str]] = [
                (root / "config", "/config"),
                (root / "rules/semgrep", "/rules"),
            ]
            if spec.name == "trivy":
                record["database"] = db_fingerprint(root)
                mounts.append((root / "work/tools/trivy-cache", "/cache"))
            with tempfile.TemporaryDirectory(prefix=".scanner-input-", dir=directory) as temporary:
                snapshot = Path(temporary)
                for entry in files:
                    data = read_manifest_file(Path(target.root), entry)
                    destination = snapshot / entry.path
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    destination.write_bytes(data)
                    destination.chmod(0o400)
                mounts.append((snapshot, "/src"))
                argv, output = run_container(
                    spec.image,
                    scanner_arguments(spec.name),
                    name="whitebox-" + secrets.token_hex(10),
                    mounts=tuple(mounts),
                    entrypoint="/bin/sh" if spec.name == "trivy" else None,
                    large_scratch=spec.name == "trivy",
                )
                record["argv"] = list(argv)
                record["returncode"] = output.returncode
                record["stdout_bytes"] = len(output.stdout)
                record["stderr_bytes"] = len(output.stderr)
                # Scanner logs are intentionally not persisted: arbitrary tool diagnostics
                # can contain credentials even when no secret-specific pattern matches.
                if output.failure or output.returncode != 0:
                    record.update(
                        status="skipped" if output.returncode == 125 else "failed",
                        reason=output.failure
                        or (
                            "image or Docker unavailable"
                            if output.returncode == 125
                            else "scanner execution failed"
                        ),
                    )
                else:
                    try:
                        payload = normalized_payload(spec.name, strict_json(output.stdout))
                        for sarif_run in cast(list[dict[str, object]], payload["runs"]):
                            tool = sarif_run.get("tool")
                            if isinstance(tool, dict) and isinstance(tool.get("driver"), dict):
                                tool["driver"]["name"] = spec.name
                                tool["driver"].setdefault("version", spec.version)
                        if spec.name == "trivy" and record["database"] != db_fingerprint(root):
                            raise WhiteboxAuditError(
                                "database changed during analysis", ExitCode.DATA_INTEGRITY_ERROR
                            )
                        raw_ref = f"scanner-runs/{spec.name}/result.sarif"
                        normalized = normalize_sarif(
                            payload,
                            target_id=target.target_id,
                            target_tree_hash=target.tree_hash,
                            scanner_run_id="SCAN-"
                            + hashlib.sha256((directory.name + spec.name).encode()).hexdigest()[
                                :20
                            ],
                            raw_ref=raw_ref,
                            target_root=Path(target.root),
                            fallback_tool_name=spec.name,
                        )
                        warnings = [*normalized.warnings, *_scanner_warnings(payload)]
                        atomic_write_json(
                            directory / raw_ref, cast(dict[str, object], redact_json(payload))
                        )
                        write_evidence_jsonl(
                            directory / "evidence/evidence.jsonl",
                            normalized.evidence,
                            target_tree_hash=target.tree_hash,
                        )
                        record.update(
                            status="degraded" if warnings else "succeeded",
                            reason="; ".join(warnings) or "offline analysis completed",
                            findings_count=len(normalized.evidence),
                            raw_result_ref=raw_ref,
                            raw_result_policy="sanitized SARIF; snippets and matches discarded",
                        )
                    except (ValueError, TypeError, KeyError, RecursionError) as error:
                        raise WhiteboxAuditError(
                            "scanner output is malformed", ExitCode.DATA_INTEGRITY_ERROR
                        ) from error
    except WhiteboxAuditError as error:
        record.update(
            status="skipped" if error.exit_code is ExitCode.CAPABILITY_MISSING else "failed",
            reason=str(error),
        )
    finally:
        record["finished_at"] = format_timestamp(datetime.now(UTC))
        atomic_write_json(scanner_directory / "run.json", record)
    return record
