from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from whitebox_audit.container_runner import ProcessOutput
from whitebox_audit.errors import WhiteboxAuditError
from whitebox_audit.prepare import PrepareController
from whitebox_audit.record_store import RunRecordStore
from whitebox_audit.scanners.profile import normalized_payload, scan_profile, scanner_arguments
from whitebox_audit.source import add_source_evidence
from whitebox_audit.tool_setup import file_hash

ROOT = Path(__file__).parents[1]


def make_run(tmp_path: Path) -> tuple[Path, Path, str]:
    root = tmp_path / "harness"
    (root / "work").mkdir(parents=True)
    for directory in ("rules", "config"):
        shutil.copytree(ROOT / directory, root / directory)
    target = tmp_path / "target"
    shutil.copytree(ROOT / "examples/billing/vulnerable", target)
    (target / ".semgrepignore").write_text("*\n")
    (target / "zizmor.yml").write_text("invalid: [\n")
    (target / ".gitleaks.toml").write_text("[allowlist]\npaths = ['.*']\n")
    (target / ".trivyignore").write_text("CVE-2021-23337\n")
    result = PrepareController(root).prepare(target)
    return root, target, result.run.run_id


def fake_db(root: Path) -> None:
    cache = root / "work/tools/trivy-cache"
    (cache / "db").mkdir(parents=True)
    (cache / "db/trivy.db").write_bytes(b"fake db for adapter integration")
    (cache / "db/metadata.json").write_text('{"Version":2}')
    (cache / "database.json").write_text(
        json.dumps(
            {
                "files": {
                    name: file_hash(cache / name) for name in ("db/trivy.db", "db/metadata.json")
                }
            }
        )
    )


def test_profile_four_tools_normalize_and_discard_secret_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, target, run_id = make_run(tmp_path)
    fake_db(root)
    calls: list[str] = []
    secret = "ghp_" + "0123456789abcdefghijklmnopqrstuvwxyz"

    def fake(
        image: str, arguments: tuple[str, ...], **kwargs: Any
    ) -> tuple[tuple[str, ...], ProcessOutput]:
        name = next(name for name in ("semgrep", "zizmor", "gitleaks", "trivy") if name in image)
        calls.append(name)
        mounts = dict((destination, source) for source, destination in kwargs["mounts"])
        assert mounts["/src"] != target
        if name == "semgrep":
            assert not (mounts["/src"] / ".semgrepignore").exists()
            payload: object = {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": name}},
                        "results": [
                            {
                                "ruleId": "eval",
                                "message": {"text": "Dynamic eval"},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "/src/services/quotes.ts"},
                                            "region": {"startLine": 2, "snippet": {"text": secret}},
                                        }
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        elif name == "zizmor":
            assert "--offline" in arguments and "--no-ignores" in arguments
            payload = {
                "version": "2.1.0",
                "runs": [{"tool": {"driver": {"name": name}}, "results": []}],
            }
        elif name == "gitleaks":
            assert "--redact=100" in arguments and "/config/gitleaks.toml" in arguments
            payload = [
                {
                    "RuleID": "github-pat",
                    "File": "/src/config/payment.env",
                    "StartLine": 2,
                    "Secret": secret,
                    "Match": "token=" + secret,
                }
            ]
        else:
            assert "--offline-scan" in arguments and "dockerfile,kubernetes" in arguments
            assert kwargs["entrypoint"] == "/bin/sh"
            payload = {
                "SchemaVersion": 2,
                "Results": [
                    {
                        "Target": "package-lock.json",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2021-23337",
                                "Title": "Command injection",
                                "PkgName": "lodash",
                                "InstalledVersion": "4.17.20",
                                "FixedVersion": "4.17.21",
                                "Severity": "HIGH",
                            }
                        ],
                    }
                ],
            }
        return ("docker", "fixture"), ProcessOutput(
            0, json.dumps(payload).encode(), secret.encode()
        )

    monkeypatch.setattr("whitebox_audit.scanners.profile.run_container", fake)
    summary = scan_profile(root, run_id)
    assert calls == ["semgrep", "zizmor", "gitleaks", "trivy"]
    assert summary["status"] == "completed"
    store = RunRecordStore(root, run_id)
    evidence = store.list_evidence()
    assert {item.provenance.tool_name for item in evidence} == {"semgrep", "gitleaks", "trivy"}
    assert any(item.location and item.location.path == "services/quotes.ts" for item in evidence)
    add_source_evidence(store.run_directory, "config/payment.env", 2, 2)
    for artifact in store.run_directory.rglob("*"):
        if artifact.is_file():
            assert secret.encode() not in artifact.read_bytes()
    assert not list(store.run_directory.glob(".scanner-input-*"))


@pytest.mark.parametrize(
    "output,reason",
    [
        (ProcessOutput(0, b'{"runs":[{"results":{}}]}', b""), "results"),
        (ProcessOutput(-9, b"", b"", "output-limit"), "output-limit"),
        (ProcessOutput(-9, b"", b"", "timeout"), "timeout"),
        (ProcessOutput(125, b"", b""), "unavailable"),
    ],
)
def test_scanner_failures_are_not_clean_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output: ProcessOutput, reason: str
) -> None:
    root, _, run_id = make_run(tmp_path)
    monkeypatch.setattr(
        "whitebox_audit.scanners.profile.run_container", lambda *args, **kwargs: (("fake",), output)
    )
    summary = scan_profile(root, run_id, selected=("semgrep",))
    assert summary["status"] == "degraded"
    records = summary["tools"]
    assert isinstance(records, list)
    assert reason in records[0]["reason"]
    assert records[0]["status"] in {"failed", "skipped"}


def test_missing_db_and_non_applicability_are_distinct(tmp_path: Path) -> None:
    root, _, run_id = make_run(tmp_path)
    summary = scan_profile(root, run_id, selected=("trivy",))
    assert summary["status"] == "degraded"
    records = summary["tools"]
    assert isinstance(records, list) and records[0]["status"] == "skipped"
    empty = tmp_path / "empty"
    empty.mkdir()
    run = PrepareController(root).prepare(empty)
    summary = scan_profile(root, run.run.run_id)
    records = summary["tools"]
    assert isinstance(records, list)
    assert all(record["status"] == "not-applicable" for record in records)


@pytest.mark.parametrize(
    "tool,payload",
    [
        ("gitleaks", {}),
        ("trivy", {"SchemaVersion": 2, "Results": {}}),
        ("semgrep", {"runs": [None]}),
    ],
)
def test_malformed_adapter_output_rejected(tool: str, payload: object) -> None:
    with pytest.raises((ValueError, WhiteboxAuditError)):
        normalized_payload(tool, payload)


def test_no_target_install_config_or_online_fallback_in_arguments() -> None:
    for tool in ("semgrep", "zizmor", "gitleaks", "trivy"):
        args = scanner_arguments(tool)
        assert not any(
            arg in {"--autofix", "--fix", "--allow-local-builds", "--server"} for arg in args
        )
    assert "--strict-collection" in scanner_arguments("zizmor")
    assert "--ignore-gitleaks-allow" in scanner_arguments("gitleaks")
    assert "--skip-vex-repo-update" in scanner_arguments("trivy")


def test_trivy_empty_object_findings_are_not_silently_ignored() -> None:
    with pytest.raises(ValueError, match="findings"):
        normalized_payload(
            "trivy",
            {
                "SchemaVersion": 2,
                "Results": [{"Target": "package-lock.json", "Vulnerabilities": {}}],
            },
        )
