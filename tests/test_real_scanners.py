"""Opt-in integration against pinned images and the installed DB snapshot."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from whitebox_audit.container_runner import run_container
from whitebox_audit.prepare import PrepareController
from whitebox_audit.record_store import RunRecordStore
from whitebox_audit.redaction import redact_text
from whitebox_audit.scanners.profile import scan_profile

ROOT = Path(__file__).parents[1]


def test_real_vulnerable_and_fixed(
    pytestconfig: pytest.Config, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if not pytestconfig.getoption("--real-scanners"):
        pytest.skip("explicit --real-scanners and installed images/DB required")

    def observed(*args: Any, **kwargs: Any) -> Any:
        argv, result = run_container(*args, **kwargs)
        assert result.returncode == 0, redact_text(result.stderr.decode(errors="replace"))
        assert result.failure is None
        return argv, result

    monkeypatch.setattr("whitebox_audit.scanners.profile.run_container", observed)
    runs: dict[str, object] = {}
    for variant in ("vulnerable", "fixed"):
        target = tmp_path / variant
        shutil.copytree(ROOT / "examples/billing" / variant, target)
        prepared = PrepareController(ROOT).prepare(target, profile="source-review")
        summary = scan_profile(ROOT, prepared.run.run_id)
        runs[variant] = {"run_id": prepared.run.run_id, "summary": summary}
        assert summary["status"] == "completed", summary
        evidence = RunRecordStore(ROOT, prepared.run.run_id).list_evidence()
        observed_keys = {
            (
                (item.provenance.tool_name or "").lower(),
                item.rule_id,
                item.location.path if item.location else None,
            )
            for item in evidence
        }
        manifest = json.loads((ROOT / "examples/billing/expectations.json").read_text())
        expected = {
            (item["tool"], item["rule"], item["path"]) for item in manifest["tool_expected"]
        }
        if variant == "vulnerable":
            assert expected <= observed_keys, observed_keys
            for expected_item in manifest["tool_expected"]:
                if expected_item["line"] is not None:
                    assert any(
                        item.provenance.tool_name == expected_item["tool"]
                        and item.rule_id == expected_item["rule"]
                        and item.location is not None
                        and item.location.path == expected_item["path"]
                        and item.location.start_line is not None
                        and item.location.start_line
                        <= expected_item["line"]
                        <= (item.location.end_line or item.location.start_line)
                        for item in evidence
                    ), expected_item
        else:
            assert not (expected & observed_keys), expected & observed_keys
        assert not any(key[2] == "controls/safe.ts" for key in observed_keys)
        run_directory = Path(prepared.run_directory)
        secret = "ghp_" + "0123456789abcdefghijklmnopqrstuvwxyz"
        for artifact in run_directory.rglob("*"):
            if artifact.is_file():
                assert secret.encode() not in artifact.read_bytes(), artifact
    (ROOT / "reports/source-review-integration.json").write_text(json.dumps(runs, indent=2))


def test_real_ci_and_taint_rules(pytestconfig: pytest.Config, tmp_path: Path) -> None:
    if not pytestconfig.getoption("--real-scanners"):
        pytest.skip("explicit --real-scanners required")
    target = tmp_path / "ci-and-taint"
    (target / ".github/workflows").mkdir(parents=True)
    shutil.copyfile(ROOT / ".github/workflows/check.yml", target / ".github/workflows/check.yml")
    (target / "flow.ts").write_text(
        "async function preview(request: Request) { const body = await request.json(); "
        "return eval(body.formula); }\n"
    )
    (target / "flow.py").write_text(
        "import os\nfrom flask import request\ndef preview():\n"
        "    return os.system(request.args.get('command'))\n"
    )
    prepared = PrepareController(ROOT).prepare(target)
    summary = scan_profile(ROOT, prepared.run.run_id, selected=("semgrep", "zizmor"))
    assert summary["status"] == "completed", summary
    evidence = RunRecordStore(ROOT, prepared.run.run_id).list_evidence()
    assert {"whitebox.baseline.request-to-eval", "whitebox.baseline.python-shell-input"} <= {
        item.rule_id for item in evidence
    }
    assert not [item.rule_id for item in evidence if item.provenance.tool_name == "zizmor"], (
        evidence
    )
