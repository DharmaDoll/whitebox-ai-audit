from __future__ import annotations

import io
import json
import shutil
from pathlib import Path
from typing import Any

from whitebox_audit.cli import run

ROOT = Path(__file__).parents[1]


def test_quickstart_source_invariant_hypothesis_and_fixed_sample(tmp_path: Path) -> None:
    harness = tmp_path / "harness"
    (harness / "work").mkdir(parents=True)
    shutil.copytree(ROOT / "examples", harness / "examples")

    def invoke(*arguments: str) -> Any:
        output, error = io.StringIO(), io.StringIO()
        code = run(
            [*arguments, "--format", "json"], stdout=output, stderr=error, harness_root=harness
        )
        assert code == 0, error.getvalue()
        return json.loads(output.getvalue())

    sample = invoke(
        "sample", "prepare", "--variant", "vulnerable", "--destination", str(tmp_path / "target")
    )
    run_id = sample["run"]["run_id"]
    assert sample["target"]["root"] == str(tmp_path / "target")
    search = invoke("search", "--run-id", run_id, "--literal", "readInvoice")
    assert any(item["path"] == "services/invoices.ts" for item in search["matches"])
    excerpt = invoke(
        "source", "--run-id", run_id, "--path", "db/schema.sql", "--start", "1", "--end", "15"
    )
    assert "No RLS is enabled" in excerpt["text"]
    observed = invoke(
        "evidence",
        "add-source",
        "--run-id",
        run_id,
        "--path",
        "services/invoices.ts",
        "--start",
        "1",
        "--end",
        "8",
    )
    counter = invoke(
        "evidence",
        "add-source",
        "--run-id",
        run_id,
        "--path",
        "lib/session.ts",
        "--start",
        "1",
        "--end",
        "7",
    )
    invariant = invoke(
        "invariant",
        "add",
        "--run-id",
        run_id,
        "--file",
        str(harness / "examples/billing/tenant-invariant.json"),
    )
    hypothesis = json.loads((harness / "examples/billing/hypothesis.template.json").read_text())
    hypothesis.update(
        invariant_id=invariant["invariant_id"],
        supporting_evidence=[observed["evidence_id"]],
        counter_evidence=[counter["evidence_id"]],
    )
    path = tmp_path / "hypothesis.json"
    path.write_text(json.dumps(hypothesis))
    result = invoke("hypothesis", "add", "--run-id", run_id, "--file", str(path))
    assert result["status"] == "hypothesis"
    assert invoke("hypothesis", "list", "--run-id", run_id) == [result]
    fixed = invoke(
        "sample", "prepare", "--variant", "fixed", "--destination", str(tmp_path / "fixed")
    )
    assert fixed["target"]["tree_hash"] != sample["target"]["tree_hash"]


def test_legacy_records_still_readable_but_mutation_rejected(tmp_path: Path) -> None:
    from whitebox_audit.prepare import PrepareController
    from whitebox_audit.record_store import RunRecordStore

    harness = tmp_path / "harness"
    (harness / "work").mkdir(parents=True)
    target = tmp_path / "target"
    target.mkdir()
    result = PrepareController(harness).prepare(target)
    directory = Path(result.run_directory)
    for name in ("target.json", "run.json"):
        path = directory / name
        value = json.loads(path.read_text())
        value["schema_version"] = 1
        path.write_text(json.dumps(value))
    store = RunRecordStore(harness, result.run.run_id)
    assert store.list_evidence() == ()
    before = (directory / "run.json").read_bytes()
    error = io.StringIO()
    code = run(
        [
            "invariant",
            "add",
            "--run-id",
            result.run.run_id,
            "--file",
            str(ROOT / "examples/billing/tenant-invariant.json"),
        ],
        harness_root=harness,
        stderr=error,
    )
    assert code == 4 and "read-only" in error.getvalue()
    assert (directory / "run.json").read_bytes() == before
