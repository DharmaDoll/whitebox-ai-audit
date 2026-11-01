from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from whitebox_audit.container_runner import bounded_process, container_argv
from whitebox_audit.errors import WhiteboxAuditError
from whitebox_audit.locking import exclusive_lock
from whitebox_audit.prepare import PrepareController
from whitebox_audit.scan import require_current_run
from whitebox_audit.source import manifest_files, read_manifest_file, source_range


def prepared(tmp_path: Path) -> tuple[Path, Path]:
    harness = tmp_path / "harness"
    (harness / "work").mkdir(parents=True)
    target = tmp_path / "target"
    target.mkdir()
    (target / "file.py").write_text("first\nsecond\n")
    result = PrepareController(harness).prepare(target)
    return target, Path(result.run_directory)


def test_manifest_source_bounds_hash_and_symlink_swap(tmp_path: Path) -> None:
    target, run = prepared(tmp_path)
    assert source_range(run, "file.py", 2, 2)["text"] == "second\n"
    with pytest.raises(WhiteboxAuditError):
        source_range(run, "../secret", 1, 1)
    with pytest.raises(WhiteboxAuditError):
        source_range(run, "file.py", 1, 201)
    entry = manifest_files(run)[0]
    (target / "file.py").write_text("wrong\nsecond\n")
    with pytest.raises(WhiteboxAuditError, match="manifest"):
        read_manifest_file(target, entry)
    (target / "file.py").unlink()
    (target / "file.py").symlink_to(run / "target.json")
    with pytest.raises(WhiteboxAuditError):
        read_manifest_file(target, entry)


def test_legacy_run_mutation_rejected(tmp_path: Path) -> None:
    _, run = prepared(tmp_path)
    path = run / "run.json"
    value = json.loads(path.read_text())
    value["schema_version"] = 1
    path.write_text(json.dumps(value))
    with pytest.raises(WhiteboxAuditError, match="read-only"):
        require_current_run(run)


def test_concurrent_writer_cannot_enter_and_lock_releases(tmp_path: Path) -> None:
    path = tmp_path / "run.lock"
    with (
        exclusive_lock(path),
        pytest.raises(WhiteboxAuditError, match="locked"),
        exclusive_lock(path),
    ):
        pytest.fail("second writer entered")
    with exclusive_lock(path):
        assert path.is_file()


def test_bounded_process_stops_output_and_timeout() -> None:
    flood = bounded_process(
        (sys.executable, "-c", "import os; os.write(1,b'x'*100000)"), max_bytes=1000
    )
    assert flood.failure == "output-limit"
    assert len(flood.stdout) <= 1000
    wait = bounded_process((sys.executable, "-c", "import time; time.sleep(10)"), timeout=0.1)
    assert wait.failure == "timeout"


def test_docker_security_flags_and_no_host_credentials(tmp_path: Path) -> None:
    argv = container_argv(
        "example/tool@sha256:" + "a" * 64,
        ("--help",),
        name="whitebox-test",
        mounts=((tmp_path, "/src"),),
    )
    assert argv[argv.index("--network") + 1] == "none"
    assert argv[argv.index("--pull") + 1] == "never"
    assert "--read-only" in argv and "no-new-privileges" in argv
    assert "ALL" in argv and "--pids-limit" in argv and "--memory" in argv
    assert argv[argv.index("--user") + 1] != "0:0"
    assert "readonly" in argv[argv.index("--mount") + 1]
    assert all("docker.sock" not in argument for argument in argv)
    with pytest.raises(WhiteboxAuditError, match="digest"):
        container_argv("example/tool:latest", (), name="whitebox-test")


def test_no_implicit_host_scanner_fallback(tmp_path: Path) -> None:
    from whitebox_audit.scan import ScanController

    with pytest.raises(WhiteboxAuditError, match="no host fallback"):
        ScanController(tmp_path)
