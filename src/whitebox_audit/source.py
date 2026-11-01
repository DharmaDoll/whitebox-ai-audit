"""Manifest-bound source reads: no target configuration or code execution."""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path, PurePosixPath

from whitebox_audit.errors import ExitCode, WhiteboxAuditError
from whitebox_audit.models import SCHEMA_VERSION, ManifestFile
from whitebox_audit.scan import _load_json, load_target, require_current_run
from whitebox_audit.target import inspect_target


def manifest_files(run_directory: Path) -> tuple[ManifestFile, ...]:
    require_current_run(run_directory)
    value = _load_json(run_directory / "inventory.json")
    entries = value.get("files")
    if not isinstance(entries, list):
        raise WhiteboxAuditError(
            "run has no source manifest; prepare again", ExitCode.DATA_INTEGRITY_ERROR
        )
    result: list[ManifestFile] = []
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"path", "sha256", "size"}:
            raise WhiteboxAuditError("invalid manifest entry", ExitCode.DATA_INTEGRITY_ERROR)
        path, digest, size = entry["path"], entry["sha256"], entry["size"]
        if (
            not isinstance(path, str)
            or not path
            or path in seen
            or PurePosixPath(path).is_absolute()
            or ".." in PurePosixPath(path).parts
            or PurePosixPath(path).as_posix() != path
            or "\\" in path
            or not isinstance(digest, str)
            or len(digest) != 64
            or any(char not in "0123456789abcdef" for char in digest)
            or type(size) is not int
            or size < 0
            or size > 128 * 1024 * 1024
        ):
            raise WhiteboxAuditError("unsafe manifest entry", ExitCode.DATA_INTEGRITY_ERROR)
        result.append(ManifestFile(path, digest, size))
        seen.add(path)
    return tuple(result)


def read_manifest_file(
    root: Path, entry: ManifestFile, *, maximum: int = 128 * 1024 * 1024
) -> bytes:
    if entry.size > maximum:
        raise WhiteboxAuditError("source byte limit exceeded", ExitCode.POLICY_REJECTED)
    parts = PurePosixPath(entry.path).parts
    if not parts or PurePosixPath(entry.path).is_absolute() or any(p in {".", ".."} for p in parts):
        raise WhiteboxAuditError("unsafe source path", ExitCode.POLICY_REJECTED)
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        source_fd = os.open(
            parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptor
        )
        try:
            metadata = os.fstat(source_fd)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_size != entry.size:
                raise WhiteboxAuditError(
                    "source changed type or size", ExitCode.DATA_INTEGRITY_ERROR
                )
            with os.fdopen(source_fd, "rb", closefd=False) as stream:
                data = stream.read(maximum + 1)
            if len(data) != entry.size or hashlib.sha256(data).hexdigest() != entry.sha256:
                raise WhiteboxAuditError(
                    "source no longer matches manifest", ExitCode.DATA_INTEGRITY_ERROR
                )
            return data
        finally:
            os.close(source_fd)
    except OSError as error:
        raise WhiteboxAuditError(
            "source cannot be read safely", ExitCode.POLICY_REJECTED
        ) from error
    finally:
        os.close(descriptor)


def assert_target_unchanged(run_directory: Path) -> None:
    target = load_target(run_directory)
    if inspect_target(Path(target.root)).tree_hash != target.tree_hash:
        raise WhiteboxAuditError(
            "prepared target has changed; prepare again", ExitCode.DATA_INTEGRITY_ERROR
        )


def source_range(run_directory: Path, path: str, start: int, end: int) -> dict[str, object]:
    from whitebox_audit.redaction import redact_text

    if start < 1 or end < start or end - start >= 200:
        raise WhiteboxAuditError("source range must contain 1 to 200 lines", ExitCode.INVALID_INPUT)
    entries = {item.path: item for item in manifest_files(run_directory)}
    if path not in entries:
        raise WhiteboxAuditError("source path is not in the run manifest", ExitCode.POLICY_REJECTED)
    target = load_target(run_directory)
    data = read_manifest_file(Path(target.root), entries[path], maximum=2 * 1024 * 1024)
    try:
        lines = data.decode("utf-8").splitlines(keepends=True)
    except UnicodeError as error:
        raise WhiteboxAuditError("source is not UTF-8 text", ExitCode.INVALID_INPUT) from error
    if end > len(lines):
        raise WhiteboxAuditError("source range exceeds file length", ExitCode.INVALID_INPUT)
    selected = "".join(lines[start - 1 : end])
    if len(selected.encode()) > 64 * 1024:
        raise WhiteboxAuditError("source output limit exceeded", ExitCode.POLICY_REJECTED)
    return {
        "schema_version": SCHEMA_VERSION,
        "path": path,
        "start_line": start,
        "end_line": end,
        "file_sha256": entries[path].sha256,
        "range_sha256": hashlib.sha256(selected.encode()).hexdigest(),
        "text": (
            "[WITHHELD: secret scanner identified this file]\n"
            if path in secret_paths(run_directory)
            else redact_text(selected)
        ),
        "target_tree_hash": target.tree_hash,
    }


def search_source(run_directory: Path, literal: str, *, limit: int = 100) -> dict[str, object]:
    from whitebox_audit.redaction import redact_text

    if not literal or len(literal) > 500 or not 1 <= limit <= 100:
        raise WhiteboxAuditError(
            "search requires a bounded literal and limit", ExitCode.INVALID_INPUT
        )
    target = load_target(run_directory)
    secret_files = secret_paths(run_directory)
    matches: list[dict[str, object]] = []
    skipped: list[str] = []
    total = 0
    truncated = False
    for entry in manifest_files(run_directory):
        if entry.path in secret_files:
            skipped.append(entry.path)
            continue
        if entry.size > 2 * 1024 * 1024:
            skipped.append(entry.path)
            continue
        if total + entry.size > 32 * 1024 * 1024:
            truncated = True
            break
        data = read_manifest_file(Path(target.root), entry, maximum=2 * 1024 * 1024)
        total += len(data)
        try:
            text = data.decode("utf-8")
        except UnicodeError:
            skipped.append(entry.path)
            continue
        for number, line in enumerate(text.splitlines(), 1):
            if literal in line:
                matches.append(
                    {"path": entry.path, "line": number, "text": redact_text(line)[:500]}
                )
                if len(matches) >= limit:
                    truncated = True
                    break
        if truncated:
            break
    return {"matches": matches, "truncated": truncated, "skipped": skipped, "bytes_read": total}


def add_source_evidence(run_directory: Path, path: str, start: int, end: int) -> dict[str, object]:
    from whitebox_audit.evidence_store import write_evidence_jsonl
    from whitebox_audit.locking import exclusive_lock
    from whitebox_audit.models import (
        Evidence,
        EvidenceConfidence,
        EvidenceKind,
        EvidenceLocation,
        EvidenceProvenance,
    )
    from whitebox_audit.prepare import atomic_write_json

    with exclusive_lock(run_directory / "run.lock"):
        assert_target_unchanged(run_directory)
        excerpt = source_range(run_directory, path, start, end)
        target = load_target(run_directory)
        fingerprint = hashlib.sha256(
            json_bytes({key: value for key, value in excerpt.items() if key != "text"})
        ).hexdigest()
        reference = f"evidence/source/{fingerprint}.json"
        evidence = Evidence(
            schema_version=SCHEMA_VERSION,
            evidence_id=f"EVD-{fingerprint[:20]}",
            kind=EvidenceKind.SOURCE,
            claim=f"Observed source bytes in {path}, lines {start}-{end}; no vulnerability verdict",
            location=EvidenceLocation(path, True, start, end, str(excerpt["range_sha256"])),
            artifact_ref=reference,
            fingerprint=fingerprint,
            content_hash=str(excerpt["range_sha256"]),
            confidence=EvidenceConfidence.DIRECT_SOURCE_TRACE,
            target_id=target.target_id,
            target_tree_hash=target.tree_hash,
            provenance=EvidenceProvenance(
                source_type="source-read",
                run_id=run_directory.name,
                raw_uri=reference,
                target_tree_hash=target.tree_hash,
                content_sha256=str(excerpt["range_sha256"]),
            ),
        )
        output = run_directory / reference
        output.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_json(output, excerpt)
        write_evidence_jsonl(
            run_directory / "evidence/evidence.jsonl",
            (evidence,),
            target_tree_hash=target.tree_hash,
        )
        from whitebox_audit.scan import add_run_artifacts, load_audit_run

        add_run_artifacts(
            run_directory, load_audit_run(run_directory), (reference, "evidence/evidence.jsonl")
        )
        return evidence.to_dict()


def json_bytes(value: dict[str, object]) -> bytes:
    import json

    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def secret_paths(run_directory: Path) -> set[str]:
    from whitebox_audit.record_store import RunRecordStore

    store = RunRecordStore(run_directory.parent.parent, run_directory.name)
    return {
        item.location.path
        for item in store.list_evidence()
        if item.provenance.tool_name == "gitleaks"
        and item.location is not None
        and item.location.path is not None
    }
