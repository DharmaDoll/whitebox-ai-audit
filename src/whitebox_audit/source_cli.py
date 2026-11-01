"""Source-review CLI dispatch separated from the legacy manual-record commands."""

from __future__ import annotations

import argparse
import json
import shutil
import tempfile
from pathlib import Path

from whitebox_audit.errors import ExitCode, WhiteboxAuditError
from whitebox_audit.prepare import PrepareController
from whitebox_audit.scan import resolve_run_directory
from whitebox_audit.scanners.profile import scan_profile
from whitebox_audit.source import add_source_evidence, search_source, source_range
from whitebox_audit.target import validate_target_root
from whitebox_audit.tool_setup import TOOLS, profile_doctor, setup_tools


def dispatch(args: argparse.Namespace, root: Path) -> tuple[object, int]:
    if args.command == "tools":
        value = setup_tools(root, refresh_db=args.refresh_db)
        return value, 0 if value["ready"] else 3
    if args.command == "doctor":
        value = profile_doctor(root)
        return value, 0 if value["ready"] else 3
    if args.command == "sample":
        if args.destination is None:
            target = Path(tempfile.mkdtemp(prefix=f"whitebox-{args.variant}-"))
        else:
            target = args.destination.absolute()
            if target.exists():
                raise WhiteboxAuditError(
                    "sample destination already exists", ExitCode.POLICY_REJECTED
                )
            parent = target.parent.resolve(strict=True)
            if parent == root.resolve() or parent.is_relative_to(root.resolve()):
                raise WhiteboxAuditError("sample must be outside harness", ExitCode.POLICY_REJECTED)
            target.mkdir(mode=0o700)
        validate_target_root(target, root)
        shutil.copytree(root / "examples/billing" / args.variant, target, dirs_exist_ok=True)
        return PrepareController(root).prepare(target, profile="source-review").to_dict(), 0
    if args.command == "scan":
        if args.scan_command == "summary":
            if not args.run_id:
                raise WhiteboxAuditError("summary requires --run-id", ExitCode.INVALID_INPUT)
            directory = resolve_run_directory(root, args.run_id)
            path = directory / "summary.json"
            if not path.is_file() or path.is_symlink():
                raise WhiteboxAuditError(
                    "analysis summary is not available", ExitCode.INVALID_INPUT
                )
            return json.loads(path.read_text()), 0
        if bool(args.target) == bool(args.run_id):
            raise WhiteboxAuditError("specify target or run-id", ExitCode.INVALID_INPUT)
        run_id = (
            args.run_id
            or PrepareController(root)
            .prepare(Path(args.target), profile="source-review")
            .run.run_id
        )
        summary = scan_profile(root, run_id, selected=(args.scanner,) if args.scanner else TOOLS)
        if summary["status"] == "completed":
            return summary, 0
        return summary, 5
    directory = resolve_run_directory(root, args.run_id)
    if args.command == "source":
        return source_range(directory, args.path, args.start, args.end), 0
    if args.command == "search":
        return search_source(directory, args.literal, limit=args.limit), 0
    if args.command == "evidence":
        return add_source_evidence(directory, args.path, args.start, args.end), 0
    raise WhiteboxAuditError("unknown source review command", ExitCode.INVALID_INPUT)


def render_human(value: object) -> str:
    if not isinstance(value, dict):
        return json.dumps(value, indent=2, ensure_ascii=False)
    if "tools" in value:
        lines = [
            f"Source review: {value.get('status', 'ready' if value.get('ready') else 'not ready')}"
        ]
        if "run_id" in value:
            lines.append(f"Run: {value['run_id']}")
        for tool in value["tools"]:
            lines.append(
                f"{tool.get('scanner_name', tool.get('tool'))}: {tool['status']} — "
                f"{tool.get('findings_count', '-')} evidence; "
                f"{tool.get('reason', tool.get('version', ''))}"
            )
        for limitation in value.get("limitations", []):
            lines.append(f"Limit: {limitation}")
        if "database" in value:
            lines.append(f"Trivy DB: {value['database']['status']}")
        return "\n".join(lines)
    if "run" in value:
        return (
            f"Prepared run: {value['run']['run_id']}\n"
            f"Target: {value['target']['root']}\n"
            f"Fingerprint: {value['target']['tree_hash']}"
        )
    if "evidence_id" in value:
        return f"{value['evidence_id']} [{value['kind']}] {value['claim']}"
    if "text" in value:
        return f"{value['path']}:{value['start_line']}-{value['end_line']}\n{value['text']}"
    if "matches" in value:
        lines = [f"{item['path']}:{item['line']}: {item['text']}" for item in value["matches"]]
        lines.append(f"Truncated: {value['truncated']}; skipped files: {len(value['skipped'])}")
        return "\n".join(lines)
    return json.dumps(value, indent=2, ensure_ascii=False)
