"""Explicit networked setup separated from offline source review."""

from __future__ import annotations

import hashlib
import json
import secrets
from dataclasses import dataclass
from pathlib import Path

from whitebox_audit.container_runner import IMAGE_PATTERN, bounded_process, container_argv
from whitebox_audit.errors import ExitCode, WhiteboxAuditError
from whitebox_audit.locking import exclusive_lock
from whitebox_audit.models import SCHEMA_VERSION
from whitebox_audit.prepare import atomic_write_json

TOOLS = ("semgrep", "zizmor", "gitleaks", "trivy")


@dataclass(frozen=True, slots=True)
class ToolSpec:
    name: str
    version: str
    image: str


def tool_specs(root: Path) -> tuple[ToolSpec, ...]:
    try:
        data = json.loads((root / "config/scanners.json").read_text())
        specs = tuple(
            ToolSpec(name, data["tools"][name]["version"], data["tools"][name]["image"])
            for name in TOOLS
        )
        if any(IMAGE_PATTERN.fullmatch(spec.image) is None for spec in specs):
            raise ValueError
        return specs
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise WhiteboxAuditError(
            "invalid reviewed scanner configuration", ExitCode.DATA_INTEGRITY_ERROR
        ) from error


def file_hash(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise WhiteboxAuditError("unsafe tool artifact", ExitCode.POLICY_REJECTED)
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def db_fingerprint(root: Path) -> dict[str, object]:
    cache = root / "work/tools/trivy-cache"
    lock = cache / "database.json"
    try:
        value = json.loads(lock.read_text())
        expected = value["files"]
        if not isinstance(expected, dict) or set(expected) != {"db/trivy.db", "db/metadata.json"}:
            raise ValueError
        for relative, digest in expected.items():
            if file_hash(cache / relative) != digest:
                raise ValueError
        return {str(key): item for key, item in value.items()}
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise WhiteboxAuditError(
            "Trivy DB missing or changed; run tools setup", ExitCode.CAPABILITY_MISSING
        ) from error


def profile_doctor(root: Path) -> dict[str, object]:
    checks: list[dict[str, object]] = []
    for spec in tool_specs(root):
        result = bounded_process(
            ("docker", "image", "inspect", spec.image, "--format", "{{.Id}}"),
            timeout=15,
            max_bytes=65536,
        )
        checks.append(
            {
                "tool": spec.name,
                "version": spec.version,
                "image": spec.image,
                "status": "ready" if result.returncode == 0 and not result.failure else "missing",
            }
        )
    try:
        database: dict[str, object] = db_fingerprint(root)
        database["status"] = "ready"
    except WhiteboxAuditError:
        database = {"status": "missing-or-changed"}
    return {
        "schema_version": SCHEMA_VERSION,
        "profile": "source-review",
        "tools": checks,
        "database": database,
        "ready": all(item["status"] == "ready" for item in checks)
        and database["status"] == "ready",
    }


def setup_tools(root: Path, *, refresh_db: bool = False) -> dict[str, object]:
    directory = root / "work/tools"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with exclusive_lock(directory / "setup.lock"):
        specs = tool_specs(root)
        for spec in specs:
            result = bounded_process(
                ("docker", "pull", spec.image), timeout=600, max_bytes=4 * 1024 * 1024
            )
            if result.returncode != 0 or result.failure:
                raise WhiteboxAuditError(
                    f"image setup failed: {spec.name}", ExitCode.EXECUTION_FAILED
                )
        cache = directory / "trivy-cache"
        cache.mkdir(mode=0o700, exist_ok=True)
        if refresh_db or not (cache / "database.json").exists():
            spec = next(item for item in specs if item.name == "trivy")
            name = "whitebox-db-" + secrets.token_hex(6)
            argv = list(
                container_argv(
                    spec.image,
                    ("fs", "--download-db-only", "--cache-dir", "/cache"),
                    name=name,
                    network=True,
                )
            )
            image_index = argv.index(spec.image)
            # Setup has no target mount. Only this dedicated DB directory is writable.
            if "," in str(cache.resolve()) or cache.is_symlink():
                raise WhiteboxAuditError("unsafe database cache", ExitCode.POLICY_REJECTED)
            argv[image_index:image_index] = [
                "--mount",
                f"type=bind,src={cache.resolve()},dst=/cache",
            ]
            result = bounded_process(tuple(argv), timeout=600, max_bytes=4 * 1024 * 1024)
            if result.failure:
                bounded_process(("docker", "rm", "--force", name), timeout=15, max_bytes=65536)
            if result.returncode != 0 or result.failure:
                raise WhiteboxAuditError("Trivy DB download failed", ExitCode.EXECUTION_FAILED)
            atomic_write_json(
                cache / "database.json",
                {
                    "schema_version": SCHEMA_VERSION,
                    "files": {
                        name: file_hash(cache / name)
                        for name in ("db/trivy.db", "db/metadata.json")
                    },
                    "metadata": json.loads((cache / "db/metadata.json").read_text()),
                },
            )
        return profile_doctor(root)
