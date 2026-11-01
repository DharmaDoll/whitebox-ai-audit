"""Bounded scanner subprocesses and least-privilege Docker argument construction."""

from __future__ import annotations

import os
import re
import selectors
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from whitebox_audit.doctor import minimal_env
from whitebox_audit.errors import ExitCode, WhiteboxAuditError

IMAGE_PATTERN = re.compile(r"[a-z0-9][a-z0-9./_-]+@sha256:[0-9a-f]{64}\Z")


@dataclass(frozen=True, slots=True)
class ProcessOutput:
    returncode: int
    stdout: bytes
    stderr: bytes
    failure: str | None = None


def bounded_process(
    argv: tuple[str, ...], *, timeout: float = 300, max_bytes: int = 16 * 1024 * 1024
) -> ProcessOutput:
    """Drain both pipes concurrently; kill on total output or wall-clock budget."""
    start = time.monotonic()
    output: dict[str, bytearray] = {"stdout": bytearray(), "stderr": bytearray()}
    failure: str | None = None
    try:
        process = subprocess.Popen(
            argv,
            shell=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            env=minimal_env(),
            start_new_session=True,
        )
    except OSError as error:
        raise WhiteboxAuditError(
            "scanner process could not start", ExitCode.CAPABILITY_MISSING
        ) from error
    assert process.stdout is not None and process.stderr is not None
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ, "stdout")
        selector.register(process.stderr, selectors.EVENT_READ, "stderr")
        try:
            while selector.get_map():
                remaining = timeout - (time.monotonic() - start)
                if remaining <= 0:
                    failure = "timeout"
                    break
                for key, _ in selector.select(min(remaining, 0.1)):
                    block = os.read(key.fd, 65536)
                    if not block:
                        selector.unregister(key.fileobj)
                        continue
                    if sum(len(value) for value in output.values()) + len(block) > max_bytes:
                        failure = "output-limit"
                        break
                    output[key.data].extend(block)
                if failure:
                    break
            if failure:
                import signal

                os.killpg(process.pid, signal.SIGKILL)
            try:
                code = process.wait(timeout=max(0.1, timeout - (time.monotonic() - start)))
            except subprocess.TimeoutExpired:
                process.kill()
                code = process.wait()
                failure = "timeout"
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
            process.stdout.close()
            process.stderr.close()
    return ProcessOutput(code, bytes(output["stdout"]), bytes(output["stderr"]), failure)


def mount_arg(source: Path, destination: str) -> str:
    resolved = source.resolve(strict=True)
    if source.is_symlink() or "," in str(resolved) or "\n" in str(resolved):
        raise WhiteboxAuditError("unsafe Docker mount source", ExitCode.POLICY_REJECTED)
    return f"type=bind,src={resolved},dst={destination},readonly"


def container_argv(
    image: str,
    arguments: tuple[str, ...],
    *,
    name: str,
    mounts: tuple[tuple[Path, str], ...] = (),
    network: bool = False,
    entrypoint: str | None = None,
    large_scratch: bool = False,
) -> tuple[str, ...]:
    if IMAGE_PATTERN.fullmatch(image) is None:
        raise WhiteboxAuditError("scanner image must be digest pinned", ExitCode.POLICY_REJECTED)
    if not re.fullmatch(r"whitebox-[a-z0-9-]+", name):
        raise WhiteboxAuditError("invalid container name", ExitCode.INVALID_INPUT)
    uid, gid = os.getuid(), os.getgid()
    if uid == 0:
        uid = gid = 65534
    argv = [
        "docker",
        "run",
        "--rm",
        "--pull",
        "never",
        "--name",
        name,
        "--network",
        "bridge" if network else "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--user",
        f"{uid}:{gid}",
        "--pids-limit",
        "128",
        "--memory",
        "4g" if large_scratch else "2g",
        "--cpus",
        "2",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=3g,mode=1777"
        if large_scratch
        else "/tmp:rw,noexec,nosuid,size=512m,mode=1777",
        "--env",
        "HOME=/tmp",
        "--env",
        "XDG_CACHE_HOME=/tmp/.cache",
        "--workdir",
        "/tmp",
    ]
    for source, destination in mounts:
        argv.extend(("--mount", mount_arg(source, destination)))
    if entrypoint is not None:
        if entrypoint != "/bin/sh":
            raise WhiteboxAuditError("unsupported scanner entrypoint", ExitCode.POLICY_REJECTED)
        argv.extend(("--entrypoint", entrypoint))
    argv.extend((image, *arguments))
    return tuple(argv)


def run_container(
    image: str,
    arguments: tuple[str, ...],
    *,
    name: str,
    mounts: tuple[tuple[Path, str], ...],
    timeout: float = 300,
    max_bytes: int = 16 * 1024 * 1024,
    entrypoint: str | None = None,
    large_scratch: bool = False,
) -> tuple[tuple[str, ...], ProcessOutput]:
    argv = container_argv(
        image,
        arguments,
        name=name,
        mounts=mounts,
        entrypoint=entrypoint,
        large_scratch=large_scratch,
    )
    try:
        result = bounded_process(argv, timeout=timeout, max_bytes=max_bytes)
    except BaseException:
        bounded_process(("docker", "rm", "--force", name), timeout=15, max_bytes=65536)
        raise
    if result.failure:
        # Killing docker's client alone does not terminate a daemon-owned container.
        cleanup = bounded_process(("docker", "rm", "--force", name), timeout=15, max_bytes=65536)
        if cleanup.returncode != 0:
            raise WhiteboxAuditError(
                "scanner failed and container cleanup failed", ExitCode.EXECUTION_FAILED
            )
    return argv, result
