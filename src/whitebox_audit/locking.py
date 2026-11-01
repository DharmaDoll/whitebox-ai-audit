"""Advisory locks for cooperating writers on the supported Linux host."""

from __future__ import annotations

import fcntl
import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from whitebox_audit.errors import ExitCode, WhiteboxAuditError


@contextmanager
def exclusive_lock(path: Path) -> Iterator[None]:
    descriptor: int | None = None
    try:
        descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise WhiteboxAuditError("lock must be a regular file", ExitCode.POLICY_REJECTED)
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (OSError, WhiteboxAuditError) as error:
        if descriptor is not None:
            os.close(descriptor)
        raise WhiteboxAuditError(
            "artifact is locked or lock is unsafe", ExitCode.POLICY_REJECTED
        ) from error
    try:
        yield
    finally:
        os.close(descriptor)
