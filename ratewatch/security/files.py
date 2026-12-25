"""Cross-platform file locking and restrictive file permissions for secrets & DB."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator


def restrict_file_permissions(path: Path) -> bool:
    """Restrict file access to the current user only (chmod 600 on POSIX, icacls on Windows)."""
    if not path.exists():
        return False
    try:
        if os.name == "posix":
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
            return True
        if sys.platform == "win32":
            username = os.environ.get("USERNAME", "")
            if not username:
                return False
            # Remove inherited permissions and grant only current user full control
            result = subprocess.run(
                [
                    "icacls",
                    str(path),
                    "/inheritance:r",
                    "/grant:r",
                    f"{username}:(R,W)",
                ],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            return result.returncode == 0
    except Exception:
        return False
    return False


class LockBusyError(RuntimeError):
    """Raised when another RateWatch run already holds the execution lock."""


@contextmanager
def exclusive_run_lock(lock_path: Path, timeout_seconds: float = 0.0) -> Iterator[None]:
    """Acquire an OS-level non-blocking (or bounded wait) exclusive lockfile.

    Prevents overlapping cron/Task Scheduler/daemon executions from duplicating checks.
    """
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + max(0.0, timeout_seconds)
    fh = open(lock_path, "a+b")
    locked = False
    try:
        while True:
            try:
                if os.name == "nt":
                    import msvcrt

                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except OSError as exc:
                if time.monotonic() >= deadline:
                    raise LockBusyError(
                        f"Another RateWatch runner is currently active (lock: {lock_path})."
                    ) from exc
                time.sleep(0.25)

        fh.seek(0)
        fh.truncate()
        fh.write(f"pid={os.getpid()}\n".encode("utf-8"))
        fh.flush()
        yield
    finally:
        if locked:
            try:
                if os.name == "nt":
                    import msvcrt

                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
        fh.close()
