"""
A lock on a file that the operating system releases when its holder ends,
however it ends. It therefore tells a running program from a dead one.
"""

import errno
import os
import time
from pathlib import Path
from typing import BinaryIO, Optional

if os.name == "nt":
    import msvcrt

    def _lock(file: BinaryIO) -> None:
        file.seek(0)
        msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)

    def _unlock(file: BinaryIO) -> None:
        file.seek(0)
        msvcrt.locking(file.fileno(), msvcrt.LK_UNLCK, 1)
else:
    import fcntl

    def _lock(file: BinaryIO) -> None:
        fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def _unlock(file: BinaryIO) -> None:
        fcntl.flock(file, fcntl.LOCK_UN)


# What locking a file that someone else has locked answers.
HELD = (errno.EACCES, errno.EAGAIN, errno.EDEADLK)


class FileLock:
    """One holder at a time, across threads and programs on this computer."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._file: Optional[BinaryIO] = None

    def acquire(self, wait: float = 0) -> bool:
        """
        Take the lock, trying for up to "wait" seconds.

        Raises:
            OSError: If the file cannot be created or locked at all.
        """
        deadline = time.monotonic() + wait
        file = open(self.path, "ab+")
        while True:
            try:
                _lock(file)
                self._file = file
                return True
            except OSError as e:
                if e.errno not in HELD:
                    file.close()
                    raise
                if time.monotonic() >= deadline:
                    file.close()
                    return False
                time.sleep(0.05)

    def release(self) -> None:
        """Give the lock back; harmless if it is not held."""
        if self._file is not None:
            file, self._file = self._file, None
            with file:
                _unlock(file)
