"""Directories used through their file descriptors only (Phase 4B spec T9).

The detector runs as root and writes into folders that the dashboard user
owns: the console folder (`--console-dir`) and the dashboard outputs
(`--stats-file`, `--records-log`). Opening those files by path would let the
folder's owner put a symlink in the way and make root write somewhere else.
So a `SafeDir`:

- opens the folder once, `O_DIRECTORY|O_NOFOLLOW`, after an `lstat`, and
  checks the opened fd again with `fstat` (same inode, still a directory, the
  owner and mode asked for), so a swap between the check and the open is caught;
- writes a whole file as a temp file `O_CREAT|O_EXCL|O_NOFOLLOW` with a random
  name, then `os.replace`, both through the folder's fd (a planted symlink is
  replaced, never followed);
- appends through `O_APPEND|O_NOFOLLOW` on the folder's fd, to a regular file of
  the effective user with one link only (no symlink, no hard link to a root file).

POSIX only. `PlainDir` is the same interface over plain paths, without these
checks, for the tests on Windows; the detector builds it only off POSIX, where
it never runs as root.
"""

from __future__ import annotations

import os
import secrets
import stat


class SafeDirError(RuntimeError):
    """The folder or a file in it is not safe to use."""


def posix_ok() -> bool:
    return os.name == "posix" and hasattr(os, "O_NOFOLLOW") and os.open in os.supports_dir_fd


def _check(info: os.stat_result, what: str, owner_uid: int | None, mode: int | None) -> None:
    if stat.S_ISLNK(info.st_mode):
        raise SafeDirError(f"{what} is a symlink")
    if not stat.S_ISDIR(info.st_mode):
        raise SafeDirError(f"{what} is not a directory")
    if owner_uid is not None and info.st_uid != owner_uid:
        raise SafeDirError(f"{what} is owned by uid {info.st_uid}, expected {owner_uid}")
    if mode is not None and stat.S_IMODE(info.st_mode) != mode:
        raise SafeDirError(f"{what} has mode {stat.S_IMODE(info.st_mode):o}, expected {mode:o}")


class SafeDir:
    def __init__(self, path: str, owner_uid: int | None = None, mode: int | None = None,
                 parent: SafeDir | None = None) -> None:
        if not posix_ok():
            raise SafeDirError(f"{path}: needs a POSIX system (dir_fd, O_NOFOLLOW)")
        what = path if parent is None else f"{parent.path}/{path}"
        dir_fd = None if parent is None else parent.fd
        try:
            before = os.stat(path, dir_fd=dir_fd, follow_symlinks=False)
            _check(before, what, owner_uid, mode)
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
        except OSError as exc:
            raise SafeDirError(f"{what}: {exc}") from exc
        try:
            after = os.fstat(fd)
            _check(after, what, owner_uid, mode)
            if (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino):
                raise SafeDirError(f"{what} changed while it was opened")
        except BaseException:
            os.close(fd)
            raise
        self.fd = fd
        self.path = what

    def sub(self, name: str, owner_uid: int | None = None, mode: int | None = None) -> SafeDir:
        return SafeDir(name, owner_uid, mode, parent=self)

    def write_atomic(self, name: str, data: bytes, mode: int = 0o644) -> None:
        tmp = f".{name}.{secrets.token_hex(6)}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode, dir_fd=self.fd)
        try:
            os.write(fd, data)
        except BaseException:
            os.close(fd)
            os.unlink(tmp, dir_fd=self.fd)
            raise
        os.close(fd)
        os.replace(tmp, name, src_dir_fd=self.fd, dst_dir_fd=self.fd)

    def open_append(self, name: str, mode: int = 0o644) -> int:
        """An fd for appending to `name`: a regular file of the effective user, one link only."""
        fd = os.open(name, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, mode, dir_fd=self.fd)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
            os.close(fd)
            raise SafeDirError(f"{self.path}/{name} is not a regular file of uid {os.geteuid()} with one link")
        return fd

    def append(self, name: str, data: bytes) -> None:
        fd = self.open_append(name)
        try:
            os.write(fd, data)
        finally:
            os.close(fd)

    def close(self) -> None:
        try:
            os.close(self.fd)
        except OSError:
            pass


class PlainDir:
    """The same interface over plain paths, WITHOUT the checks above: off POSIX (the tests on Windows) only."""

    def __init__(self, path: str) -> None:
        if not os.path.isdir(path):
            raise SafeDirError(f"{path} is not a directory")
        self.path = path

    def write_atomic(self, name: str, data: bytes, mode: int = 0o644) -> None:
        tmp = os.path.join(self.path, f".{name}.{secrets.token_hex(6)}.tmp")
        with open(tmp, "wb") as handle:
            handle.write(data)
        os.replace(tmp, os.path.join(self.path, name))

    def open_append(self, name: str, mode: int = 0o644) -> int:
        return os.open(os.path.join(self.path, name), os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0),
                       mode)

    def append(self, name: str, data: bytes) -> None:
        fd = self.open_append(name)
        try:
            os.write(fd, data)
        finally:
            os.close(fd)

    def close(self) -> None:
        pass


def output_dir(path: str) -> tuple[SafeDir | PlainDir, str]:
    """The folder of an output file of the detector, opened safely, and the file's name in it."""
    folder, name = os.path.split(os.path.abspath(path))
    if not name:
        raise SafeDirError(f"{path}: not a file path")
    return (SafeDir(folder) if posix_ok() else PlainDir(folder)), name
