"""Bounded Linux file collection and exclusive local report output."""

import os
import secrets
import stat
from contextlib import contextmanager
from itertools import islice


class Unavailable(OSError):
    """The input is unsafe, unsupported, or exceeds a collection limit."""


def components(path):
    if path == "/":
        return []
    if not path.startswith("/") or any(part in {"", ".", ".."} for part in path.split("/")[1:]):
        raise Unavailable("Expected a literal absolute path.")
    return path.split("/")[1:]


class LinuxFiles:
    """Pin checked inodes before reading. Resolve no source symlinks."""

    def __init__(self, root="/"):
        self.root = root

    @contextmanager
    def directory(self, path, readable=False):
        flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        handle = os.open("/", os.O_PATH | flags)
        try:
            for part in components(self.root) + components(path):
                candidate = os.open(part, os.O_PATH | flags, dir_fd=handle)
                os.close(handle)
                handle = candidate
            if readable:
                candidate = os.open(".", os.O_RDONLY | flags, dir_fd=handle)
                os.close(handle)
                handle = candidate
            yield handle
        finally:
            os.close(handle)

    @contextmanager
    def file(self, path):
        parent, basename = path.rsplit("/", 1)
        components(path)
        with self.directory(parent or "/") as directory:
            handle = os.open(basename, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            try:
                info = os.fstat(handle)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise Unavailable("Expected a regular file with one link.")
                yield handle, info
            finally:
                os.close(handle)

    def read(self, path, limit=512 * 1024):
        with self.file(path) as (pinned, info):
            if info.st_size > limit:
                raise Unavailable("File exceeds size limit.")
            # /proc/self/fd is the kernel's alias of our own validated open descriptor.
            flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
            with os.fdopen(os.open(f"/proc/self/fd/{pinned}", flags), "rb") as stream:
                data = stream.read(limit + 1)
        if len(data) > limit:
            raise Unavailable("File exceeds read limit.")
        return data.decode("utf-8", errors="replace")

    def metadata(self, path):
        if path == "/":
            with self.directory("/") as directory:
                return os.fstat(directory)
        parent, basename = path.rsplit("/", 1)
        components(path)
        with self.directory(parent or "/") as directory:
            info = os.stat(basename, dir_fd=directory, follow_symlinks=False)
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            raise Unavailable("Expected a regular file or directory.")
        return info

    def names(self, path, limit):
        with self.directory(path, readable=True) as directory, os.scandir(directory) as entries:
            names = [entry.name for entry in islice(entries, limit + 1)]
        if len(names) > limit:
            raise Unavailable("Directory exceeds entry limit.")
        return sorted(names)


def write_report(path, data):
    """Write beside the destination, then publish without ever replacing a name."""
    if not path.startswith("/"):
        path = os.path.join(os.getcwd(), path)
    components(path)
    parent, name = path.rsplit("/", 1)
    with LinuxFiles().directory(parent or "/") as directory:
        info = os.fstat(directory)
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise Unavailable("Report parent must be owned by the operator and non-shared.")
        temporary = ".readiness-" + secrets.token_hex(16)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        descriptor = os.open(temporary, flags, 0o600, dir_fd=directory)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(data.encode("utf-8"))
                stream.flush()
                os.fsync(stream.fileno())
            os.link(temporary, name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
        finally:
            os.unlink(temporary, dir_fd=directory)
