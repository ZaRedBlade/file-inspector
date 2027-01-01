"""Getting at a file without trusting it.

Two ways in, both of which refuse the same things: a directory, a device node, a
FIFO that would block forever, or a file the user cannot read. `read_head` stops
after the first block; `open_regular` hands back a handle for a full pass.
"""

import stat
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

# 32 KiB + 16 bytes: ISO 9660 keeps its "CD001" at 0x8001, and that is the
# furthest magic byte offset in the table so far.
HEAD_SIZE = 0x8000 + 16


class InspectError(Exception):
    """Something stopped us before we could read the file."""


class NotAFileError(InspectError):
    """The path exists but is not a regular file."""


class UnreadableError(InspectError):
    """The path looks right but the bytes did not come out."""


@dataclass(frozen=True)
class Head:
    path: Path
    size: int
    data: bytes


def _stat(target):
    try:
        return target.stat()
    except FileNotFoundError:
        raise NotAFileError("no such file: %s" % target)
    except PermissionError:
        raise UnreadableError("no permission to stat %s" % target)
    except OSError as exc:
        raise UnreadableError("cannot stat %s: %s" % (target, exc.strerror or exc))


def stat_regular(path):
    """Stat `path`, refusing anything that is not a regular file."""
    target = Path(path).expanduser()
    info = _stat(target)
    if stat.S_ISDIR(info.st_mode):
        raise NotAFileError("%s is a directory" % target)
    if not stat.S_ISREG(info.st_mode):
        raise NotAFileError("%s is not a regular file" % target)
    return target, info


def read_head(path, size=HEAD_SIZE):
    """Return the first `size` bytes of `path` plus its real size on disk."""
    target, info = stat_regular(path)
    try:
        with target.open("rb") as handle:
            data = handle.read(size)
    except PermissionError:
        raise UnreadableError("no permission to read %s" % target)
    except OSError as exc:
        raise UnreadableError("cannot read %s: %s" % (target, exc.strerror or exc))
    return Head(path=target, size=info.st_size, data=data)


@contextmanager
def open_regular(path):
    """Open `path` for a full read, refusing anything that is not a regular file."""
    target, _info = stat_regular(path)
    try:
        handle = target.open("rb")
    except PermissionError:
        raise UnreadableError("no permission to read %s" % target)
    except OSError as exc:
        raise UnreadableError("cannot read %s: %s" % (target, exc.strerror or exc))
    try:
        yield handle
    finally:
        handle.close()
