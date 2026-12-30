"""Getting the head of a file without trusting it.

Nothing here reads a file past the first block. A file that is 4 GB and a file
that is 4 bytes cost the same to look at, and a FIFO or a device node is refused
instead of being opened and waited on forever.
"""

import stat
from dataclasses import dataclass
from pathlib import Path

# 32 KiB + 16 bytes: ISO 9660 keeps its "CD001" at 0x8001, and that is the
# furthest magic byte offset in the table so far.
HEAD_SIZE = 0x8000 + 16


class InspectError(Exception):
    """Something stopped us before we could name the file."""


class NotAFileError(InspectError):
    """The path exists but is not a regular file."""


class UnreadableError(InspectError):
    """The path looks right but the bytes did not come out."""


@dataclass(frozen=True)
class Head:
    path: Path
    size: int
    data: bytes


def read_head(path, size=HEAD_SIZE):
    """Return the first `size` bytes of `path` plus its real size on disk."""
    target = Path(path).expanduser()

    try:
        info = target.stat()
    except FileNotFoundError:
        raise NotAFileError("no such file: %s" % target)
    except PermissionError:
        raise UnreadableError("no permission to stat %s" % target)
    except OSError as exc:
        raise UnreadableError("cannot stat %s: %s" % (target, exc.strerror or exc))

    if stat.S_ISDIR(info.st_mode):
        raise NotAFileError("%s is a directory" % target)
    if not stat.S_ISREG(info.st_mode):
        raise NotAFileError("%s is not a regular file" % target)

    try:
        with target.open("rb") as handle:
            data = handle.read(size)
    except PermissionError:
        raise UnreadableError("no permission to read %s" % target)
    except OSError as exc:
        raise UnreadableError("cannot read %s: %s" % (target, exc.strerror or exc))

    return Head(path=target, size=info.st_size, data=data)
