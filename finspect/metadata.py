"""What the filesystem says about a file.

Every field here is a claim made by the filesystem, not by the file. That
distinction is the point of the module: a timestamp can be rewritten without
touching a byte of content, so none of these numbers prove who made a file or
when it really appeared.
"""

import grp
import os
import pwd
import stat as stat_module
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .reader import stat_regular


@dataclass(frozen=True)
class Metadata:
    path: Path
    size: int
    blocks: int
    mode: int
    uid: int
    gid: int
    inode: int
    links: int
    device: int
    mtime: float
    atime: float
    ctime: float

    @property
    def mode_string(self):
        return stat_module.filemode(self.mode)

    @property
    def permissions(self):
        return self.mode & 0o7777

    @property
    def size_on_disk(self):
        return self.blocks * 512

    @property
    def sparse(self):
        return self.size_on_disk < self.size

    @property
    def owner(self):
        try:
            return pwd.getpwuid(self.uid).pw_name
        except KeyError:
            return str(self.uid)

    @property
    def group(self):
        try:
            return grp.getgrgid(self.gid).gr_name
        except KeyError:
            return str(self.gid)


def read_metadata(path):
    """Return the filesystem's account of `path`, refusing non-regular files."""
    target, info = stat_regular(path)
    return Metadata(
        path=target,
        size=info.st_size,
        blocks=getattr(info, "st_blocks", 0),
        mode=info.st_mode,
        uid=info.st_uid,
        gid=info.st_gid,
        inode=info.st_ino,
        links=info.st_nlink,
        device=info.st_dev,
        mtime=info.st_mtime,
        atime=info.st_atime,
        ctime=info.st_ctime,
    )


def format_time(epoch, tz=None):
    """Render an epoch as local time with its UTC offset, which a bare clock reading hides."""
    when = datetime.fromtimestamp(epoch, tz=tz or timezone.utc)
    if tz is None:
        when = when.astimezone()
    return when.strftime("%Y-%m-%d %H:%M:%S %z")


def human_size(size):
    """Bytes as a person reads them, without pretending to more precision than that."""
    units = ("KiB", "MiB", "GiB", "TiB")
    value = float(size)
    for unit in units:
        value /= 1024.0
        if value < 1024.0:
            return "%.1f %s" % (value, unit)
    return "%.1f PiB" % (value / 1024.0)


def describe_blocks(meta):
    """The on-disk line. A sparse file is the only case worth a comment."""
    text = "%d bytes" % meta.size_on_disk
    if meta.sparse:
        text += " (sparse: %d bytes of content, the rest is holes)" % meta.size
    return text
