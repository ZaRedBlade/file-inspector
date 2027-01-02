"""Printable runs in a file, with where they sit.

Two things this does that `strings` does not say out loud: it looks for UTF-16LE
as well as ASCII, and it never loses a run that straddles a read boundary. The
boundary handling is the fiddly part: a run that reaches the end of a block is
held back and rescanned with the next one, so the offset it reports is the offset
in the file, not the offset in the block.
"""

import re

from .reader import open_regular

CHUNK = 1024 * 1024
MAX_CARRY = 64 * 1024


def _printable(byte):
    return 0x20 <= byte <= 0x7E


class _Scanner:
    """Base for the byte-oriented and pair-oriented scanners."""

    width = 1

    def __init__(self, min_length):
        self.min_length = min_length
        self.pattern = self._compile(min_length)
        self.carry = b""
        self.base = 0

    def feed(self, chunk):
        data = self.carry + chunk
        found = self._scan(data)
        self._keep_tail(data)
        return found

    def flush(self):
        """Whatever is still held back at end of file is a real run if it is long enough."""
        if not self.carry:
            return []
        return self._scan(self.carry + b"\0" * self.width)

    def _keep_tail(self, data):
        start = self._open_run(data)
        if start is None:
            self.carry = b""
            self.base += len(data)
            return
        if len(data) - start >= MAX_CARRY:
            self.carry = b""
            self.base += len(data)
            return
        self.carry = data[start:]
        self.base += start

    def _open_run(self, data):
        raise NotImplementedError

    def _scan(self, data):
        raise NotImplementedError


class AsciiScanner(_Scanner):
    width = 1

    def _compile(self, min_length):
        return re.compile(rb"[\x20-\x7e]{%d,}" % min_length)

    def _scan(self, data):
        found = []
        for match in self.pattern.finditer(data):
            if match.end() == len(data):
                # it runs into the next block; the carry will find it whole
                continue
            found.append((self.base + match.start(), match.group().decode("ascii")))
        return found

    def _open_run(self, data):
        for index in range(len(data) - 1, -1, -1):
            if not _printable(data[index]):
                return index + 1 if index + 1 < len(data) else None
        return 0 if data else None


class Utf16LeScanner(_Scanner):
    """Characters whose high byte is zero, on even file offsets only."""

    width = 2

    def _keep_tail(self, data):
        # A trailing odd byte cannot be read as a pair yet, but dropping it would
        # shift every later pair by one and silently break the alignment.
        leftover = b""
        if len(data) % 2:
            leftover = data[-1:]
            data = data[:-1]
        super()._keep_tail(data)
        if leftover:
            self.carry += leftover

    def _compile(self, min_length):
        return re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_length)

    def _scan(self, data):
        found = []
        for match in self.pattern.finditer(data):
            if match.start() % 2 or match.end() >= len(data) - 1:
                # off the pair grid, or running into the next block
                continue
            text = match.group()[::2].decode("ascii")
            found.append((self.base + match.start(), text))
        return found

    def _open_run(self, data):
        limit = len(data) - 1
        index = (limit // 2) * 2
        while index >= 0:
            low, high = data[index], data[index + 1] if index + 1 < len(data) else 0
            if not (high == 0 and _printable(low)):
                return index + 2 if index + 2 < len(data) else None
            index -= 2
        return 0 if data else None


def extract(path, min_length=4, encodings=("ascii", "utf16le"), chunk_size=CHUNK):
    """Yield (offset, text) for printable runs in `path`, in file order."""
    scanners = []
    for name in encodings:
        if name == "ascii":
            scanners.append(AsciiScanner(min_length))
        elif name == "utf16le":
            scanners.append(Utf16LeScanner(min_length))
        else:
            raise ValueError("unknown encoding: %s" % name)

    with open_regular(path) as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            batch = []
            for scanner in scanners:
                batch.extend(scanner.feed(chunk))
            for offset, text in sorted(batch):
                yield offset, text

        tail = []
        for scanner in scanners:
            tail.extend(scanner.flush())
        for offset, text in sorted(tail):
            yield offset, text
