"""Hashes of a whole file.

Read once, in fixed blocks, so a 4 GB file costs the same memory as a 4 byte one.
"""

import hashlib

from .reader import open_regular

CHUNK = 1024 * 1024

ALGORITHMS = ("md5", "sha256")


def hash_file(path, algorithms=ALGORITHMS, chunk_size=CHUNK):
    """Return (bytes read, {algorithm: hex digest}) for the file at `path`."""
    digests = {}
    for name in algorithms:
        try:
            digests[name] = hashlib.new(name)
        except ValueError:
            raise ValueError("unknown hash algorithm: %s" % name)

    read = 0
    with open_regular(path) as handle:
        while True:
            block = handle.read(chunk_size)
            if not block:
                break
            read += len(block)
            for digest in digests.values():
                digest.update(block)

    return read, {name: digest.hexdigest() for name, digest in digests.items()}
