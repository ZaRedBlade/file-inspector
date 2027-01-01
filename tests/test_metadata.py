import os
import tempfile
import unittest
from datetime import timedelta, timezone
from pathlib import Path

from finspect.metadata import format_time, human_size, read_metadata
from finspect.reader import NotAFileError


class MetadataTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def write(self, name, payload=b"data", mode=0o640):
        path = self.dir / name
        path.write_bytes(payload)
        os.chmod(path, mode)
        return path

    def test_mode_is_reported_both_ways(self):
        meta = read_metadata(self.write("six-forty.bin"))
        self.assertEqual(meta.permissions, 0o640)
        self.assertEqual(meta.mode_string, "-rw-r-----")

    def test_owner_is_resolved_to_a_name(self):
        meta = read_metadata(self.write("owned.bin"))
        self.assertEqual(meta.uid, os.getuid())
        self.assertTrue(meta.owner)
        self.assertNotEqual(meta.owner, str(meta.uid))

    def test_size_and_blocks(self):
        meta = read_metadata(self.write("some.bin", b"x" * 5000))
        self.assertEqual(meta.size, 5000)
        self.assertGreater(meta.size_on_disk, 0)
        self.assertFalse(meta.sparse)

    def test_a_hole_is_reported_as_sparse(self):
        path = self.dir / "hole.bin"
        path.write_bytes(b"start")
        os.truncate(path, 1024 * 1024)
        meta = read_metadata(path)
        self.assertEqual(meta.size, 1024 * 1024)
        self.assertTrue(meta.sparse)
        self.assertLess(meta.size_on_disk, meta.size)

    def test_mtime_round_trips_through_the_formatter(self):
        path = self.write("stamped.bin")
        os.utime(path, (1700000000, 1700000000))
        meta = read_metadata(path)
        self.assertEqual(meta.mtime, 1700000000)
        self.assertEqual(format_time(meta.mtime, tz=timezone.utc), "2023-11-14 22:13:20 +0000")
        self.assertEqual(format_time(meta.mtime, tz=timezone(timedelta(hours=2))),
                         "2023-11-15 00:13:20 +0200")

    def test_a_symlink_is_followed_to_its_target(self):
        target = self.write("real.bin", b"12345")
        link = self.dir / "link.bin"
        os.symlink(target, link)
        self.assertEqual(read_metadata(link).size, 5)

    def test_directory_is_refused(self):
        with self.assertRaises(NotAFileError):
            read_metadata(self.dir)

    def test_fifo_is_refused(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("no mkfifo on this platform")
        fifo = self.dir / "pipe"
        os.mkfifo(fifo)
        with self.assertRaises(NotAFileError):
            read_metadata(fifo)

    def test_missing_file_is_refused(self):
        with self.assertRaises(NotAFileError):
            read_metadata(self.dir / "nope.bin")

    def test_human_size(self):
        self.assertEqual(human_size(0), "0.0 KiB")
        self.assertEqual(human_size(1536), "1.5 KiB")
        self.assertEqual(human_size(5 * 1024 * 1024), "5.0 MiB")


if __name__ == "__main__":
    unittest.main()
