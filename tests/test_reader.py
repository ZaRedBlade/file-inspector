import os
import tempfile
import unittest
from pathlib import Path

from finspect.reader import HEAD_SIZE, NotAFileError, UnreadableError, read_head


class ReadHeadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def write(self, name, payload):
        path = self.dir / name
        path.write_bytes(payload)
        return path

    def test_reads_whole_small_file(self):
        path = self.write("small.bin", b"hello")
        head = read_head(path)
        self.assertEqual(head.data, b"hello")
        self.assertEqual(head.size, 5)

    def test_stops_at_the_head_size(self):
        path = self.write("big.bin", b"a" * (HEAD_SIZE + 500))
        head = read_head(path)
        self.assertEqual(len(head.data), HEAD_SIZE)
        self.assertEqual(head.size, HEAD_SIZE + 500)

    def test_empty_file_is_not_an_error(self):
        head = read_head(self.write("empty.bin", b""))
        self.assertEqual(head.data, b"")
        self.assertEqual(head.size, 0)

    def test_missing_file(self):
        with self.assertRaises(NotAFileError):
            read_head(self.dir / "nope.bin")

    def test_directory_is_refused(self):
        with self.assertRaises(NotAFileError):
            read_head(self.dir)

    def test_fifo_is_refused_without_blocking(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("no mkfifo on this platform")
        fifo = self.dir / "pipe"
        os.mkfifo(fifo)
        with self.assertRaises(NotAFileError):
            read_head(fifo)

    def test_unreadable_file(self):
        path = self.write("locked.bin", b"secret")
        os.chmod(path, 0o000)
        self.addCleanup(os.chmod, path, 0o600)
        if os.geteuid() == 0:
            self.skipTest("root reads everything")
        with self.assertRaises(UnreadableError):
            read_head(path)


if __name__ == "__main__":
    unittest.main()
