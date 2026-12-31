import hashlib
import os
import tempfile
import unittest
from pathlib import Path

from finspect.hashing import hash_file
from finspect.reader import NotAFileError, UnreadableError


class HashFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def write(self, name, payload):
        path = self.dir / name
        path.write_bytes(payload)
        return path

    def test_empty_file(self):
        read, digests = hash_file(self.write("empty.bin", b""))
        self.assertEqual(read, 0)
        self.assertEqual(digests["md5"], "d41d8cd98f00b204e9800998ecf8427e")
        self.assertEqual(digests["sha256"],
                         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

    def test_abc(self):
        read, digests = hash_file(self.write("abc.bin", b"abc"))
        self.assertEqual(read, 3)
        self.assertEqual(digests["md5"], "900150983cd24fb0d6963f7d28e17f72")
        self.assertEqual(digests["sha256"],
                         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_many_blocks_match_one_shot(self):
        payload = bytes(range(256)) * 4096          # 1 MiB, every byte value
        path = self.write("blocky.bin", payload)
        read, digests = hash_file(path, chunk_size=7)
        self.assertEqual(read, len(payload))
        self.assertEqual(digests["md5"], hashlib.md5(payload).hexdigest())
        self.assertEqual(digests["sha256"], hashlib.sha256(payload).hexdigest())

    def test_one_algorithm_only(self):
        _read, digests = hash_file(self.write("one.bin", b"abc"), algorithms=("sha256",))
        self.assertEqual(list(digests), ["sha256"])

    def test_unknown_algorithm_is_refused(self):
        path = self.write("abc.bin", b"abc")
        with self.assertRaises(ValueError):
            hash_file(path, algorithms=("md5", "crc32"))

    def test_directory_is_refused(self):
        with self.assertRaises(NotAFileError):
            hash_file(self.dir)

    def test_missing_file_is_refused(self):
        with self.assertRaises(NotAFileError):
            hash_file(self.dir / "nope.bin")

    def test_unreadable_file_is_refused(self):
        path = self.write("locked.bin", b"secret")
        os.chmod(path, 0o000)
        self.addCleanup(os.chmod, path, 0o600)
        if os.geteuid() == 0:
            self.skipTest("root reads everything")
        with self.assertRaises(UnreadableError):
            hash_file(path)


if __name__ == "__main__":
    unittest.main()
