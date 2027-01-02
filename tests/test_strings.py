import os
import tempfile
import unittest
from pathlib import Path

from finspect.reader import NotAFileError
from finspect.strings import extract


class AsciiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def write(self, name, payload):
        path = self.dir / name
        path.write_bytes(payload)
        return path

    def test_finds_a_run_with_its_offset(self):
        path = self.write("a.bin", b"\x00\x01\x02hello\x00\xff")
        self.assertEqual(list(extract(path, encodings=("ascii",))), [(3, "hello")])

    def test_short_runs_are_dropped(self):
        path = self.write("a.bin", b"abc\x00abcd\x00")
        self.assertEqual(list(extract(path, min_length=4, encodings=("ascii",))), [(4, "abcd")])

    def test_a_run_across_a_read_boundary_survives_once(self):
        payload = b"\x00\x00" + b"abcdefghij" + b"\x00\x00"
        path = self.write("a.bin", payload)
        found = list(extract(path, chunk_size=4, encodings=("ascii",)))
        self.assertEqual(found, [(2, "abcdefghij")])

    def test_odd_chunk_sizes_do_not_shift_offsets(self):
        payload = b"\x00\x00\x00" + b"0123456789abcdef" + b"\x00"
        path = self.write("a.bin", payload)
        for chunk in (1, 3, 5, 7):
            with self.subTest(chunk=chunk):
                found = list(extract(path, chunk_size=chunk, encodings=("ascii",)))
                self.assertEqual(found, [(3, "0123456789abcdef")])

    def test_two_runs_keep_their_order(self):
        path = self.write("a.bin", b"first\x00second\x00")
        self.assertEqual(list(extract(path, encodings=("ascii",))),
                         [(0, "first"), (6, "second")])

    def test_nothing_printable(self):
        path = self.write("a.bin", bytes(range(0, 32)))
        self.assertEqual(list(extract(path, encodings=("ascii",))), [])


class Utf16Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def write(self, name, payload):
        path = self.dir / name
        path.write_bytes(payload)
        return path

    def test_finds_utf16le_on_an_even_offset(self):
        path = self.write("u.bin", b"\x00\x01" + "hello".encode("utf-16-le") + b"\x00\x00")
        self.assertEqual(list(extract(path, encodings=("utf16le",))), [(2, "hello")])

    def test_misaligned_text_is_not_reported_as_utf16(self):
        path = self.write("u.bin", b"\x00" + "hello".encode("utf-16-le") + b"\x00")
        self.assertEqual(list(extract(path, encodings=("utf16le",))), [])

    def test_ascii_and_utf16_in_the_same_file(self):
        payload = b"plain\x00\x00\x00" + "wide".encode("utf-16-le")
        path = self.write("both.bin", payload)
        found = dict(list(extract(path)))
        self.assertEqual(found.get(0), "plain")
        self.assertEqual(found.get(8), "wide")

    def test_unknown_encoding_is_refused(self):
        path = self.write("u.bin", b"hello")
        with self.assertRaises(ValueError):
            list(extract(path, encodings=("utf32le",)))

    def test_directory_is_refused(self):
        with self.assertRaises(NotAFileError):
            list(extract(self.dir))


if __name__ == "__main__":
    unittest.main()
