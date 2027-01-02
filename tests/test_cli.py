import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(*args):
    return subprocess.run(
        [sys.executable, "-m", "finspect", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def write(self, name, payload):
        path = self.dir / name
        path.write_bytes(payload)
        return path

    def test_identifies_a_png(self):
        path = self.write("pixel.png", b"\x89PNG\r\n\x1a\n" + b"\0" * 40)
        result = run("identify", str(path))
        self.assertEqual(result.returncode, 0)
        self.assertIn("PNG image", result.stdout)
        self.assertIn("at offset 0", result.stdout)

    def test_unknown_file_exits_two(self):
        path = self.write("notes.txt", b"plain text, no magic")
        result = run("identify", str(path))
        self.assertEqual(result.returncode, 2)
        self.assertIn("unknown", result.stdout)

    def test_missing_file_exits_one_and_says_so(self):
        result = run("identify", str(self.dir / "missing.bin"))
        self.assertEqual(result.returncode, 1)
        self.assertIn("no such file", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_hashes_a_file(self):
        path = self.write("abc.bin", b"abc")
        result = run("hash", str(path))
        self.assertEqual(result.returncode, 0)
        self.assertIn("900150983cd24fb0d6963f7d28e17f72", result.stdout)
        self.assertIn("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                      result.stdout)

    def test_hash_takes_one_algorithm(self):
        path = self.write("abc.bin", b"abc")
        result = run("hash", str(path), "--algo", "md5")
        self.assertEqual(result.returncode, 0)
        self.assertIn("md5", result.stdout)
        self.assertNotIn("sha256", result.stdout)

    def test_hash_rejects_an_unknown_algorithm(self):
        path = self.write("abc.bin", b"abc")
        result = run("hash", str(path), "--algo", "crc32")
        self.assertEqual(result.returncode, 1)
        self.assertIn("unknown hash algorithm", result.stderr)

    def test_meta_reports_the_filesystem_view(self):
        path = self.write("meta.bin", b"12345")
        result = run("meta", str(path))
        self.assertEqual(result.returncode, 0)
        for label in ("size", "on disk", "mode", "owner", "mtime", "ctime"):
            self.assertIn(label, result.stdout)

    def test_meta_refuses_a_directory(self):
        result = run("meta", str(self.dir))
        self.assertEqual(result.returncode, 1)
        self.assertIn("is a directory", result.stderr)

    def test_strings_prints_offset_and_text(self):
        path = self.write("s.bin", b"\x00\x01" + b"a string here" + b"\x00")
        result = run("strings", str(path), "--min", "6")
        self.assertEqual(result.returncode, 0)
        self.assertIn("00000002  a string here", result.stdout)

    def test_strings_rejects_a_bad_minimum(self):
        path = self.write("s.bin", b"abc")
        result = run("strings", str(path), "--min", "0")
        self.assertEqual(result.returncode, 1)
        self.assertIn("--min must be at least 1", result.stderr)

    def test_directory_exits_one(self):
        result = run("identify", str(self.dir))
        self.assertEqual(result.returncode, 1)
        self.assertIn("is a directory", result.stderr)


if __name__ == "__main__":
    unittest.main()
