import tempfile
import unittest
from pathlib import Path

from cybertoolkit.security import (
    check_password_strength,
    check_url_safety,
    compare_hashes,
    sha256_file,
)


class SecurityToolkitTests(unittest.TestCase):
    def test_password_strength_returns_expected_fields(self):
        result = check_password_strength("A-longer!Sample9")
        self.assertIn(result["rating"], {"Weak", "Moderate", "Strong"})
        self.assertIn("score", result)
        self.assertIn("suggestions", result)

    def test_common_password_is_weak(self):
        self.assertEqual(check_password_strength("password")["rating"], "Weak")

    def test_sha256_file_and_compare(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.txt"
            path.write_text("hello", encoding="utf-8")
            digest = sha256_file(path)
            self.assertEqual(len(digest), 64)
            self.assertTrue(compare_hashes(digest, digest.upper()))

    def test_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            sha256_file("this-file-should-not-exist.txt")

    def test_url_checker_does_not_need_network(self):
        result = check_url_safety("http://example.com/login")
        self.assertTrue(result["format_valid"])
        self.assertTrue(result["warnings"])
        self.assertIn("does not visit", result["note"])


if __name__ == "__main__":
    unittest.main()
