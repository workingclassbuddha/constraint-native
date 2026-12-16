from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from scripts.check_runtime_lock import check


class RuntimeLockTest(TestCase):
    def check_lock(self, lock):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "pyproject.toml").write_text(
                '[project]\ndependencies = ["cryptography>=50,<52", "Some_Pkg>=2"]\n', encoding="utf-8"
            )
            (root / "requirements-runtime.lock").write_text(lock, encoding="utf-8")
            return check(root)

    def test_exact_canonical_pins_and_transitive_pins(self):
        pins = self.check_lock("# Wheel pins\ncryptography==51.0.1\nsome-pkg==2.4 # direct\nother==1.0\n")
        self.assertEqual(set(pins), {"cryptography", "some-pkg", "other"})

    def test_original_packaged_crypto_pin_fails(self):
        with self.assertRaisesRegex(ValueError, r"cryptography==46\.0\.7 does not satisfy"):
            self.check_lock("cryptography==46.0.7\nsome-pkg==2.4\n")

    def test_missing_pin_fails(self):
        with self.assertRaisesRegex(ValueError, "cryptography is required"):
            self.check_lock("some-pkg==2.4\n")

    def test_rejects_resolution_shortcuts(self):
        for bad in (
            "some_pkg>=2", "some_pkg==2.*", "some_pkg==2.0; python_version >= '3.11'",
            "some_pkg==2.0\nsome-pkg==2.0", "some_pkg @ https://example.test/wheel",
            "-r other.txt",
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.check_lock("cryptography==51.0.1\n" + bad)
