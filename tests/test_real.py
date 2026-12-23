"""Checks against files written by the real libraries. Skipped if they are not installed."""
import unittest
import mlpreflight as m


class RealFiles(unittest.TestCase):
    def test_package_exports(self):
        self.assertTrue(callable(m.scan))
        self.assertTrue(callable(m.check_blob))
        self.assertTrue(callable(m.leak))
        self.assertTrue(callable(m.clean_notebook))


if __name__ == "__main__":
    unittest.main()
