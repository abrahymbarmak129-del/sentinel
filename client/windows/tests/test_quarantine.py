import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from thertix_agent.quarantine import Quarantine, sha256_of  # noqa: E402
from thertix_agent.store import Store  # noqa: E402


class QuarantineTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="thertix-q-")
        self.store = Store(os.path.join(self.root, "db.sqlite"))
        self.q = Quarantine(os.path.join(self.root, "quarantine"), self.store)
        self.victim = os.path.join(self.root, "Downloads", "invoice.pdf.exe")
        os.makedirs(os.path.dirname(self.victim))
        with open(self.victim, "wb") as fh:
            fh.write(b"MZ demo payload")

    def tearDown(self):
        self.store.close()
        shutil.rmtree(self.root, ignore_errors=True)

    def test_move_rename_and_record(self):
        digest = sha256_of(self.victim)
        record = self.q.quarantine_file(self.victim, rule_id="file_double_extension", event_id=7)
        self.assertFalse(os.path.exists(self.victim))
        self.assertTrue(os.path.exists(record["quarantine_path"]))
        self.assertTrue(record["quarantine_path"].endswith(".quarantined"))
        self.assertEqual(record["sha256"], digest)
        self.assertTrue(os.path.exists(record["quarantine_path"] + ".json"))
        with open(record["quarantine_path"], "rb") as fh:
            self.assertEqual(fh.read(), b"MZ demo payload")
        items = self.q.list()
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["original_path"], self.victim)

    def test_restore_puts_file_back(self):
        record = self.q.quarantine_file(self.victim, rule_id="file_double_extension")
        result = self.q.restore(record["id"])
        self.assertEqual(result["restored_to"], self.victim)
        with open(self.victim, "rb") as fh:
            self.assertEqual(fh.read(), b"MZ demo payload")
        self.assertTrue(os.path.exists(self.victim + ".thertix-restored.json"))
        with self.assertRaises(ValueError):
            self.q.restore(record["id"])

    def test_restore_does_not_overwrite(self):
        record = self.q.quarantine_file(self.victim, rule_id="file_double_extension")
        with open(self.victim, "wb") as fh:
            fh.write(b"new file with the same name")
        result = self.q.restore(record["id"])
        self.assertTrue(result["restored_to"].endswith(".restored.exe"))
        with open(self.victim, "rb") as fh:
            self.assertEqual(fh.read(), b"new file with the same name")
        with open(result["restored_to"], "rb") as fh:
            self.assertEqual(fh.read(), b"MZ demo payload")

    def test_no_delete_code_path(self):
        source = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                   "thertix_agent", "quarantine.py"), encoding="utf-8").read()
        for forbidden in ("os.remove(", "os.unlink(", "shutil.rmtree("):
            self.assertNotIn(forbidden, source)


if __name__ == "__main__":
    unittest.main()
