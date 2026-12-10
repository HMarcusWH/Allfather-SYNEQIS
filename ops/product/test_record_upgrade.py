"""Check that a retained SQLite cut is complete without sidecars."""

from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest

from record_upgrade import backup, closed_database_digest, fresh_output


class StandaloneBackupTest(unittest.TestCase):
    def test_publication_is_atomic_and_refuses_a_competing_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "output"
            with fresh_output(output, ()) as stage:
                (stage / "proof").write_bytes(b"checked")
                self.assertFalse(output.exists())
            self.assertEqual((output / "proof").read_bytes(), b"checked")

            collision = root / "collision"
            with self.assertRaises(FileExistsError):
                with fresh_output(collision, ()) as stage:
                    (stage / "proof").write_bytes(b"checked")
                    collision.mkdir()
            self.assertEqual(list(collision.iterdir()), [])

    def test_backup_copies_committed_wal_and_needs_no_sidecar(self):
        with tempfile.TemporaryDirectory() as temporary, closing(sqlite3.connect(Path(temporary) / "prior.sqlite")) as reader:
            root = Path(temporary)
            source = root / "prior.sqlite"
            copy = root / "checkpoint.sqlite"
            self.assertEqual(reader.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",))
            reader.execute("CREATE TABLE fixture (value INTEGER)")
            reader.execute("INSERT INTO fixture VALUES (1)")
            reader.commit()
            reader.execute("BEGIN")
            self.assertEqual(reader.execute("SELECT value FROM fixture").fetchall(), [(1,)])
            with closing(sqlite3.connect(source)) as writer:
                writer.execute("INSERT INTO fixture VALUES (2)")
                writer.commit()
            self.assertTrue((root / "prior.sqlite-wal").exists())
            backup(source, copy)

            with closing(sqlite3.connect(copy.as_uri() + "?mode=ro", uri=True)) as reopened:
                self.assertEqual(reopened.execute("PRAGMA journal_mode").fetchone(), ("delete",))
                self.assertEqual(reopened.execute("SELECT value FROM fixture ORDER BY value").fetchall(), [(1,), (2,)])
            self.assertEqual(reader.execute("SELECT value FROM fixture").fetchall(), [(1,)])
            self.assertRegex(closed_database_digest(copy), r"^[0-9a-f]{64}$")

            sidecar = root / "checkpoint.sqlite-wal"
            sidecar.touch()
            with self.assertRaisesRegex(ValueError, "Unexpected SQLite sidecar"):
                closed_database_digest(copy)


if __name__ == "__main__":
    unittest.main()
