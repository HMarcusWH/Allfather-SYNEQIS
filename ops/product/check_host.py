#!/usr/bin/env python3
"""Exercise offline runtime prerequisites on the intended local filesystem."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import platform
import shutil
import sqlite3
import subprocess
import sys
import tempfile


sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "share/syneqis/ops" if HERE.name == "bin" else HERE.parents[1] / "tools"))
from atomic_publish import publish_directory


# Run the same isolated interpreter as the native storage worker. A second
# connection in the parent process alone would not demonstrate cross-process locks.
WORKER = """
import json, sqlite3, sys
if sys.version_info < (3, 11):
    sys.exit("System Python 3.11+ required")
db = sqlite3.connect(sys.argv[1], timeout=0)
db.execute("CREATE TEMP TABLE strict_test(i INTEGER) STRICT")
if db.execute("SELECT i FROM probe").fetchall() != [(1,)]:
    sys.exit("Reader did not return the committed snapshot")
try:
    db.execute("BEGIN IMMEDIATE")
except sqlite3.OperationalError as error:
    if error.sqlite_errorcode != sqlite3.SQLITE_BUSY:
        raise
else:
    sys.exit("Concurrent writer was admitted")
db.close()
print(json.dumps({"python": sys.version.split()[0], "sqlite": sqlite3.sqlite_version}))
"""


def probe(directory, minimum_free):
    if sys.version_info < (3, 11) or platform.system() != "Linux" or platform.machine() != "x86_64":
        raise ValueError("Use x86-64 Linux with Python 3.11 or later")
    libc = os.confstr("CS_GNU_LIBC_VERSION") or ""
    if not libc.startswith("glibc ") or tuple(map(int, libc.split()[1].split(".")[:2])) < (2, 39):
        raise ValueError("glibc 2.39 or later required")
    if not os.access("/proc/self/status", os.R_OK):
        raise ValueError("Mount a readable /proc filesystem")
    free = shutil.disk_usage(directory).free
    if minimum_free < 0 or free < minimum_free:
        raise ValueError(f"Invalid or unsatisfied free-space budget ({free} available bytes)")
    with tempfile.TemporaryDirectory(prefix=".syneqis-probe-", dir=directory) as temp:
        root = Path(temp)
        stage, destination = root / "stage", root / "destination"
        stage.mkdir()
        destination.mkdir()
        try:
            publish_directory(stage, destination)
        except FileExistsError:
            pass
        else:
            raise ValueError("Publication replaced a competing directory")
        destination.rmdir()
        publish_directory(stage, destination)
        database = destination / "probe.sqlite"
        with closing(sqlite3.connect(database, isolation_level=None)) as db:
            if db.execute("PRAGMA journal_mode=WAL").fetchone() != ("wal",):
                raise ValueError("WAL mode unavailable")
            db.execute("CREATE TABLE probe(i INTEGER) STRICT")
            db.execute("INSERT INTO probe VALUES(1)")
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT INTO probe VALUES(2)")
            worker = subprocess.run(["/usr/bin/python3", "-I", "-B", "-c", WORKER, database],
                                    capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL)
            if worker.returncode:
                raise ValueError(f"System SQLite probe failed: {worker.stderr.strip()}")
            db.rollback()
    return {"schema": "syneqis-host-observation/v1", "glibc": libc,
            "python": sys.version.split()[0], "sqlite": sqlite3.sqlite_version,
            "worker": json.loads(worker.stdout), "available_bytes": free, "minimum_free_bytes": minimum_free,
            "checked": ["procfs", "rename_noreplace", "sqlite_strict", "wal_snapshot", "writer_exclusion"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True, help="existing writable directory on the target volume")
    parser.add_argument("--minimum-free-bytes", type=int, default=0, help="optional site-specific minimum free space")
    args = parser.parse_args()
    try:
        print(json.dumps(probe(args.directory.resolve(strict=True), args.minimum_free_bytes), sort_keys=True))
    except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError) as error:
        parser.exit(1, f"Host check failed: {error}\n")


if __name__ == "__main__":
    main()
