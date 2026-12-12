"""Offline recovery exercise for one closed, fully disclosed Track A execution."""
from contextlib import closing
import json
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "product/exchange/native_evidence"))
import track_a as pilot
import recipient

STORES = ("allow/source.sqlite", "outbox.sqlite", "inbox.sqlite")
SCHEMA = "track-a/closed-recovery/1"


def require(condition):
    if not condition:
        raise ValueError("inconsistent recovery cut")


def inventory(root):
    files = {}
    for path in sorted(root.rglob("*")):
        require(not path.is_symlink() and (path.is_dir() or path.is_file()))
        if path.is_file():
            files[path.relative_to(root).as_posix()] = pilot.sha(path.read_bytes())
    return files


def logical_cut(root):
    """Derive the cut anew from the stores and the detached operator copies."""
    case = root / "allow"

    def read(name):
        return json.loads((case / name).read_bytes())

    original = read("original.json")
    source, anchors = original["source"], read("anchors.json")
    witnesses = source["witnesses"]
    require(pilot.attest(source) == original["anchors"] == anchors)
    require(read("before.json") == {"grant": witnesses["grant"], "owner": witnesses["owner"],
                                    "request": source["request"]})
    require(read("callback.json") == witnesses["observer"] and read("ledger.json") == witnesses["ledger"])
    require((case / "initial.json").read_bytes() == (case / "retry.json").read_bytes())
    require(read("expected.json") == source["journal"]["expected"])
    require(read("policy.json") == json.loads((pilot.SHARE / "profile.json").read_bytes())["disclosure"])
    require(read("wire/manifest.json") == source["journal"]["manifest"])
    require([read("wire/" + m["path"]) for m in source["journal"]["manifest"]["members"]]
            == source["journal"]["records"])
    with closing(sqlite3.connect((case / "source.sqlite").as_uri() + "?immutable=1", uri=True)) as db:
        db.row_factory = sqlite3.Row
        grant, = db.execute("SELECT * FROM fixture_grants")
        require(dict(grant) == witnesses["grant"])
        ledger = []
        previous = None
        for row in db.execute("SELECT * FROM fixture_rows ORDER BY position"):
            event = dict(row, previous=previous)
            event["envelope_sha256"] = pilot.sha(event.pop("envelope"))
            previous = recipient.digest(event)
            ledger.append(event)
        require(ledger == witnesses["ledger"])
    packet, receipt = read("packet-1.json"), read("receipt-1.json")
    require(packet == dict(source, withheld=[]) and pilot.check(packet, anchors) == receipt)
    with recipient.connection(root / "outbox.sqlite", False) as db:
        sent, = recipient.versions(db, "allow")
    with recipient.connection(root / "inbox.sqlite", False) as db:
        received, = recipient.versions(db, "allow")
    require(sent["content"] == received["content"] and sent["ack"] == received["ack"])
    require(sent["content"]["packet"] == packet and sent["content"]["anchors"] == anchors
            and sent["content"]["receipt"] == receipt)
    row, = recipient.status(root / "inbox.sqlite")
    require(row["review"] == "REVIEWED" and row["intent"] == sent["intent"])
    return {"authority": recipient.digest(read("before.json")), "anchors": recipient.digest(anchors),
            "source_tip": previous, "intent": sent["intent"], "ack": row["ack_sha256"],
            "review_head": row["review_head"], "receipt": row["receipt_sha256"],
            "observation": receipt["observation"], "attempts": sent["attempts"]}


def restore(archive, manifest, external_pin, target):
    require(not target.exists() and not target.is_symlink() and pilot.sha(manifest) == external_pin)
    expected = json.loads(manifest)
    require(expected["schema"] == SCHEMA and inventory(archive) == expected["files"])
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        staged = Path(tmp) / "restored"
        shutil.copytree(archive, staged, symlinks=True)
        require(inventory(staged) == expected["files"])
        cut = logical_cut(staged)
        require(cut == expected["cut"] and inventory(staged) == expected["files"])
        staged.rename(target)
    return {"schema": SCHEMA, "manifest_sha256": external_pin, "cut": cut,
            "stores": {name: expected["files"][name] for name in STORES},
            "gaps": ["LIVE_AUTHORITY_NOT_EXERCISED", "PARTNER_CUSTODY_NOT_EXERCISED"]}


class Recovery(unittest.TestCase):
    def test_closed_cut_rejects_tamper_then_recovers_without_execution(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            live, archive, target = (base / name for name in ("live", "archive", "target"))
            capture = pilot.start(live, "allow", "allow", [])
            ack, = recipient.transfer(live / "outbox.sqlite", live / "inbox.sqlite", pilot.check)
            event = recipient.review(live / "inbox.sqlite", "allow", recipient.digest(ack),
                                     "local-assessor", "REVIEWED", "Closed recovery drill")
            # All native children have exited and every delivery/review connection is closed.
            for name in STORES:
                with closing(sqlite3.connect(live / name)) as db:
                    self.assertEqual(db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0], 0)
                for suffix in ("-wal", "-shm", "-journal"):
                    self.assertFalse((live / (name + suffix)).exists())
            # Retire only the four transient callback endpoints after the workers exit.
            for phase in ("initial", "retry"):
                for name in ("entered", "ack"):
                    endpoint = live / "allow" / phase / name
                    self.assertTrue(endpoint.is_fifo())
                    endpoint.unlink()
            cut = logical_cut(live)
            self.assertEqual((cut["intent"], cut["review_head"]), (capture["intent"], recipient.digest(event)))
            self.assertEqual(cut["observation"]["calls"], 1)
            files = inventory(live)
            manifest = pilot.encode({"schema": SCHEMA, "cut": cut, "files": files})
            pin = pilot.sha(manifest)  # Keep outside the backup and the restoration target.
            shutil.copytree(live, archive)
            self.assertEqual(inventory(archive), files)
            shutil.rmtree(live)
            with self.assertRaises(ValueError):
                restore(archive, manifest, "0"*64, target)
            stale = pilot.encode({"schema": SCHEMA, "cut": dict(cut, review_head=None), "files": files})
            with self.assertRaises(ValueError):
                restore(archive, stale, pilot.sha(stale), target)
            for name in (*STORES, "allow/anchors.json", "allow/callback.json", "allow/receipt-1.json"):
                path = archive / name
                original = path.read_bytes()
                path.write_bytes(original + b" ")
                with self.assertRaises(ValueError):
                    restore(archive, manifest, pin, target)
                self.assertFalse(target.exists())
                path.write_bytes(original)
            with patch.object(pilot, "invoke", side_effect=AssertionError("unexpected execution")):
                report = restore(archive, manifest, pin, target)
                detached = base / "recovery-receipt.json"
                pilot.write(detached, report)
                recovered = json.loads(detached.read_bytes())
                self.assertEqual(recovered["cut"], cut)
                self.assertEqual(recovered["manifest_sha256"], pin)
                self.assertEqual(recovered["stores"], {name: files[name] for name in STORES})
                self.assertEqual(pilot.project(target, "allow", [], 1, None, capture["anchors"]), capture)
                self.assertEqual(recipient.transfer(target / "outbox.sqlite", target / "inbox.sqlite",
                                                    pilot.check), [])
                self.assertEqual(logical_cut(target), cut)
                with self.assertRaises(ValueError):
                    restore(archive, manifest, pin, target)
                self.assertEqual(inventory(target), files)


if __name__ == "__main__":
    unittest.main()
