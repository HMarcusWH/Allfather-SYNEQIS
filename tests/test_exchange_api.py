"""Loopback HTTP tests over a native, verified and scoped Track A snapshot."""
from contextlib import closing
from http.client import HTTPConnection
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest

API = Path(__file__).resolve().parents[1] / "product/exchange/api"
sys.path.insert(0,str(API))
import server
import store
import projection
from contract import encode, digest


class Exchange(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.work = Path(tmp.name)/"source"
        cls.install = Path(os.environ["SYNEQIS_INSTALL"])
        cls.pin = hashlib.sha256((cls.install/"install-manifest.json").read_bytes()).hexdigest()
        cls.profile = server.installation(cls.pin)
        subprocess.run([cls.install/"bin/syneqis-track-a","demo","--work",cls.work],
                       check=True,stdout=subprocess.DEVNULL,timeout=140)
        cls.rows = projection.read_events(cls.work/"inbox.sqlite",
                                          cls.install/"bin/syneqis-track-a-check",cls.profile)

    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.state=self.root/"state"
        store.create(self.state,self.pin,self.profile)
        self.tokens={}
        for name,scope in (("primary","lab-a"),("second","lab-b"),("peer","lab-a")):
            key=self.root/name
            store.issue(self.state,name,key,600,("tenant-a",scope,"review-lab",["pilot"],300))
            self.tokens[name]=key.read_text().strip()
        self.http=server.Exchange(self.state,0,600)
        worker=threading.Thread(target=self.http.serve_forever,args=(0.02,),daemon=True)
        worker.start()
        self.addCleanup(self.http.server_close)
        self.addCleanup(worker.join,5)
        self.addCleanup(self.http.shutdown)

    def request(self,name="primary",query="",event=None,body=None,expect=200,extra=None):
        headers={"Authorization":"Bearer "+self.tokens.get(name,"invalid"),"Content-Type":"application/json"}
        headers.update(extra or {})
        with closing(HTTPConnection("127.0.0.1",self.http.server_port,timeout=5)) as client:
            suffix="/"+event+"/receipt" if event else query
            client.request("PUT" if event else "GET","/v1/evidence"+suffix,body,headers)
            result=client.getresponse()
            raw=result.read()
            self.assertEqual(result.status,expect,raw)
            self.assertEqual(result.getheader("Cache-Control"),"no-store")
            if expect==200:
                self.assertEqual(result.getheader("X-Allfather-Connection"),name)
            if expect in (429,503):
                self.assertTrue(result.getheader("Retry-After").isdigit())
            return json.loads(raw)

    def publish(self):
        self.assertEqual(store.publish(self.state,"pilot",self.rows)["added"],9)
        self.assertEqual(store.publish(self.state,"pilot",self.rows)["added"],0)

    def test_scoped_pages_aliases_and_freshness(self):
        self.request(expect=503)
        self.publish()
        page=self.request(query="?limit=2")
        self.assertTrue(page["has_more"])
        first=page["items"][0]
        self.assertNotEqual(first["evidence"]["case_id"],self.request("peer")["items"][0]["evidence"]["case_id"])
        self.assertEqual(len(self.request("second")["items"]),1)
        self.request("second",query="?cursor="+page["next_cursor"],expect=400)
        self.request("second",event=first["event_id"],body=encode(self.receipt(first)),expect=404)
        for word in ("tenant-a","lab-a","lab-b","timeline","principal","source_id","arguments","witnesses"):
            self.assertNotIn(word,json.dumps(page))
        with store.transaction(self.state,True) as db:
            db.execute("UPDATE sources SET checked=0")
        self.request(expect=503)

    def test_token_rotation_revocation_and_expiry(self):
        self.publish()
        previous=self.request(query="?limit=2")
        token=self.root/"fresh"
        store.issue(self.state,"primary",token,600)
        self.request(expect=401)
        self.tokens["primary"]=token.read_text().strip()
        self.assertEqual(previous,self.request(query="?limit=2"))
        store.revoke(self.state,"primary")
        self.request(expect=401)
        with store.transaction(self.state,True) as db:
            db.execute("UPDATE connections SET expires_at=0")
        self.request("peer",expect=401)

    @staticmethod
    def receipt(item):
        return dict(delivery="REFUSED",external_id="test-1",
                    source_receipt_sha256=item["evidence"]["source_receipt_sha256"])

    def test_receipt_recovery_and_conflicts(self):
        self.publish()
        item=self.request()["items"][0]
        event=item["event_id"]
        body=self.receipt(item)
        self.request(event=event,body=encode(dict(body,source_receipt_sha256="0"*64)),expect=409)
        ack=self.request(event=event,body=encode(body))
        self.assertEqual(ack,self.request(event=event,body=json.dumps(body,indent=2)))
        self.assertFalse(ack["authority_granted"])
        self.assertEqual(ack["receipt_id"],digest(["primary",event,body]))
        self.request(event=event,body=encode(dict(body,delivery="RECEIVED")),expect=409)
        self.assertTrue(store.inspect(self.state,True)["verified"])
        with store.transaction(self.state,True) as db:
            db.execute("DELETE FROM receipts")
        self.request(event=event,body=encode(dict(body,delivery="RECEIVED")),expect=503)
        with self.assertRaises(ValueError):
            store.inspect(self.state,True)

    def test_missing_source_and_broken_prefix(self):
        self.publish()
        with self.assertRaises(ValueError):
            store.publish(self.state,"pilot",self.rows[:-1])
        with self.assertRaises(ValueError):
            store.publish(self.state,"pilot",self.rows[::-1])
        with store.transaction(self.state,True) as db:
            db.execute("UPDATE connections SET max_age=0")
            db.execute("DELETE FROM sources")
        self.request(expect=503)
        with self.assertRaises(ValueError):
            store.inspect(self.state,True)
        with self.assertRaises(ValueError):
            store.publish(self.state,"pilot",self.rows)

    def test_failed_sync_holds_feed_until_reverified(self):
        self.publish()
        with self.assertRaises(ValueError):
            server.sync(self.state,"pilot",self.root/"absent")
        self.request(expect=503)
        self.assertEqual(server.sync(self.state,"pilot",self.work/"inbox.sqlite")["added"],0)
        self.assertEqual(len(self.request()["items"]),4)

    def test_input_limits_and_invalid_fields(self):
        self.publish()
        self.request("missing",expect=401)
        self.request(extra={"Origin":"http://localhost"},expect=400)
        for suffix in ("?limit=101","?limit=2&limit=2","?cursor=","?tenant=other","?workspace=lab-a"):
            self.request(query=suffix,expect=400)
        item=self.request()["items"][0]
        event=item["event_id"]
        self.request(event=event,body=b"x"*1025,expect=413)
        self.request(event=event,body=b"{}",extra={"Content-Type":"text/plain"},expect=415)
        self.request(event=event,body=encode(dict(self.receipt(item),authority_granted=True)),expect=400)
        self.request(event=event,body=b'{"delivery":"REFUSED",'+encode(self.receipt(item))[1:],expect=400)

    def test_rate_budget_is_per_connection(self):
        self.http.rate=2
        self.publish()
        self.request()
        self.request()
        self.request(expect=429)
        self.request("second")
