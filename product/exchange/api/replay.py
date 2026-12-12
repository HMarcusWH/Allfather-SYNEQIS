#!/usr/bin/env python3
"""Exercise the installed producer, local HTTP exchange and two isolated connectors."""
import argparse
from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import select
import sqlite3
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
BIN = Path(__file__).resolve().parent
sys.path.insert(0, str(BIN.parent / "share/syneqis/ops"))
from install_audit import check_tree, require, sha256


@contextmanager
def serve(state):
    child = subprocess.Popen([BIN/"syneqis-exchange-api", "serve","--state",state,"--port","0"],
                             stdout=subprocess.PIPE)
    try:
        require(select.select([child.stdout],[],[],25)[0], "Server startup timeout")
        info = json.loads(child.stdout.readline())
        require(info["host"]=="127.0.0.1" and info["port"]>0, "Loopback required")
        yield str(info["port"])
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        child.stdout.close()


def replay(work, pin):
    manifest = (BIN.parent/"install-manifest.json").read_bytes()
    require(sha256(manifest)==pin, "Unexpected installation")
    check_tree(BIN.parent,json.loads(manifest))
    work.mkdir(mode=0o700)
    pilot, state = work/"source",work/"state"

    def run(program,*args):
        return json.loads(subprocess.check_output([BIN/("syneqis-"+program), *args], timeout=180))

    def api(action,*args):
        return run("exchange-api",action,"--state",state,*args)

    def track(action,*args):
        return run("track-a",action,"--work",pilot,*args)

    def refresh():
        return api("sync","--source","pilot","--inbox",pilot/"inbox.sqlite")["added"]

    def current(label):
        row, = [r for r in track("status") if r["id"]==label and not r["superseded"]]
        return row

    api("init","--manifest-sha256",pin)
    require(len(track("demo"))==5, "Expected the five Track A cases")
    with tempfile.TemporaryDirectory() as secrets:
        def pull(name, port):
            data = run("exchange-client","--connection",name,"--token-file",Path(secrets)/name,
                       "--db",work/"consumer.sqlite","--port",port,"--limit","2")
            require(not data["has_more"],"Unfinished page")
            return data["imported"]

        for name in ("lab-a","lab-b"):
            api("authorize","--connection",name,"--workspace",name,"--tenant","tenant-a",
                "--audience","review-lab","--source","pilot","--token-file",Path(secrets)/name)
        require(refresh()==5 and refresh()==0, "Unexpected initial projection count")
        with serve(state) as port:
            require((pull("lab-a",port),pull("lab-b",port))==(4,1), "Wrong scope")
        old = current("missing-review")
        track("project","--id","missing-review","--revision","2","--previous",old["intent"],
              "--anchor-sha256",old["receipt"]["anchors"])
        track("deliver")
        request = ["--id","allow","--ack-sha256",current("allow")["ack_sha256"]]
        track("review",*request,"--actor","local-assessor","--action","REVIEWED","--reason","Checked")
        head = current("allow")["review_head"]
        track("rely",*request,"--actor","local-reliance-owner","--review-head",head,
              "--action","RELY","--reason","Local review")
        track("review",*request,"--actor","local-assessor","--previous-review",head,
              "--action","CHALLENGED","--reason","Recheck source")
        require(refresh()==4, "Expected correction and three local decisions")
        with serve(state) as port:
            require((pull("lab-a",port),pull("lab-a",port),pull("lab-b",port))==(4,0,0),
                    "Unexpected changes after restart")
        for name in ("lab-a","lab-b"):
            api("revoke","--connection",name)

    with closing(sqlite3.connect((work/"consumer.sqlite").resolve().as_uri()+"?mode=ro",uri=True)) as db:
        events = [json.loads(row[0]) for row in db.execute(
            "SELECT evidence FROM inbox WHERE connection='lab-a' AND ack IS NOT NULL ORDER BY seq")]
        require(len(events)==8 and events[-1]["reliance"]=="CHALLENGED" and
                events[-2]["reliance"]=="LOCAL_REVIEW_ONLY", "Review history mismatch")
        incomplete, = [x for x in events if x["intake"]=="PENDING"]
        fixed, = [x for x in events if x["revision"]==2]
        require(fixed["case_id"]==incomplete["case_id"] and fixed["observed"]==incomplete["observed"]
                and incomplete["controls"]["E015"]["behavior"]=="UNKNOWN"
                and fixed["controls"]["E015"]["behavior"]=="PASS", "Invalid disclosure correction")
    result = api("audit")
    require(result["verified"] and sum(c["acknowledged"] for c in result["connections"])==9
            and all(not c["active"] and not c["pending"] for c in result["connections"]), "Delivery gap")
    api("report","--connection","lab-a","--out",work/"exchange.html")
    return dict(schema="syneqis-local-exchange-replay/v1",manifest_sha256=pin,
                audit_head=result["audit_head"],initial_events=5,updates=4,acknowledged=9,
                duplicate_imports=0,partner_assessment="NOT_ASSESSED",authority_granted=False)


if __name__=="__main__":
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work",required=True,type=Path)
    parser.add_argument("--manifest-sha256",required=True)
    args=parser.parse_args()
    print(json.dumps(replay(args.work,args.manifest_sha256),sort_keys=True))
