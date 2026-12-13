"""Optional local round trip through an existing Allfather governed_feed.py reader."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.dont_write_bytecode = True
if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from demo import session, verify
from reference_contract import examples, sample
from reference_wire import canonical, decode, digest, require

AT = "2030-02-01T00:00:00.000Z"


def exercise(reader, folder):
    rows = examples()
    db = folder / "example.sqlite"
    prior = []
    records, previous = [], None
    for number, name in enumerate(("reviewed", "challenged", "corrected"), 1):
        feed = sample(name)
        path = Path(__file__).resolve().parent / "examples" / (name + ".json")
        args = ["--feed", str(path), "--feed-sha256", feed.pin, "--recipient", "peer-a",
                "--workspace", "lab-a", "--at", AT, *prior]
        prior = ["--previous", str(path), "--previous-sha256", feed.pin]

        def run(command, *options):
            result = subprocess.run([sys.executable, "-IB", reader, command, *args, *options],
                                    check=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=30)
            output = decode(result.stdout)
            require(output["authority_granted"] is False and output["partner_assessment"] == "NOT_ASSESSED")
            return output

        def persist(kind, value):
            file = folder / f"{name}-{kind}.json"
            file.write_bytes(canonical(value))
            return ["--" + kind, str(file), "--" + kind + "-sha256", digest(value)]

        observed = run("read")
        case = next(iter(feed.latest))
        require(observed["current"][0]["event_id"] == feed.latest[case]["event_id"])
        delivery = "REFUSED" if name == "corrected" else "RECEIVED"
        with session(db, name) as server:
            post = dict(rows[1], version=number, previous_sha256=previous, payload=feed.reference(case, delivery))
            source = verify(server, 201, n=1, entry=post)
            previous = source["receipt_sha256"]
            data = source["details"]
            require(digest(data["delivery_return"]) == data["delivery_sha256"])
            current = ["--event-id", data["event_id"], *persist("receipt", data["delivery_return"])]
            if name == "reviewed":
                review = verify(server, 201, n=2, entry=rows[2])
                detail = review["details"]
                require(digest(detail["declaration"]) == detail["declaration_sha256"])
                current.extend(persist("assessment", detail["declaration"]))
                historical = current.copy()
            else:
                old = run("reconcile", *historical)
                require(not old["latest_for_case"] and old["recipient_declaration"]["historical_only"])
                prior_review = verify(server, 200, n=2, pin=review["receipt_sha256"])
                require(prior_review["stage"] == "HELD" and "declaration" not in prior_review["details"])
            result = run("reconcile", *current)
            require(result["latest_for_case"] and result["delivery"] == delivery)
            if name == "reviewed":
                declared = result["recipient_declaration"]
                require(not declared["historical_only"] and declared["assurance"] == "PINNED_ONLY"
                        and not declared["reviewer_authenticated"] and declared["control"] == "B006")
            records.append(dict(example=name, delivery=result["delivery"], stage=source["stage"],
                                prior_review_historical=name != "reviewed", partner_assessment=result["partner_assessment"]))
    return records


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reader", type=Path, help="Path to Allfather product/exchange/api/governed_feed.py")
    with TemporaryDirectory() as directory:
        print(json.dumps(exercise(parser.parse_args().reader.resolve(strict=True), Path(directory)), indent=2))
