"""Submit the reviewed sample to the matching locally running reference server."""
import sys
import argparse
from http.client import HTTPConnection
from pathlib import Path

sys.dont_write_bytecode = True
if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from reference_contract import ROUTES, ROOT, examples, label, receipt, sample
from reference_wire import canonical, decode, require


def submit(folder, port):
    files = list(folder.glob("session-*.json"))
    if len(files) != 1:
        raise SystemExit("Use a fresh exercise directory with one active local service.")
    roles = decode(files[0].read_bytes())
    feed = sample()
    for n, body in examples().items():
        slug, _, role, _, _ = ROUTES[n]
        headers = {"Authorization": "Bearer " + roles[role], "X-Pilot-Channel": feed.channel,
                   "X-Feed-SHA256": feed.pin, "Content-Type": "application/json"}
        client = HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            client.request("POST", ROOT + "/" + slug, canonical(body), headers)
            reply = client.getresponse()
            view = decode(reply.read())
            if reply.status not in (200, 201):
                raise SystemExit(f"{label(n)} refused with HTTP {reply.status}. Check example and state.")
            require(view["receipt_sha256"] == receipt(feed.channel, n, body) and view["record"] == body
                    and view["authority_granted"] is False and view["partner_assessment"] == "NOT_ASSESSED")
            print(label(n), reply.status, view["stage"], view["receipt_sha256"], view["journal_sha256"])
        finally:
            client.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    submit(args.state, args.port)
