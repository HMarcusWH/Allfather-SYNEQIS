# N10: bounded audience-scoped release

This first native slice uses the existing public D0 T04 synthetic producer. The
exact source cut from producer release `n10-fixture` is pinned and retained as
N04 evidence in the same source-system, tenant and workspace. No arbitrary
source cut or live business input is accepted.

The release planner prepares two deterministic D0 projections in memory. Both
use the same source identities and bounds. The full audience retains the
request, checkpoint and outcome; the limited audience receives only the
request, with its operation and configuration fields withheld. Common header
metadata and omission identities remain visible by design. The expected
synthetic case remains the same for both audiences.

The exact native proposal contains the original cut digest and each audience's
policy, expected-set and prepared manifest digests. The council and arbiter
lead to a separate synthetic human approval. One N06 local record consumption
commits the exact descriptor; retry recovers that same effect. A denied
proposal produces no release. Only then does the demonstration atomically
publish both audience directories, without replacing an existing destination.

Run `syneqis-cli release-demo --out NEW_DIRECTORY`. The output directory is
owner-private. Only the individual `release/review-full` or
`release/review-limited` subtree is an audience artifact. Never distribute
the authority DB, source DB, source cut, approved plan or sibling audience
directory to a recipient. The owner-side independent checker uses the
existing standalone effect checker and D0 disclosure verifier with externally
retained pins. It does not report P05 acknowledgement, verified trust,
completeness, production authorization or external delivery.

The new pure preparation API does not itself enforce authority. The installed
demo is a bounded integration witness, not a general release service. Durable
restart/reconciliation of file publication, arbitrary source and audience
policies, P05 recipient intake/acknowledgement and live transports remain open.
