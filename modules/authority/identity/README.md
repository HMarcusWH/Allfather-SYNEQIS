# Replay an operator's evidence-read permission

`replay_evidence_read` evaluates the M02 permission `evidence.read` for an operator at a recorded instant. It reads an immutable N02 `EVIDENCE` record and checks the N01 source, tenant and workspace against its reference and payload. The caller supplies the record reference and its expected raw SHA-256 from a trusted source outside the store. The historical actor ID identifies the subject whose membership is being examined. Authentication of a current caller, capture provenance and completeness of the supplied table projections belong to the caller. The output describes the historical match and cannot be presented as an executable grant.

The product snapshot format `syneqis-m02-evidence-read/v1` records `observed_at`, `scope` and six bounded arrays of projected table rows. The [synthetic capture](tests/fixtures/evidence_read.json) shows the required fields. Use a single consistent database cut at the observation time. A different requested instant returns `InconsistentCut`. Independent references, exact input bytes and a trusted external digest preserve the basis for repeating the evaluation.

An active operator must belong to the requested tenant. The workspace must also be active in that tenant. Eligible memberships name that operator and workspace, have active status and satisfy `valid_from <= observed_at < valid_until`, with an open end for null. An active held role must explicitly grant `evidence.read`. Matched role IDs are sorted and deduplicated. All six table arrays are required, including empty ones. The reader validates every projected row before returning a finding. It checks the donor column widths, status and principal-type vocabularies, timestamp syntax, and primary keys, including the role and permission pair. An inconsistent tenant on a membership selected for the operator and workspace invalidates the capture.

The public source baseline is Loopia revision `f0a622f5ae12d52438a654ef82eed34f84c47e77`. The M02 guard implements the refusal order and active-membership predicate. Its permission register defines `evidence.read` and the identity migration defines the six source tables. [AccessGuard.php](https://github.com/HMarcusWH/allfather-loopia-p01/blob/f0a622f5ae12d52438a654ef82eed34f84c47e77/app/Substrate/M02/AccessGuard.php) · [Permissions.php](https://github.com/HMarcusWH/allfather-loopia-p01/blob/f0a622f5ae12d52438a654ef82eed34f84c47e77/app/Substrate/M02/Permissions.php) · [001_identity_scope.sql](https://github.com/HMarcusWH/allfather-loopia-p01/blob/f0a622f5ae12d52438a654ef82eed34f84c47e77/database/migrations/001_identity_scope.sql)

Run `cargo test --frozen --offline -p syneqis-identity`.

## Inspect an archived snapshot

Supply the independently selected record reference and trusted raw digest, the expected source and workspace, the historical operator ID, and the exact observation time. The subject's authentication must be established outside this command wherever a caller needs it.

```sh
syneqis-cli inspect-access --db records.sqlite3 --identity capture-ref.json \
  --source-system demo --tenant north --workspace lab --operator auditor \
  --as-of 2030-01-01T12:00:00.000Z --snapshot-sha256 "$TRUSTED_CAPTURE_SHA256"
```

A successful replay emits a `HISTORICAL_REPLAY` JSON object containing the scope-bearing reference, the verified raw digest, the subject and the observation time. `MATCHED` includes the matched role IDs. `DENIED` includes the M02 refusal code. Both represent completed evaluations and exit with status 0. An invalid pin, an unavailable or mismatched basis, malformed inputs and I/O failures produce a nonzero exit and a diagnostic on standard error.
