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


## N03 local current authority (development)

The separate Rust module local provides an owner-custodied, current M02 request-permission service for synthetic operators. It derives the bounded role/membership/permission semantics from the same Loopia revision named above, without treating a historical replay as an authentication event. No external authentication provider or service principal is implemented. No real tenant data, partner activity, network operation or execution grant is enabled.

A trusted local host, not an untrusted request, opens a dedicated SYNA SQLite database, explicitly installs a current policy under an independently supplied raw SHA-256 pin, and issues a short-lived random bearer secret after identifying the operator outside the service. The secret proves possession of a local session, not a person's real-world identity. The administrative handle and its private database directory must remain under that host's exclusive custody. Arbitrary code with the same filesystem or process access is outside this boundary.

The current policy schema is syneqis-m02-local-policy/v1: the six-table projection and exact three-part scope from the example above, with that schema name and **without** observed_at. It represents one source/tenant/workspace, validates all rows, refuses foreign or dangling memberships, duplicate keys, invalid intervals and unsupported permissions, and is distinct from historical evidence. It supports a closed subset of the donor M02 permission vocabulary needed by the next decision modules. It does not import unprojected donor rows, M03 capability contracts or production policy.

- install_policy requires an exact raw pin and expected current generation (None at genesis). Policy revisions are append-only and cannot change the store's scope. A replacement invalidates every earlier session. The trusted owner must approve the actual policy contents; a digest alone does not grant authority.
- issue_session accepts an active local operator and a TTL of 1–3600 seconds. A 256-bit random secret is returned only to the trusted issuer, and only its SHA-256 is stored. The host must transport and retain that secret securely. No secret is placed in the public example, audit finding or CLI arguments.
- evaluate derives the operator from the credential, checks revocation, policy generation, validity and exact requested scope, then active membership and explicit role permission. The service uses its SQLite UTC clock rather than accepting a requester-supplied time. Recorded time provides a clock rollback fence, subject to owner-controlled storage and host clock integrity.
- revoke_session is terminal for that session and preserves the first revocation on retry. It is an owner operation, not a request available to a session holder.

Every well-formed evaluation with an installed policy commits its positive or negative finding with the actual current policy generation, digest, scope and timestamp in one SQLite write transaction. Refusal is not a database error. An operational/storage error returns no finding. The receipt is data only: may_request is not a capability, approval, effect, or a promise of future permission. Later action owners must evaluate current authority at their own governing transaction boundary, not cache this result.

The four tables, append-only triggers and covering timestamp indexes are admitted only under the exact versioned schema. The clock fence seeks four indexed maxima rather than scanning accumulated history. A query-plan regression requires those four indexed searches. SQLite is the local durable mechanism; administrator-level database tampering and rollback, credential transport, real account login, OS service separation, backup/restore and M03 capability/contract authority are not qualified here.

Run cargo test --frozen --offline -p syneqis-identity. The historical and local tests include wrong-secret, wrong-scope, excluded permission, terminal revocation, expiry, policy replacement, foreign database and history controls.
