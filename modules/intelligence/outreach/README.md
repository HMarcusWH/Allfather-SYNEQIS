# Local outreach preparation

Run the local preview with an existing host-operated N03 authority database,
a native consent record store, a closed request and its detached SHA-256, and
the exact candidate content. Pipe the current operator's hexadecimal session
secret on standard input. The operation requires `outreach.prepare_local`.

```bash
syneqis-cli prepare-outreach --authority-db authority.sqlite \
  --consent-db consent.sqlite --request request.json \
  --request-sha256 "$request_sha256" --content content.json < "$session_file"
```

The request uses `syneqis-outreach-request/v1` with `scope` (`source_system`,
`tenant`, `workspace`), `subject`, `consent_through`, `consent_cut_sha256`, and
`content_sha256`. `syneqis-history checkpoint` calculates the full prefix
commitment for the consent store. A later appended revision invalidates a request
for the older cut. A superseding ineligible history entry records withdrawal.
A current eligible entry carries `syneqis-local-consent/v1`, the
`LOCAL_OUTREACH_DRAFT` purpose, and an `expires_at` UTC timestamp.

Content uses `syneqis-outreach-content/v1` with `title` and `body`. The result
contains those exact fields when an active consent head matches the requested
purpose at the authority evaluation time. Its status is `LOCAL_REVIEW_REQUIRED`.
Missing, expired, ambiguous, and withdrawn consent produce an empty draft.
Policy refusal returns its recorded authority position. The result is a scoped
preparation observation for the local decision workflow.

## Bind the preview to a release and local feedback

For the optional v2 profile, set the request schema to
`syneqis-outreach-request/v2` and supply a `release` object with
`audience`, `version`, `sha256` and `outcome_subject`. The current
`syneqis-local-consent/v2` grant must contain the identical object and
`content_sha256` in addition to the v1 grant fields. The release digest
names the owner-supplied version. It does not establish a publication,
delivery, or approval. Consent denial, expiry and withdrawal withhold the draft.

Use the designated separate subject in the same history for feedback.
Its eligible values have schema `syneqis-outreach-observation/v1` with
`subject`, `release`, `content_sha256`, `consent_sha256` (the original
consent observation payload digest), `observed_at` and `status` (`MET`,
`NOT_MET` or `DISPUTED`). Revisions may correct the outcome but must
retain the original measurement time, audience, content and grant. The
v2 preview reports a missing outcome as `UNOBSERVED`, competing heads as
`DISPUTED` and an ineligible outcome as `WITHDRAWN`. The revision chain
is advisory. Withdrawal of the consent itself withholds the outcome.
