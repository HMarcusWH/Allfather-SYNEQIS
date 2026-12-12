# Scoped assurance views

The local views executable recomputes supporting observations over a frozen
owner-selected dataset and the native I01 evidence history. Select the authority,
history, inbox and receipt store in the trusted local host. The request names one
workspace and one audience. A current locally issued session needs
`evidence.read` and the matching recipient-review permission. These permissions
are checked before the view is returned, including after a stored receipt exists.

```sh
syneqis-assurance-views compute VIEWS_DB AUTHORITY_DB HISTORY_DB INBOX_DB REQUEST.json REQUEST_SHA256 < session.hex
syneqis-assurance-views verify VIEWS_DB AUTHORITY_DB HISTORY_DB INBOX_DB REQUEST.json REQUEST_SHA256 RECEIPT_SHA256 < session.hex
```

The digests are lowercase SHA-256. The request uses
`syneqis-assurance-views-request/v1` with `scope`, `audience`, `cutoff`, `id`,
`revision`, `prior`, `records`, `incident_receipts` and `native_interfaces`.
Use UTC timestamps with millisecond precision. The cutoff is exclusive for I01
history events. Verify recomputes the original view and checks the retained bytes.
Hash the canonical receipt without the terminal CLI newline. A later receipt can
name `prior: {"revision":"1","sha256":"..."}` and advance its cutoff while
preserving every original row, in order. With no prior receipt, send null.

Each record has `kind`, `id`, `revision`, `author`, `predecessor`, and `details`.
A record reference has `kind`, `id`, `revision` and `sha256` of the complete
canonical record. References point to earlier rows. A predecessor links an exact
prior version of the same kind and identifier. Set it to null for an initial row.
The author is a declared local-source identity. It is not the CLI session holder
and confers no permissions.

A review link gives `case_id`, `position`, `receipt_sha256`, `subject_sha256` of
the canonical evidence subject, and `binding_id`. The current session reads the
native event and any successor in the selected audience. Expiry, supersession,
pending review, challenge, withdrawal and reviewer independence affect the
observation. Null gives an explicit missing observation. Policy approval,
applicability, assignment, role, access and disposition labels describe the
supplied local references and the supporting I01 review. They do not execute or
enforce the referenced decisions.

| Kind | Exact detail fields and local behavior |
| --- | --- |
| CONTROL | `catalogue_edition`, `applicability` as `APPLICABLE`, `NOT_APPLICABLE` or `WAIVED`, `reason`, `effective_from`, `effective_until`, and `review`. Pending or mixed-edition populations withhold a denominator. Expired waiver evidence requires review. |
| POLICY | `document_sha256`, `effective_from`, `effective_until`, `renewal_at`, `written_retention_days`, `approval`, and `observed_retention`. The written schedule and observed implementation retain separate evidence. |
| ASSIGNMENT | `policy`, `recipient_kind` as `PERSON` or `GROUP`, `recipient_id`, and `due_at`. An assignment observes acknowledgments separately. |
| ACKNOWLEDGMENT | `assignment`, `recipient_kind`, `recipient_id`, nullable `acknowledged_at`, and `review`. The assignment version and recipient both match. |
| ROLE | `entity_id`, `person_id`, `assignment_role` as `RESPONSIBLE`, `ACCOUNTABLE`, `CONSULTED` or `INFORMED`, `effective_from`, `effective_until`, and `review`. The person and author are separate from the reviewer. |
| GATE | `control`, `requirement_edition`, and `review`. Missing, stale, not-applicable and supported evidence remain distinct. Milestone disposition stays owner-pending. |
| ARTIFACT | `bundle_sha256`, `audience`, and `review`. The bundle pin must match the admitted reviewed receipt. |
| ACCESS | `artifact`, `audience`, `recipient_id`, `effect` as `ALLOW` or `DENY`, `effective_from`, `effective_until`, nullable `revoked_at`, and `review`. A view neither issues nor changes access. |
| HANDOFF | `access`, `artifact`, `audience`, `recipient_id`, and nullable `question_id`. Exact matching active references allow a descriptive local handoff with sign-off pending. |
| COLLECTION | `source_id`, `due_at`, `observation` as `DUE`, `MISSING`, `ATTEMPTED`, `SUCCESS` or `REFUSED`, nullable `observed_at`, `fresh_until`, `source_count`, `record_count`, and `review`. Only a successful receipt has observed counts and a freshness bound. |
| CONNECTOR | `source_id`, `available`, `activation` as `UNKNOWN`, `INACTIVE` or `ACTIVE`, nullable `collection`, and `controls`. Availability, activation, evidence and control references are independent observations. |
| NOTICE | `incident`, `rule_edition`, `audience`, `time_basis` as `DECLARED_AWARENESS` or `OWNER_CORRECTION`, `timezone` as `UTC` or an explicit numeric offset, nullable `aware_at`, `proposed_disposition` as `NOTIFY`, `DO_NOT_NOTIFY` or `UNDECIDED`, and `review`. Time corrections preserve the predecessor. No deadline or legal responsibility is inferred. |
| DELIVERY | `notice`, `audience`, `receipt_id`, `status` as `ATTEMPTED`, `DELIVERED` or `FAILED`, `occurred_at`, nullable `failure_code`, and `review`. The receipt is supplied by the fixture custodian. The executable sends nothing. |

For a notice, retain the native I01 case-work `head` envelope and place it in
`incident_receipts`. The notice's `incident` reference carries `case_id`,
`position` and `event_sha256`. The view compares the event bytes, scope and
audience against that pinned local observation. Use an empty list when no
incident is referenced.

`native_interfaces` is an optional-in-use list of requested IDs such as
`IP-021`. Supply an empty list if no registry queries are needed. Partner mappings
remain `PENDING_NATIVE_CONTRACT`. Views return no adapter or activation action.

Run `python3 -B tools/check_assurance_views.py --install INSTALL` from the exact
source checkout to replay the installed synthetic profiles against the native
recipient, evidence history and case-work commands.

## Inspect a synthetic retention history

`bin/syneqis-retention-check` reads one pinned schedule and an optional independent observation log. It reports supplied evidence and contradictions. It never changes a record, authorizes disposal, updates E015 or establishes operational compliance.

```sh
bin/syneqis-retention-check --schedule schedule.json --schedule-sha256 "$SCHEDULE_PIN" \
  --observations log.json --observations-sha256 "$LOG_PIN"
```

Both pins cover the exact UTF-8 file bytes. A schedule alone returns `UNKNOWN`. Each input is limited to 1 MiB. Use lowercase SHA-256 and UTC timestamps with milliseconds. The source checkout includes examples of missing logs, active holds and observed disposal in `tests/test_retention.py`.

- The `synthetic-retention/schedule/1` document has `schema`, `scope` (source_system, tenant, workspace, audience), `document_sha256`, nullable `approval_sha256`, boolean `applicable`, inclusive `effective_from`, exclusive `effective_until` and `written_retention_days` from 1 to 36,500.
- The `synthetic-retention/log/1` document has `schema`, the same `scope`, `schedule_sha256`, one `artifact_sha256`, an exclusive `cutoff` and up to 1,024 ordered `events`. Each has a consecutive integer `position` starting at 1, timestamp `at`, `operation`, unique `receipt_sha256` and nullable `reference`.
- Record `STORED`, `RETRIEVED`, `DISCLOSURE_ALLOWED`, `DISCLOSURE_DENIED` and `DISPOSAL_REFUSED` separately. `HOLD` blocks disposal. This example supports one active hold. `CLEAR` cites that hold's receipt or records a clear check with null when no hold is open. `DISPOSED` must cite the latest unrevoked `DISPOSAL_AUTHORIZED` receipt. Other references are null.

The synthetic interval starts at storage and uses 24-hour days. A disposal observation needs a clear hold check, applicable approved schedule and authorization at or after that interval, all within the effective window. Missing evidence, conflicting observations and unknown status return exit 10. Invalid files or pins return 20. Exit 0 reports a classified observation, including an active hold. A zero observation count leaves that operation unverified. Policy approval and log provenance still require independent owner evidence.
