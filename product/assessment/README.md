# Frozen local assessment

This I02 slice recomputes an evidence-coverage metric and reconciles reports for a frozen synthetic population. It uses N03 authorization, the I01 recipient-backed case history and the N02 immutable record store. It preserves native assessment as `NOT_ASSESSED`. The output is a reproducible arithmetic and lineage record.

Only the local `SYNTHETIC_T04` / `N10-T04` population or its historical example alias `fixture-edition-1` / `control-1` can cite a reviewed N10 event in the coverage metric. The binding itself selects the exact revision. For distinct local B006, D003 and E015 tests use the [execution profile](../exchange/native_evidence/README.md). The domain examples below illustrate lineage on fictional data. They cannot establish a supplier or retention claim.

## Inputs and result

The local operator supplies the independently retained SHA-256 pin for each of the two raw JSON inputs. The scope and the audience must agree with the provisioned authority. The assessment window must have ended by the authority's observed clock. The upper endpoint is exclusive for I01 case events. Assessment reserves the I01 history before checking the N03 clock, using the same lock order as an I01 writer, so an earlier in-flight event settles before observation. A citation binds the exact case, event position, receipt SHA-256 and predicate. Citing an earlier event when a later event already existed at the cut fails. A later challenge can change a new cut while the earlier receipt remains reproducible.

- `syneqis-assessment-population/v1` has `schema`, `assessment`, `revision`, `catalogue_edition`, `scope`, `audience`, `window_start`, `window_end`, `controls` and `findings`. Scope contains `source_system`, `tenant` and `workspace`. Each control has `control`, `predicate`, `weight`, `applicable` and `review`. A review is null or an object with `case`, `position` and `receipt_sha256`. A finding has `finding` and its list of `controls`. One control row represents one frozen assessment predicate. The local profile disallows counting the same cited review event twice.
- `syneqis-assessment-reports/v1` has `schema` and an `exports` array. Each export declares its `name`, `grain`, `count`, `members`, `population_sha256`, `assessment`, `revision`, `catalogue_edition`, `scope`, `audience`, `window_start` and `window_end`. Members are null for a count-only source. Otherwise they are identifiers, or objects containing `finding` and `control` for `FINDING_MEMBERSHIP`.

The exact `local-supported-weight/v1` metric is the sum of supported weights over the sum of applicable weights. The ratio is null for an empty applicable population. The receipt exposes assessed, unresolved, supported and excluded rows. A local gap, challenge, expiry, withdrawal, and missing review each retain their own state. The metric uses no pass threshold or rounding.

Report rows compare only within a matching frozen population, edition, scope, audience and window. Each grain has its own count. The grains are `APPLICABLE_CONTROL`, `ASSESSED_CONTROL`, `FINDING` and `FINDING_MEMBERSHIP`. Comparable reports retain missing, extra and duplicate membership evidence separately from headline-count disagreement. A count-only match keeps member completeness unobserved. A report with incomparable metadata preserves its declared grain and count while listing the basis differences.

## Local entry point

```sh
syneqis-assessment compute ASSESSMENT_DB AUTHORITY_DB I01_DB P05_INBOX \
  POPULATION POPULATION_SHA256 REPORTS REPORTS_SHA256 < SESSION_FILE

syneqis-assessment verify ASSESSMENT_DB AUTHORITY_DB I01_DB P05_INBOX \
  POPULATION POPULATION_SHA256 REPORTS REPORTS_SHA256 RECEIPT_SHA256 < SESSION_FILE
```

The owner provisions the N03 session outside the assessment tool. Provide its hex encoding on standard input. The history and inbox paths point to the existing local product records. `compute` retains one immutable canonical receipt per assessment revision. An exact retry is idempotent and changed content at the same identity conflicts. `verify` recomputes against the currently accessible historical evidence and compares the independent receipt pin and exact retained bytes. The pin covers the canonical JSON body before the CLI's trailing newline.

## Domain assessment and local decision readback

```sh
syneqis-assessment compute-domain ASSESSMENT_DB AUTHORITY_DB I01_DB P05_INBOX \
  POPULATION POPULATION_SHA256 < SESSION_FILE
syneqis-assessment verify-domain ASSESSMENT_DB AUTHORITY_DB I01_DB P05_INBOX \
  POPULATION POPULATION_SHA256 RECEIPT_SHA256 < SESSION_FILE
syneqis-assessment domain-action ASSESSMENT_DB AUTHORITY_DB I01_DB P05_INBOX \
  POPULATION POPULATION_SHA256 RECEIPT_SHA256 < SESSION_FILE
syneqis-assessment observe-domain-decision ASSESSMENT_DB AUTHORITY_DB I01_DB P05_INBOX \
  POPULATION POPULATION_SHA256 RECEIPT_SHA256 LEDGER_SEQUENCE LEDGER_ENTRY_SHA256 < SESSION_FILE
```

A local `syneqis-assessment-domain-population/v1` document supplies `assessment`,
`revision`, `catalogue_edition`, `integration`, `scope`, `audience`,
`window_start`, `window_end` and `members`. Each member has a distinct
`subject`, typed `facts` and `evidence` links. A link contains a profile
`role`, the I01 `case`, `position`, `predicate` and exact `receipt_sha256`.
The operator supplies the independently retained SHA-256 of the entire raw
population. The command checks current N03 access and matches each supplied
link to the exact I01 event at the exclusive cut. Shared sources can support
multiple roles. Member totals count subjects at the declared grain. Missing
links and stored review gaps remain distinct from observed evidence.

The command stores the original population and its projected receipt in one
immutable N02 batch. Exact retry reuses both records. Changed content at
the same assessment identity conflicts. `domain-action` verifies the receipt
and emits the compact canonical local-record action that binds its digest
and identity. Use those exact bytes as the N04 proposed action for independent
N06 approval and local consumption. `observe-domain-decision` requires an
authorized decision-history reader and verifies the exact consumed ledger
entry against the action digest. A signed but unconsumed entry remains a
review decision. The observed local record carries no native disposition.

| Integration | Grain | Local facts and evidence roles |
| --- | --- | --- |
| IP-004 | Posture signal | Pinned baseline and current samples with source revision, observation clock, and nullable integer value. `expected` names an optional frozen `STABLE` or `DRIFT` comparator. Roles `baseline`, `current`. |
| IP-019 | Tenant risk | Versioned template and assumptions, explicit `local-risk-grid/v1`, optional inherent and residual likelihood and impact, optional displayed scores. The local rule is an exact product of integers from 1 to 5. Roles `assumptions`, `treatment`. |
| IP-023 | Rule test case | Versioned obligation, rule and input basis. Bounded declarative `AT_MOST`, `AT_LEAST` and `EQUALS` operations compare integer data with a pinned expectation. Unsupported rules and failed cases are observable. Roles `rule`, `expectation`. |
| IP-025 | Exception revision | Versioned policy, requested and optional reviewed scope, justification, expiry and declared disposition. Roles `compensating-control`, `risk`, `disposition`. |
| IP-027 | Training assignment | Fictional active or removed subject candidates, exact group, assignment and course revisions and expiry. The result retains a candidate count and excludes subject IDs. Role `assignment`. |
| IP-028 | Document requirement | Versioned requirement and required and observed artifact, declared state and optional snooze expiry. Role `artifact`. |
| IP-029 | Service dependency | Versioned service, exact expected supplier, candidate supplier revisions, dependency and declared edge state. Role `dependency`. |
| IP-030 | Supplier review | Review due window and completed cycle, contract expiry, questionnaire revision, declared risk and lifecycle. Roles `review`, `contract`, `risk`. |
| IP-031 | Supplier observation pair | Fictional source and supplier revisions, baseline and current observation clocks and explicit uncertainty. Roles `baseline`, `current`. |

Use the literal synthetic examples in `tests/frozen_assessment.rs` as a
reference for the nested fields. Local outputs distinguish supplied
dispositions and supporting evidence. Native risk acceptance, policy changes,
staff decisions, document fulfillment and supplier lifecycle remain external
owner records.

## Development evidence

Run `cargo test --frozen --offline -p syneqis-assessment` in the integrated workspace. This exercises the stable and changed cuts, independently declared report rows, stale and substituted evidence, audience refusal, immutable retention and the separate executable readback. The test can also consume a closed demo inbox previously admitted via the actual producer and verifier through `SYNEQIS_I01_TEST_INBOX`.

Run `python3 -B product/assessment/tests/check_domain_decision.py INSTALL/bin`
against a matching install. The replay obtains an independently checked P04
receipt, admits it through P05, records an independent I01 review, calculates
the fictional supplier assessment, and observes its exact local action through
native N06. It checks refusal at the unconsumed decision and after mutating the
ledger tip. The original IP-005 coverage metric and IP-012 grain reconciliation
remain available through `compute` and `verify`. Wider held-out R06 comparisons
and native qualification retain their own gates. Partner formulas, input
populations, catalogue cutoffs, report formats and native dispositions remain
owner decisions.
