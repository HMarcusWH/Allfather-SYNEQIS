# Frozen local assessment

This I02 slice recomputes an evidence-coverage metric and reconciles reports for a frozen synthetic population. It uses N03 authorization, the I01 recipient-backed case history and the N02 immutable record store. It preserves native assessment as `NOT_ASSESSED`. The output is a reproducible arithmetic and lineage record.

## Inputs and result

The local operator supplies the independently retained SHA-256 pin for each of the two raw JSON inputs. The scope and the audience must agree with the provisioned authority. The assessment window must have ended by the authority's observed clock. The upper endpoint is exclusive for I01 case events. A citation binds the exact case, event position, receipt SHA-256 and predicate. Citing an earlier event when a later event already existed at the cut fails. A later challenge can change a new cut while the earlier receipt remains reproducible.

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

## Development evidence

Run `cargo test --frozen --offline -p syneqis-assessment` in the integrated workspace. This exercises the stable and changed cuts, independently declared report rows, stale and substituted evidence, audience refusal, immutable retention and the separate executable readback. The test can also consume a closed demo inbox previously admitted via the actual producer and verifier through `SYNEQIS_I01_TEST_INBOX`.

This slice exercises the assessment and reconciliation foundations of IP-004, IP-005 and IP-012 for local synthetic data. The wider held-out R06 comparisons and domain-specific risk, policy, training, document and supplier workflows retain their separate requirements. Partner formulas, input populations, catalogue cutoffs, report contracts and native dispositions remain owner decisions.
