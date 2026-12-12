# Company observations and briefing inputs

The local company observation store (N12) takes a scoped N09 capture receipt, its independently supplied SHA-256 pin, and its original competition observation bytes. N09 or an authorized owner observer supplies those bytes under current authority. The store verifies both hashes, the versioned capture shape and route, and the complete source reference under its provisioned workspace. An observation must supply a typed competitor ID and a complete map of up to 16 named text facts. An incomplete map cannot turn unobserved values into removals.

The store keeps one immutable stream per native source within that workspace. New revisions compare against the expected stream head in the writer transaction. The first is a baseline. Later complete observations produce a deterministic, ordered diff only when facts change. A one-shot correction also has to link to the previous capture's request under the same owner. An exact retry or a second capture of the same version cannot create a new signal. Changed bytes for the same native reference, foreign scope, out-of-order sources and competing successors are refused.

The briefing input commits to both capture and native payload hashes and provides the two ordered evidence citations. The signal hash determines a stable N04 proposal ID. Submit the briefing bytes with those citations through the normal scoped mission and proposal path. The body records `AWAITING_ADJUDICATION`. M08 owns the verdict. N10 owns any approved audience projection and publication.

## Capture an approved local observation

Register a consumed one-shot N09 schedule using `intake-schedule`. Supply a
pinned command with schema `syneqis-competition-command/v1`, operation
`CAPTURE`, and `scope` containing `source_system`, `tenant` and `workspace`.
Include the schedule's `request_sha256` and the independently expected
`expected_predecessor_sha256`. Set the predecessor to null for a baseline.
The operator supplies the current native session over standard input.

```sh
syneqis-cli observe-competition --authority-db "$AUTHORITY" \
  --competition-db "$COMPETITION" --command "$COMMAND" \
  --command-sha256 "$COMMAND_SHA256" < "$OPERATOR_SESSION"
```

N09 supplies the checked capture receipt and its exact original payload from the
authorized transaction. A successful response names the selected N09 capture,
the stored N12 capture, its predecessor, and the signal SHA-256 if a fact
changed. A repeated native source may identify a previously stored capture.

The stores commit separately. If the competition append fails after a capture
commits, replay the same command with current authority after resolving the
failure. The native capture keeps its original bytes. The exact predecessor
still guards the append. If both stores committed already, an exact retry
returns the retained observation.

Use the same command with operation `READ_BRIEFING`, the exact scope, and `signal_sha256`
in place of the capture fields to recover a pinned briefing. A current
`evidence.read` decision precedes a read-only open of the existing competition
store. The command recomputes the original briefing from the retained capture
pair and returns it with the signal hash and authority position.

## Replay the local fixtures

```sh
work=$(mktemp -d)
syneqis-competition --out "$work/fixture"
syneqis-competition --out "$work/native" --native
```

The first command runs a fixed typed fixture. With `--native`, the installed CLI issues two exact native N09 approvals, captures the original and corrected inputs, and reopens the corrected occurrence. N09 returns its exact checked receipt and source bytes under current authority. N12 retains those bytes, links their two native references and capture hashes, and emits one evidence-bound briefing input. The output directory preserves the owner capture store and `competition.sqlite3`. To follow a briefing through approval, publication and correction, run the `syneqis-feedback` example in `share/syneqis/feedback/README.md`. Richer feature detection, watchlists and battlecards remain open.

Source behavior was traced to the BI P01 `change-detection.ts`, `company-signals.ts` and `acceptance-sf-p01.test.ts` files at `78d5a069`, and the Loopia P01 `Capture.php`, `ObservationHistory.php` and `ChangeDetection.php` files at `f0a622f5`. This implementation uses the existing native digest, scope and proposal contracts.

## Review source permission and uncertainty

An opt-in `syneqis-competition-observation/v2` stream has the same complete
fact map and a closed `terms` object. The object contains
`permission_sha256`, `purpose` (`LOCAL_COMPETITION_REVIEW`), UTC millisecond
`valid_from`, `expires_at`, `effective_at` and an `uncertain` list of distinct
fact names present in that map. The source permission and fact time must
cover the N09 capture. Expiry is exclusive. The independently pinned
observation records the declared permission reference. Its owner still
determines actual rights. A stream cannot change profiles in place.

A change to uncertainty alone is observable. Each v2 briefing retains both
source positions, capture positions, capture times, terms and fact deltas.
An authorized READ_BRIEFING returns the original bytes with a separate
`use_status`. A later capture reopens review. Expiry of either source
limits use to historical inspection. The local v2 review profile does
not extend the v1 publication contract.

## Capture a particular recurring occurrence

With a previously approved and registered finite schedule, use the same
`observe-competition` flags. Pin a `syneqis-competition-command/v2` document
containing operation `CAPTURE_OCCURRENCE`, the same scope, request and
expected predecessor fields as v1, plus an integer `occurrence` starting at 1.
The command uses the registered schedule's slot and returns the occurrence,
its native capture digest and the stored observation digest. Early, expired
and unapproved occurrences cannot create an observation. A retry of a
captured occurrence reuses its receipt, even after a separate N12 failure.
The reader checks the shifted UTC start inclusively and expiry exclusively,
including date changes. The v1 command remains available for one-shot reads.
