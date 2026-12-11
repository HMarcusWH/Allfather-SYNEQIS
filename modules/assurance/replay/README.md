# Independent observation of a local synthetic record

The standalone Python 3.11+ checker reads a closed Linux SQLite snapshot under reader custody. Supply the expected scope, request digest and exact terminal ledger checkpoint through an independently retained channel. Supply a snapshot SHA-256 as well when the observation must cover the original bytes of the ordinary audit. Use a single-file backup or a cleanly closed database with its WAL checkpointed.

```sh
syneqis-effect-check --snapshot authority.sqlite3 \
  --source-system demo --tenant synthetic --workspace council-lab \
  --request-sha256 "$REQUEST_SHA256" --sequence "$SEQUENCE" \
  --tip-sha256 "$TIP_SHA256" --snapshot-sha256 "$SNAPSHOT_SHA256"
```

On success the checker emits one JSON observation. It verifies the complete ledger hash chain and the selected request’s proposal bytes, ordered evidence digests, independent critic assessment records, frozen council result, eligible arbiter verdict, request, human decision and recorded execution payload. It checks scope, positions, recorded authority and capability findings, and the correspondence between successful ledger entries and materialized records. A count of zero establishes the absence of a local sink row for a known ledger request at that checkpoint. The state names the last successful transition. Unknown requests, divergent checkpoints and inconsistent evidence return a nonzero exit code with no observation.

The ledger commits successful transitions. Refused attempts have ordinary audit rows, so an approved request with a refused consume can produce an observed state of `APPROVED` and an effect count of zero. The optional independently retained snapshot pin covers those ordinary audit bytes and other stored metadata, including mission metadata and authority projections. Arbiter policy revisions record their predecessor and content digests. They lack owner activation positions, which limits reconstruction of the active policy at later transitions. The observation does not reauthenticate historical principals, reconstruct every authority policy, establish the truth of submitted evidence, detect effects outside this sink or establish independent custody by itself.

The reader opens a single read-only, immutable transaction and accepts SYNA authority schema versions 5 through 10. Later versions add intake, publication, recurring schedules, configuration selections and briefing events. The reported effect count covers the selected approval and its synthetic execution sink. Bounds are 128 MiB per snapshot, 4,096 ledger entries, 128 historical arbiter-policy revisions, 16 citations and 32 reviewers. The limit of 4,096 entries applies to the observer. The writer can continue appending beyond that bound. A rejected snapshot supplies no count. Do not report it as zero.

From the source checkout, run the process-level regressions against a built product CLI with `SYNEQIS_BIN_DIR=/path/to/bin python3 -B modules/assurance/replay/test_effect.py`.
