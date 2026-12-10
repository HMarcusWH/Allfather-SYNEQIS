# Temporal history and windowed rollup

The local history reader reconstructs a bounded N02 native record prefix
under one exact source, tenant and workspace. It keeps stable reference and
payload hashes, original import order, and UTC effective time. The requested
prefix position determines what was known. The half-open interval determines
which effective observations belong to the rollup.

Use the existing `syneqis-cli record-import` command to populate a dedicated,
owner-custodied history store with `EVIDENCE` records. A subject uses one
native ID and opaque version labels. The history observation accepts this
closed JSON shape.

```json
{
  "schema": "syneqis-history-observation/v1",
  "effective_at": "2026-01-01T00:00:00.000Z",
  "supersedes": null,
  "eligible": true,
  "value": {"type":"organization","identity_key":"org-1","label":"Example"}
}
```

A successor names the predecessor's local positive `position` and raw
`payload_sha256` in `supersedes`. The predecessor belongs to the same
subject and has the same or earlier effective time. An ineligible successor
uses `eligible:false` and `value:null`. It closes the earlier head without
deleting the original bytes. Competing heads stay visible as a hold.

Run the companion command against an existing store.

```sh
syneqis-history checkpoint DATABASE SOURCE TENANT WORKSPACE THROUGH
syneqis-history rollup DATABASE SOURCE TENANT WORKSPACE THROUGH PREFIX_SHA256 START_UTC END_UTC
```

The checkpoint identifies the supplied prefix. It commits to the exact scope
and prefix boundary followed by ordered positions and raw reference and payload
hashes. The reviewer keeps the expected digest independently. Rolled-up history
contains constituent references, visibility status and explicit supersession
links. It lists earlier carried revisions separately from the rows in the
requested window. The report digest covers canonical report bytes.

This local profile reads at most 512 rows with 64 KiB per original record
part. Native N02 checkpoint and restore preserve the underlying bytes and
ordering. A historic cut can then reproduce the exact report even if the
source store later records a correction. The module supplies a scoped,
reference-only rollup. Retention administration, generalized temporal
compression and wider donor workflows require their own product work.
