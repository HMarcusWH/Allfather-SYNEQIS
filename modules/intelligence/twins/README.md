# Local entity and relationship read model

The read model uses an exact history prefix and UTC
window. It projects the visible organization and relationship heads just before
the end of the window, with their original revision identities and payload
pins. A revision learned later affects only a cut that includes its position.
See `share/syneqis/history/README.md` in the archive or `modules/history/README.md`
in the source checkout for the checkpoint command.

An organization supplies `type: "organization"`, an exact `identity_key`
and a bounded display `label`. A directed relationship supplies
`type: "relationship"`, the two native subject IDs `from` and `to`, and
an explicit `predicate`. Both ends must resolve to distinct eligible
organizations in the same scope. Identity keys and relationship keys use
exact spelling, with no case folding or inferred entity merges.

Competing versions, duplicate identity keys, changed identities, ineligible
heads and unresolved endpoints remain visible as held records. The projection
retains each prior version's reference, payload hash and predecessor link.
Replay against an older prefix recovers the prior eligible facts.

```sh
syneqis-history twins DATABASE SOURCE TENANT WORKSPACE THROUGH PREFIX_SHA256 START_UTC END_UTC
```

This command is a local read operation on a dedicated, owner-custodied store.
It has no write or release behavior. Offering twins, entity operating models
and the full donor lifecycle remain outside this bounded read model.

## Resolve an organization as of a historical cut

`syneqis-history resolve DATABASE SOURCE TENANT WORKSPACE THROUGH PREFIX_SHA256 START_UTC END_UTC LABEL [KEY]`
returns a digest-bound selection with the exact label, optional key, candidates,
effective times and knowledge positions. The end instant is exclusive.
A unique, stable organization head gives `RESOLVED`. Equal labels for distinct
organizations give `AMBIGUOUS` unless the supplied key resolves them. Duplicate
keys, identity changes and competing heads stay ambiguous. An absent match
gives `UNOBSERVED`. Each selection refers to the declared local history only.
