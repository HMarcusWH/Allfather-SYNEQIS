# Local scoped metadata export

The export crate has an opt-in path for synthetic metadata packages. It preserves the existing v1 evidence bundle and receipt contracts. The output is a single file named `metadata.json` with basis `SCOPED_METADATA_ONLY`. It carries no authority to release production or partner information.

## Prepare and publish

1. Obtain the disclosure owner's independent wire digests of the exact snapshot and policy, plus the audience ID. Supply these as `MetadataAuthorization`. A digest checks agreement with that decision. Authenticating the decision is the owner's responsibility.
2. Call `ExportV1::prepare_scoped_metadata(&snapshot, &policy, &owner)`. Each preparation uses fresh 128-bit random aliases and returns a private `AliasCustody` handle. Preparation checks every scoped reference and disclosed payload digest, including omitted records. Each record must have synthetic transport. The audience must match the policy, snapshot and owner decision.
3. Call `handle.publish(out)` under a trusted private parent directory on Linux. Publication stages and syncs files, then atomically installs a new directory without replacing existing content. Use `handle.confirm(out)` to check the exact inventory and bytes. A retry should retain the same handle. A new preparation creates fresh aliases.
4. Keep the handle at the source. Only the fixed-name file is intended for the selected audience. Do not include the parent directory name, private policy, original snapshot, custody table, raw bundle or reconciliation pins.

| Transform | Selected records | Omitted records | Unresolved references |
| --- | --- | --- | --- |
| `alias-index-v1` | Alias, record kind, limitations flag and null links | Alias and `WITHHELD` | Distinct aliases and count of unattributed gaps |
| `alias-links-v1` | Same fields with an ordered list of target aliases | Same | Same |

Both transforms require empty payload-field allowlists. They exclude native headers, filenames, original digests, clocks, positions, operator text and scope IDs. The views disclose counts and record kinds. The links variant also discloses topology. These metadata can still be identifying in context.

## Reconcile a pair at the source

Retain the owner's authorized directional pair of raw SHA-256 digests of the two published files as `ReconciliationPins`. Call `first.reconcile_alias(from, token, &second, to, &pins)`. This requires both private handles, two distinct audiences, a known alias, matching directional pins and exact on-disk contents. The underlying source must match across both views, including tenant, workspace, producer release, streams, records and gaps. Only the audience and audience-dependent snapshot ID are excluded from this comparison. Each snapshot ID remains bound to its own authorization.

The result is the corresponding alias in the second view. Reconciliation includes omitted rows and unresolved targets. Native identities stay with the custodian. Custody lasts only while the application retains the private handles in memory. Long-term storage, access approval and destruction of an archived crosswalk remain external responsibilities.

Run `cargo +1.85.1 test -p syneqis-export --frozen --offline --target x86_64-unknown-linux-gnu` for publication, canary exclusion, swapped pins, colliding destinations, changed capture content, extra files and byte tampering.
