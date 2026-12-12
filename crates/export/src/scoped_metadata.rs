//! Synthetic local metadata packages. The sole outgoing member is metadata.json.
//! The source custodian retains the lookup table outside the published directory.
//! The existing v1 evidence bundle and receipt contracts remain separate.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::alias_index::pinned;
use crate::bundle::{confirm_files, publish};
use crate::disclosure::{array, as_text, field, hard_limits, policy_limits, read};
use crate::error::fault;
use crate::joins::index_cut;
use crate::{AudienceAliases, ExportV1};
use syneqis_wire::*;

const MEMBER: &str = "metadata.json";

/// Independently supplied by the disclosure owner. Pins check consistency;
/// authentication and retention of the owner's decisions remain external.
pub struct MetadataAuthorization {
    pub audience: Id,
    pub snapshot: Digest,
    pub policy: Digest,
}

/// Owner's explicit directional pairing of two already released views.
/// Both are SHA-256 raw byte pins of the respective outgoing metadata.json.
pub struct ReconciliationPins {
    pub from: Digest,
    pub to: Digest,
}

/// Source-local capability. Never serialize or place it in an outgoing view.
/// Dropping the handle discards the in-memory reconciliation table.
pub struct AliasCustody {
    audience: String,
    source: [u8; 32],
    aliases: BTreeMap<String, Vec<u8>>,
    files: BTreeMap<String, Vec<u8>>,
}

impl ExportV1 {
    /// Build a local synthetic metadata package with fresh OS-generated
    /// aliases. The allowed transform selects either identity-only indexing
    /// or indexing plus aliased links. Both omit payloads and native digests.
    pub fn prepare_scoped_metadata(
        snapshot: &Snapshot,
        policy: &DisclosurePolicy,
        owner: &MetadataAuthorization,
    ) -> Outcome<AliasCustody> {
        if !pinned(&owner.snapshot, snapshot) || !pinned(&owner.policy, policy) {
            return Err(fault(FaultCode::Conflict));
        }
        let rules = read(policy)?;
        let audience = as_text(field(&rules, "audience")?)?;
        let mut source = read(snapshot)?;
        if audience != owner.audience.as_str()
            || as_text(field(field(&source, "scope")?, "audience")?)? != audience
        {
            return Err(fault(FaultCode::Scope));
        }
        let cap = policy_limits(&rules)?;
        if MEMBER.len() > cap.path_bytes as usize || cap.members == 0 {
            return Err(fault(FaultCode::Limit));
        }
        for row in array(field(&source, "records")?)? {
            if as_text(field(row, "transport_class")?)? != "SYNTHETIC" {
                return Err(fault(FaultCode::Unsupported));
            }
        }
        let limits = hard_limits();
        let cut = index_cut(&source, &limits)?;
        let keys = cut.rows.keys().chain(cut.unresolved.iter()).collect::<BTreeSet<_>>();
        if keys.len() > cap.members as usize {
            return Err(fault(FaultCode::Limit));
        }
        let mut random = File::open("/dev/urandom").map_err(|_| fault(FaultCode::Io))?;
        let mut assignments = Vec::with_capacity(keys.len());
        let mut aliases = BTreeMap::new();
        for key in keys {
            let mut token = [0; 16];
            random.read_exact(&mut token).map_err(|_| fault(FaultCode::Io))?;
            let alias = format!("a-{:032x}", u128::from_be_bytes(token));
            if token == [0; 16] || aliases.insert(alias, key.clone()).is_some() {
                return Err(fault(FaultCode::Conflict));
            }
            assignments.push((NativeRef::try_from_wire(key, &limits)?, token));
        }
        let table = AudienceAliases {
            snapshot: WireV1::digest_checked_wire(snapshot),
            policy: WireV1::digest_checked_wire(policy),
            assignments,
        };
        let bytes = Self::render_metadata(snapshot, policy, &table, "SCOPED_METADATA_ONLY")?;
        if bytes.len() as u64 > cap.bundle_bytes {
            return Err(fault(FaultCode::Limit));
        }

        // Snapshot IDs may themselves commit the audience. Compare all
        // remaining capture bytes, including tenant, workspace, producer,
        // streams, payloads, native identities, positions and unresolved gaps.
        let Value::Object(ref mut fields) = source else { return Err(fault(FaultCode::Shape)) };
        fields.remove("snapshot_id");
        let Some(Value::Object(scope)) = fields.get_mut("scope") else { return Err(fault(FaultCode::Shape)) };
        scope.remove("audience");
        Ok(AliasCustody {
            audience: audience.to_owned(),
            source: WireV1::digest_wire_value(&source, &limits)?.sha256,
            aliases,
            files: BTreeMap::from([(MEMBER.to_owned(), bytes)]),
        })
    }
}

impl AliasCustody {
    /// Use a private, trusted parent directory. Only the fixed-name member
    /// inside the new directory is transferable. Existing paths are not replaced.
    pub fn publish(&self, out: &Path) -> Outcome<()> {
        publish(out, &self.files)
    }

    pub fn confirm(&self, out: &Path) -> Outcome<bool> {
        confirm_files(out, &self.files)
    }

    pub fn digest(&self) -> Digest {
        WireV1::digest_bytes(&self.files[MEMBER])
    }

    /// Resolve one released alias into the other audience's alias on the
    /// source side. Requires both custody handles, the owner's directional
    /// pins and exact on-disk inventories. Never returns native identifiers.
    pub fn reconcile_alias<'a>(
        &self,
        from: &Path,
        alias: &str,
        target: &'a Self,
        to: &Path,
        pair: &ReconciliationPins,
    ) -> Outcome<&'a str> {
        if self.audience == target.audience || self.source != target.source {
            return Err(fault(FaultCode::Scope));
        }
        if !matches!(pair.from.profile, DigestProfile::Raw)
            || !matches!(pair.to.profile, DigestProfile::Raw)
            || pair.from.sha256 != self.digest().sha256
            || pair.to.sha256 != target.digest().sha256
            || !self.confirm(from)?
            || !target.confirm(to)?
        {
            return Err(fault(FaultCode::Conflict));
        }
        let native = self.aliases.get(alias).ok_or_else(|| fault(FaultCode::Identity))?;
        target
            .aliases
            .iter()
            .find(|(_, key)| *key == native)
            .map(|(name, _)| name.as_str())
            .ok_or_else(|| fault(FaultCode::MissingPrerequisite))
    }
}
