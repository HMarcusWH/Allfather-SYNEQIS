use crate::verify::{decoded, field, id, object, policy_digest, read_digest, same_digest, string};
use crate::{Api45E7CC484F6F, VerifierV1};
use syneqis_wire::{Api43BE90E95A9E, Basis, Check, ExpectedSet, Gap, HandoffTrust, Manifest, Outcome, Status, Timestamp, VerifierPolicy, WireV1};

impl Api45E7CC484F6F for VerifierV1 {
    fn check_trust(manifest: &Manifest, expected: &ExpectedSet, trust: Option<&HandoffTrust>, policy: &VerifierPolicy, at: &Timestamp) -> Outcome<Check> {
        let trusted = if let Some(trust) = trust {
            let value = decoded(trust)?;
            string(field(&value, "issuer_id")?)? == "fixture-review-custodian"
                && string(field(&value, "method")?)? == "OFFLINE_INDEPENDENT_HANDOFF"
                && string(field(&value, "producer_id")?)? == policy.producer_id.as_str()
                && string(field(&value, "producer_release")?)? == policy.producer_release.as_str()
                && object(&value)?.get("valid_until").and_then(|value| string(value).ok()).is_some_and(|until| until > at.as_str())
                && same_digest(&read_digest(field(&value, "package_digest")?)?, &WireV1::digest_manifest(manifest)?)
                && same_digest(&read_digest(field(&value, "expected_set_digest")?)?, &WireV1::digest_checked_wire(expected))
                && same_digest(&read_digest(field(&value, "policy_digest")?)?, &policy_digest(policy)?)
        } else {
            false
        };
        let (status, basis, gap) = if trusted {
            (Status::Valid, Basis::IndependentlyObserved, None)
        } else {
            let (code, detail) = if trust.is_none() {
                ("EXTERNAL_TRUST_ABSENT", "No separate handoff was supplied.")
            } else {
                ("EXTERNAL_TRUST_INELIGIBLE", "The supplied handoff could not establish origin for this case.")
            };
            (Status::Unverified, Basis::Unrecomputed, Some(Gap {
                code: id(code)?, reference: None,
                detail: detail.to_owned(), affected_predicates: vec![id("E015")?],
            }))
        };
        Ok(Check { id: id("TRUST")?, status, basis, refs: Vec::new(), gap })
    }
}
