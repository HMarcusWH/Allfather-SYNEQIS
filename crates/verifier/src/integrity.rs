use crate::error::fault;
use crate::references::{check_scope, scope_value};
use crate::verify::{array, decoded, field, id, native_ref, number, object, read_digest, same_digest, string, wire_digest};
use crate::{ApiC4D54B086349, VerifierV1};
use syneqis_wire::{Api43BE90E95A9E, Basis, Check, FaultCode, FrozenPackage, Outcome, Status, Value, WireV1};

fn self_field(kind: &str) -> Option<&'static str> {
    match kind {
        "OWNER_DECISION" | "TOOL_DECISION" => Some("decision_ref"),
        "GRANT_DEFINITION" => Some("grant_ref"),
        "REQUEST" => Some("request_ref"),
        "DISPATCH_CLAIM" => Some("claim_ref"),
        "ATTEMPT_RESERVATION" => Some("attempt_ref"),
        "EVIDENCE" => Some("evidence_ref"),
        "HUMAN_REVIEW" => Some("review_ref"),
        "ANALYTICAL_REVIEW" => Some("assessment_ref"),
        _ => None,
    }
}

pub(crate) fn is_withheld(value: &Value) -> bool {
    object(value).ok().and_then(|values| values.get("state")).and_then(|state| string(state).ok()) == Some("WITHHELD")
}

impl ApiC4D54B086349 for VerifierV1 {
    fn check_disclosed_bytes(package: &FrozenPackage) -> Outcome<Vec<Check>> {
        let manifest = decoded(package.manifest())?;
        let scope = scope_value(field(&manifest, "scope")?)?;
        check_scope(&manifest, &scope)?;
        let manifest_members = array(field(&manifest, "members")?)?;
        if manifest_members.len() != package.members().len() {
            return Err(fault(FaultCode::Conflict));
        }
        let mut refs = Vec::with_capacity(manifest_members.len());
        for (declared, captured) in manifest_members.iter().zip(package.members()) {
            if string(field(declared, "path")?)? != captured.path().as_str()
                || number(field(declared, "byte_count")?)? != captured.raw().len() as i64
                || !same_digest(&read_digest(field(declared, "digest")?)?, &WireV1::digest_bytes(captured.raw()))
            {
                return Err(fault(FaultCode::Conflict));
            }
            let envelope = decoded(captured.envelope())?;
            check_scope(&envelope, &scope)?;
            let source = field(&envelope, "source_ref")?;
            let kind = string(field(&envelope, "record_kind")?)?;
            let identity = native_ref(source)?;
            if kind != string(field(source, "kind")?)?
                || !identity.same_identity(captured.identity())
                || !identity.same_identity(&native_ref(field(declared, "identity")?)?)
                || string(field(&envelope, "producer_release")?)? != string(field(&manifest, "producer_release")?)?
            {
                return Err(fault(FaultCode::Identity));
            }
            let payload = field(&envelope, "payload")?;
            if let Some(name) = self_field(kind) {
                let value = field(payload, name)?;
                if !is_withheld(value) && !identity.same_identity(&native_ref(value)?) {
                    return Err(fault(FaultCode::Identity));
                }
            }
            if !same_digest(&wire_digest(payload)?, &read_digest(field(&envelope, "disclosed_digest")?)?) {
                return Err(fault(FaultCode::Conflict));
            }
            refs.push(identity);
        }
        Ok(vec![Check { id: id("DISCLOSED_INTEGRITY")?, status: Status::Valid, basis: Basis::DisclosedRecomputed, refs, gap: None }])
    }
}
