use crate::coverage::MemberIndex;
use crate::error::{fault, shape};
use crate::verify::{array, decoded, field, id, native_ref, object, string};
use crate::{Api57473E71B434, VerifierV1};
use syneqis_wire::{Basis, Check, FaultCode, FrozenPackage, Gap, NativeRef, Outcome, Scope, Status, Value};

fn nullable_text(value: &Value) -> Outcome<Option<&str>> {
    match value {
        Value::Null => Ok(None),
        Value::Text(value) => Ok(Some(value.as_str())),
        _ => Err(shape()),
    }
}

pub(crate) fn check_scope(value: &Value, scope: &Scope) -> Outcome<()> {
    match value {
        Value::Array(values) => {
            for value in values {
                check_scope(value, scope)?;
            }
        }
        Value::Object(values) => {
            let identity_fields = ["source_system", "tenant", "workspace", "kind", "native_id", "version"];
            let is_ref = values.len() == identity_fields.len() && identity_fields.iter().all(|key| values.contains_key(*key));
            if is_ref {
                let requested_workspace = scope.workspace.as_ref().map(|value| value.as_str());
                if string(field(value, "source_system")?)? != scope.source_system.as_str()
                    || string(field(value, "tenant")?)? != scope.tenant.as_str()
                    || nullable_text(field(value, "workspace")?)? != requested_workspace
                {
                    return Err(fault(FaultCode::Scope));
                }
            } else {
                for value in values.values() {
                    check_scope(value, scope)?;
                }
            }
        }
        _ => (),
    }
    Ok(())
}

pub(crate) fn scope_value(value: &Value) -> Outcome<Scope> {
    let optional_id = |name| nullable_text(field(value, name)?)?.map(id).transpose();
    Ok(Scope {
        source_system: id(string(field(value, "source_system")?)?)?,
        tenant: id(string(field(value, "tenant")?)?)?,
        workspace: optional_id("workspace")?,
        audience: optional_id("audience")?,
    })
}

pub(crate) fn linked(envelope: &Value, identity: &NativeRef) -> Outcome<bool> {
    for link in array(field(envelope, "links")?)? {
        if identity.same_identity(&native_ref(link)?) {
            return Ok(true);
        }
    }
    Ok(false)
}

impl Api57473E71B434 for VerifierV1 {
    fn check_references(package: &FrozenPackage, scope: &Scope) -> Outcome<Vec<Check>> {
        MemberIndex::new(package).reference_checks(scope)
    }
}

impl MemberIndex<'_> {
    pub(crate) fn reference_checks(&self, scope: &Scope) -> Outcome<Vec<Check>> {
        let package = self.package;
        check_scope(&decoded(package.manifest())?, scope)?;
        let mut refs = Vec::new();
        let mut missing_target = None;
        for member in package.members() {
            let envelope = decoded(member.envelope())?;
            check_scope(&envelope, scope)?;
            let identity = native_ref(field(&envelope, "source_ref")?)?;
            if !identity.same_identity(member.identity()) {
                return Err(fault(FaultCode::Identity));
            }
            let payload = field(&envelope, "payload")?;
            if string(field(&envelope, "record_kind")?)? == "OWNER_DECISION" {
                let scope_field = field(payload, "scope")?;
                if object(scope_field)?.get("state").is_none() {
                    let owner = scope_value(scope_field)?;
                    if owner.source_system.as_str() != scope.source_system.as_str()
                        || owner.tenant.as_str() != scope.tenant.as_str()
                        || owner.workspace.as_ref().map(|x| x.as_str()) != scope.workspace.as_ref().map(|x| x.as_str())
                    {
                        return Err(fault(FaultCode::Scope));
                    }
                }
            }
            refs.push(identity);
            for link in array(field(&envelope, "links")?)? {
                let link = native_ref(link)?;
                if missing_target.is_none() && self.get(&link).is_none() {
                    missing_target = Some(link);
                }
            }
        }
        let status = if missing_target.is_some() { Status::Incomplete } else { Status::Valid };
        let gap = missing_target.map(|reference| -> Outcome<Gap> {
            Ok(Gap {
                code: id("REFERENCE_TARGET_ABSENT")?, reference: Some(reference),
                detail: "The captured package does not contain a referenced target.".to_owned(),
                affected_predicates: vec![id("E015")?],
            })
        }).transpose()?;
        Ok(vec![Check { id: id("REQUIRED_LINKS")?, status, basis: Basis::DisclosedRecomputed, refs, gap }])
    }
}
