//! Historical replay of the M02 operator permission to read evidence.
//! The trust basis is an independently selected EVIDENCE reference and exact raw
//! snapshot digest for the supplied instant. A replay finding describes that
//! recorded basis; it issues no session, permission token or executable grant.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use syneqis_kernel::{
    NativeRef, OperatorId, ProductScope, RawDigest, Timestamp, ValidatedText, WireRead,
};
use syneqis_storage::records::RecordStore;
use syneqis_wire::{ApiC3938B54D1E7, Fault, FaultCode, Limits, Outcome, Value, WireV1};

const FORMAT: &str = "syneqis-m02-evidence-read/v1";
const PERMISSION: &str = "evidence.read";

#[derive(Debug, Eq, PartialEq)]
pub enum AccessFinding {
    Matched { role_ids: Vec<String> },
    Denied(Denial),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    TenantNotActive,
    IdentityNotMapped,
    TenantScopeMismatch,
    IdentityNotActive,
    WorkspaceRequired,
    WorkspaceScopeMismatch,
    WorkspaceNotActive,
    RoleAssignmentNotActive,
    PermissionNotGranted,
}

impl Denial {
    pub fn reason_code(self) -> &'static str {
        match self {
            Self::TenantNotActive => "TENANT_NOT_ACTIVE",
            Self::IdentityNotMapped => "IDENTITY_NOT_MAPPED",
            Self::TenantScopeMismatch => "TENANT_SCOPE_MISMATCH",
            Self::IdentityNotActive => "IDENTITY_NOT_ACTIVE",
            Self::WorkspaceRequired => "WORKSPACE_REQUIRED",
            Self::WorkspaceScopeMismatch => "WORKSPACE_SCOPE_MISMATCH",
            Self::WorkspaceNotActive => "WORKSPACE_NOT_ACTIVE",
            Self::RoleAssignmentNotActive => "ROLE_ASSIGNMENT_NOT_ACTIVE",
            Self::PermissionNotGranted => "PERMISSION_NOT_GRANTED",
        }
    }
}

/// Evaluate one bounded permission at one observed instant. Supply the pin from
/// outside the store. Historical actor IDs identify the subject under review;
/// this API does not authenticate the caller as that actor.
pub fn replay_evidence_read(
    store: &mut RecordStore,
    snapshot: &NativeRef,
    expected_sha256: &RawDigest,
    scope: &ProductScope,
    operator: &OperatorId,
    at: &Timestamp,
) -> Outcome<AccessFinding> {
    let limits = Limits::hard();
    let identity = WireV1::parse_strict(snapshot.canonical_wire_bytes(), &limits)?;
    let identity = object(&identity)?;
    let expected_ref = scope.record_ref(
        "EVIDENCE",
        text(identity, "native_id")?,
        text(identity, "version")?,
        &limits,
    )?;
    if !snapshot.same_identity(&expected_ref) {
        return Err(fault(FaultCode::Scope));
    }
    let row = store
        .get(snapshot)?
        .ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
    if RawDigest::of(&row.payload) != *expected_sha256 {
        return Err(fault(FaultCode::Conflict));
    }
    let data = WireV1::parse_strict(&row.payload, &limits)?;
    let fields = object(&data)?;
    if text(fields, "schema")? != FORMAT {
        return Err(fault(FaultCode::Unsupported));
    }
    let header = object(field(fields, "scope")?)?;
    if text(header, "source_system")? != scope.source_system.as_str()
        || text(header, "tenant")? != scope.tenant.as_str()
        || nullable_text(header, "workspace")? != scope.workspace.as_ref().map(|w| w.as_str())
    {
        return Err(fault(FaultCode::Scope));
    }
    if Timestamp::try_from_text(text(fields, "observed_at")?)?.as_str() != at.as_str() {
        return Err(fault(FaultCode::InconsistentCut));
    }
    evaluate(fields, scope, operator, at)
}

fn fault(code: FaultCode) -> Fault {
    Fault { code, locus: None }
}
fn shape() -> Fault {
    fault(FaultCode::Shape)
}
type Row = BTreeMap<String, Value>;
fn object(value: &Value) -> Outcome<&Row> {
    if let Value::Object(map) = value {
        Ok(map)
    } else {
        Err(shape())
    }
}
fn field<'a>(row: &'a Row, key: &str) -> Outcome<&'a Value> {
    row.get(key).ok_or_else(shape)
}
fn text<'a>(row: &'a Row, key: &str) -> Outcome<&'a str> {
    if let Value::Text(value) = field(row, key)? {
        Ok(value)
    } else {
        Err(shape())
    }
}
fn nullable_text<'a>(row: &'a Row, key: &str) -> Outcome<Option<&'a str>> {
    match field(row, key)? {
        Value::Text(value) => Ok(Some(value)),
        Value::Null => Ok(None),
        _ => Err(shape()),
    }
}
fn rows<'a>(tables: &'a Row, table: &str) -> Outcome<&'a [Value]> {
    if let Value::Array(values) = field(tables, table)? {
        Ok(values)
    } else {
        Err(shape())
    }
}
fn index<'a>(tables: &'a Row, table: &str, key: &str) -> Outcome<BTreeMap<&'a str, &'a Row>> {
    let mut result = BTreeMap::new();
    for value in rows(tables, table)? {
        let row = object(value)?;
        let id = text(row, key)?;
        if id.is_empty() || result.insert(id, row).is_some() {
            return Err(fault(FaultCode::Conflict));
        }
    }
    Ok(result)
}

fn evaluate(
    tables: &Row,
    scope: &ProductScope,
    operator: &OperatorId,
    at: &Timestamp,
) -> Outcome<AccessFinding> {
    use AccessFinding::Denied;
    use Denial::*;
    let tenants = index(tables, "tenants", "tenant_id")?;
    let tenant = scope.tenant.as_str();
    if tenants.get(tenant).map(|r| text(r, "status")).transpose()? != Some("ACTIVE") {
        return Ok(Denied(TenantNotActive));
    }
    let operators = index(tables, "operators", "operator_id")?;
    let Some(actor) = operators.get(operator.as_str()) else {
        return Ok(Denied(IdentityNotMapped));
    };
    if text(actor, "tenant_id")? != tenant {
        return Ok(Denied(TenantScopeMismatch));
    }
    if text(actor, "status")? != "ACTIVE" {
        return Ok(Denied(IdentityNotActive));
    }

    let Some(workspace) = &scope.workspace else {
        return Ok(Denied(WorkspaceRequired));
    };
    let workspaces = index(tables, "workspaces", "workspace_id")?;
    let Some(ws) = workspaces.get(workspace.as_str()) else {
        return Ok(Denied(WorkspaceScopeMismatch));
    };
    if text(ws, "tenant_id")? != tenant {
        return Ok(Denied(WorkspaceScopeMismatch));
    }
    if text(ws, "status")? != "ACTIVE" {
        return Ok(Denied(WorkspaceNotActive));
    }

    let memberships = index(tables, "workspace_memberships", "membership_id")?;
    let mut held = BTreeSet::new();
    for membership in memberships.values() {
        if text(membership, "workspace_id")? != workspace.as_str()
            || text(membership, "principal_type")? != "OPERATOR"
            || text(membership, "principal_id")? != operator.as_str()
            || text(membership, "status")? != "ACTIVE"
        {
            continue;
        }
        if text(membership, "tenant_id")? != tenant {
            return Err(fault(FaultCode::Scope));
        }
        let from = Timestamp::try_from_text(text(membership, "valid_from")?)?;
        let until = nullable_text(membership, "valid_until")?
            .map(Timestamp::try_from_text)
            .transpose()?;
        if from.as_str() <= at.as_str()
            && until.as_ref().is_none_or(|end| at.as_str() < end.as_str())
        {
            held.insert(text(membership, "role_id")?);
        }
    }
    if held.is_empty() {
        return Ok(Denied(RoleAssignmentNotActive));
    }
    let roles = index(tables, "roles", "role_id")?;
    let mut matched = BTreeSet::new();
    for permission in rows(tables, "role_permissions")? {
        let permission = object(permission)?;
        let id = text(permission, "role_id")?;
        if text(permission, "permission_key")? == PERMISSION
            && held.contains(id)
            && roles.get(id).map(|r| text(r, "status")).transpose()? == Some("ACTIVE")
        {
            matched.insert(id.to_owned());
        }
    }
    if matched.is_empty() {
        Ok(Denied(PermissionNotGranted))
    } else {
        Ok(AccessFinding::Matched {
            role_ids: matched.into_iter().collect(),
        })
    }
}
