//! Historical replay of the M02 operator permission to read evidence.
//! The trust basis is an independently selected EVIDENCE reference and exact raw
//! snapshot digest for the supplied instant. A replay finding describes that
//! recorded basis; it issues no session, permission token or executable grant.
#![forbid(unsafe_code)]

pub mod local;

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
    Projection::read(fields)?.evaluate(scope, operator, at, PERMISSION)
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
// Column widths, status vocabularies and primary keys are from migration 001.
// Validate the complete snapshot before interpreting any subject's access.
fn bounded_text<'a>(row: &'a Row, key: &str, max: usize) -> Outcome<&'a str> {
    let value = text(row, key)?;
    if value.is_empty() || value.chars().count() > max {
        Err(shape())
    } else {
        Ok(value)
    }
}

fn id<'a>(row: &'a Row, key: &str) -> Outcome<&'a str> {
    bounded_text(row, key, 36)
}

fn active(row: &Row, allowed: &[&str]) -> Outcome<bool> {
    let status = text(row, "status")?;
    if allowed.contains(&status) {
        Ok(status == "ACTIVE")
    } else {
        Err(shape())
    }
}

fn keyed<'a, T>(
    tables: &'a Row,
    name: &str,
    key: &str,
    decode: impl Fn(&'a Row) -> Outcome<T>,
) -> Outcome<BTreeMap<&'a str, T>> {
    let mut result = BTreeMap::new();
    for value in rows(tables, name)? {
        let row = object(value)?;
        let id = id(row, key)?;
        if result.insert(id, decode(row)?).is_some() {
            return Err(fault(FaultCode::Conflict));
        }
    }
    Ok(result)
}

struct Subject<'a> {
    tenant: &'a str,
    active: bool,
}

impl<'a> Subject<'a> {
    fn read(row: &'a Row, statuses: &[&str]) -> Outcome<Self> {
        Ok(Self {
            tenant: id(row, "tenant_id")?,
            active: active(row, statuses)?,
        })
    }
}

struct Membership<'a> {
    tenant: &'a str,
    workspace: &'a str,
    is_operator: bool,
    principal: &'a str,
    role: &'a str,
    active: bool,
    from: Timestamp,
    until: Option<Timestamp>,
}

impl<'a> Membership<'a> {
    fn read(row: &'a Row) -> Outcome<Self> {
        let is_operator = match text(row, "principal_type")? {
            "OPERATOR" => true,
            "SERVICE" => false,
            _ => return Err(shape()),
        };
        Ok(Self {
            tenant: id(row, "tenant_id")?,
            workspace: id(row, "workspace_id")?,
            is_operator,
            principal: id(row, "principal_id")?,
            role: id(row, "role_id")?,
            active: active(row, &["DRAFT", "ACTIVE", "SUSPENDED", "REVOKED", "EXPIRED"])?,
            from: Timestamp::try_from_text(text(row, "valid_from")?)?,
            until: nullable_text(row, "valid_until")?
                .map(Timestamp::try_from_text)
                .transpose()?,
        })
    }
}

struct Projection<'a> {
    tenants: BTreeMap<&'a str, bool>,
    operators: BTreeMap<&'a str, Subject<'a>>,
    workspaces: BTreeMap<&'a str, Subject<'a>>,
    memberships: BTreeMap<&'a str, Membership<'a>>,
    roles: BTreeMap<&'a str, bool>,
    permissions: BTreeSet<(&'a str, &'a str)>,
}

impl<'a> Projection<'a> {
    fn read(tables: &'a Row) -> Outcome<Self> {
        let tenants = keyed(tables, "tenants", "tenant_id", |r| {
            active(r, &["DRAFT", "ACTIVE", "SUSPENDED", "RETIRED"])
        })?;
        let operators = keyed(tables, "operators", "operator_id", |r| {
            Subject::read(r, &["DRAFT", "ACTIVE", "SUSPENDED", "REVOKED", "RETIRED"])
        })?;
        let workspaces = keyed(tables, "workspaces", "workspace_id", |r| {
            Subject::read(r, &["ACTIVE", "SUSPENDED", "CLOSED"])
        })?;
        let memberships = keyed(
            tables,
            "workspace_memberships",
            "membership_id",
            Membership::read,
        )?;
        let roles = keyed(tables, "roles", "role_id", |r| {
            active(
                r,
                &["DRAFT", "ACTIVE", "SUPERSEDED", "SUSPENDED", "REVOKED"],
            )
        })?;
        let mut permissions = BTreeSet::new();
        for value in rows(tables, "role_permissions")? {
            let row = object(value)?;
            let pair = (
                id(row, "role_id")?,
                bounded_text(row, "permission_key", 191)?,
            );
            if !permissions.insert(pair) {
                return Err(fault(FaultCode::Conflict));
            }
        }
        Ok(Self {
            tenants,
            operators,
            workspaces,
            memberships,
            roles,
            permissions,
        })
    }

    fn evaluate(
        &self,
        scope: &ProductScope,
        operator: &OperatorId,
        at: &Timestamp,
        permission: &str,
    ) -> Outcome<AccessFinding> {
        use AccessFinding::Denied;
        use Denial::*;
        let tenant = scope.tenant.as_str();
        if self.tenants.get(tenant) != Some(&true) {
            return Ok(Denied(TenantNotActive));
        }
        let Some(actor) = self.operators.get(operator.as_str()) else {
            return Ok(Denied(IdentityNotMapped));
        };
        if actor.tenant != tenant {
            return Ok(Denied(TenantScopeMismatch));
        }
        if !actor.active {
            return Ok(Denied(IdentityNotActive));
        }
        let Some(workspace) = &scope.workspace else {
            return Ok(Denied(WorkspaceRequired));
        };
        let Some(ws) = self.workspaces.get(workspace.as_str()) else {
            return Ok(Denied(WorkspaceScopeMismatch));
        };
        if ws.tenant != tenant {
            return Ok(Denied(WorkspaceScopeMismatch));
        }
        if !ws.active {
            return Ok(Denied(WorkspaceNotActive));
        }
        let mut held = BTreeSet::new();
        for membership in self.memberships.values() {
            if membership.workspace != workspace.as_str()
                || !membership.is_operator
                || membership.principal != operator.as_str()
                || !membership.active
            {
                continue;
            }
            if membership.tenant != tenant {
                return Err(fault(FaultCode::Scope));
            }
            if membership.from.as_str() <= at.as_str()
                && membership
                    .until
                    .as_ref()
                    .is_none_or(|end| at.as_str() < end.as_str())
            {
                held.insert(membership.role);
            }
        }
        if held.is_empty() {
            return Ok(Denied(RoleAssignmentNotActive));
        }
        let role_ids: Vec<String> = held
            .into_iter()
            .filter(|role| {
                self.roles.get(role) == Some(&true)
                    && self.permissions.contains(&(role, permission))
            })
            .map(str::to_owned)
            .collect();
        if role_ids.is_empty() {
            Ok(Denied(PermissionNotGranted))
        } else {
            Ok(AccessFinding::Matched { role_ids })
        }
    }
}
