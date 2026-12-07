use std::fs;
use std::path::PathBuf;

use syneqis_identity::{replay_evidence_read, AccessFinding, Denial};
use syneqis_kernel::{
    MissionId, NativeRef, OperatorId, ProductScope, RawDigest, SourceSystemId, TenantId, Timestamp,
    ValidatedText, WireRead, WorkspaceId,
};
use syneqis_storage::records::{ImportRecord, RecordStore};
use syneqis_wire::{Fault, FaultCode, Limits, Outcome};

const SAMPLE: &str = include_str!("fixtures/evidence_read.json");
const AT: &str = "2030-01-01T12:00:00.000Z";
fn accepted<T>(v: Outcome<T>) -> T {
    v.unwrap_or_else(|_| panic!("valid replay input rejected"))
}

fn scope() -> ProductScope {
    ProductScope {
        source_system: accepted(SourceSystemId::parse("demo")),
        tenant: accepted(TenantId::parse("north")),
        workspace: Some(accepted(WorkspaceId::parse("lab"))),
    }
}

struct Capture {
    path: PathBuf,
    reference: NativeRef,
    digest: RawDigest,
    scope: ProductScope,
}
impl Drop for Capture {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}
impl Capture {
    fn store(s: &str, scope: ProductScope, kind: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "syneqis-m02-{}.sqlite3",
            MissionId::new_v4().unwrap().as_str()
        ));
        let reference = accepted(scope.record_ref(kind, "capture-1", "1", &Limits::hard()));
        let mut store = accepted(RecordStore::open(&path));
        accepted(store.import(
            &[ImportRecord {
                reference: reference.canonical_wire_bytes(),
                payload: s.as_bytes(),
            }],
            &Limits::hard(),
        ));
        Self {
            path,
            reference,
            digest: RawDigest::of(s.as_bytes()),
            scope,
        }
    }

    fn replay(
        &self,
        scope: &ProductScope,
        actor: &str,
        when: &str,
        pin: &RawDigest,
    ) -> Outcome<AccessFinding> {
        let mut store = RecordStore::open_existing(&self.path)?;
        let before = fs::read(&self.path).unwrap();
        let result = replay_evidence_read(
            &mut store,
            &self.reference,
            pin,
            scope,
            &OperatorId::parse(actor)?,
            &Timestamp::try_from_text(when)?,
        );
        drop(store);
        assert_eq!(before, fs::read(&self.path).unwrap());
        result
    }
    fn at_capture(&self) -> Outcome<AccessFinding> {
        self.replay(&self.scope, "auditor", AT, &self.digest)
    }
}

fn evaluate(s: &str) -> Outcome<AccessFinding> {
    Capture::store(s, scope(), "EVIDENCE").at_capture()
}

#[test]
fn active_operator_membership_and_explicit_role_permission_match_at_inclusive_start() {
    assert_eq!(
        accepted(evaluate(SAMPLE)),
        AccessFinding::Matched {
            role_ids: vec!["reviewer".into()]
        }
    );
    assert_eq!(
        accepted(evaluate(
            &SAMPLE.replace("\"2030-01-01T13:00:00.000Z\"", "null")
        )),
        AccessFinding::Matched {
            role_ids: vec!["reviewer".into()]
        }
    );
}

#[test]
fn roles_from_other_actors_workspaces_or_inactive_assignments_cannot_supply_a_match() {
    for (needle, replacement, reason) in [
        (
            r#""principal_id":"auditor""#,
            r#""principal_id":"other""#,
            Denial::RoleAssignmentNotActive,
        ),
        (
            r#""principal_type":"OPERATOR""#,
            r#""principal_type":"SERVICE""#,
            Denial::RoleAssignmentNotActive,
        ),
        (
            r#""workspace_id":"lab","principal_type""#,
            r#""workspace_id":"other","principal_type""#,
            Denial::RoleAssignmentNotActive,
        ),
        (
            r#""role_id":"reviewer","status":"ACTIVE",
    "valid_from""#,
            r#""role_id":"reviewer","status":"REVOKED",
    "valid_from""#,
            Denial::RoleAssignmentNotActive,
        ),
        (
            r#""roles": [{"role_id":"reviewer","status":"ACTIVE"}]"#,
            r#""roles": [{"role_id":"reviewer","status":"SUPERSEDED"}]"#,
            Denial::PermissionNotGranted,
        ),
        (
            r#""permission_key":"evidence.read""#,
            r#""permission_key":"evidence.submit""#,
            Denial::PermissionNotGranted,
        ),
        (
            r#""valid_from":"2030-01-01T12:00:00.000Z""#,
            r#""valid_from":"2030-01-01T12:00:00.001Z""#,
            Denial::RoleAssignmentNotActive,
        ),
        (
            r#""valid_until":"2030-01-01T13:00:00.000Z""#,
            r#""valid_until":"2030-01-01T12:00:00.000Z""#,
            Denial::RoleAssignmentNotActive,
        ),
    ] {
        let s = SAMPLE.replace(needle, replacement);
        assert_ne!(s, SAMPLE);
        assert_eq!(accepted(evaluate(&s)), AccessFinding::Denied(reason));
    }
}

#[test]
fn missing_foreign_and_suspended_principals_or_workspaces_preserve_refusal_order() {
    for (needle, replacement, reason) in [
        (
            r#""tenant_id":"north","status":"ACTIVE"}],"#,
            r#""tenant_id":"north","status":"SUSPENDED"}],"#,
            Denial::TenantNotActive,
        ),
        (
            r#""operator_id":"auditor","tenant_id":"north""#,
            r#""operator_id":"other","tenant_id":"north""#,
            Denial::IdentityNotMapped,
        ),
        (
            r#""operator_id":"auditor","tenant_id":"north""#,
            r#""operator_id":"auditor","tenant_id":"south""#,
            Denial::TenantScopeMismatch,
        ),
        (
            r#""operator_id":"auditor","tenant_id":"north","status":"ACTIVE""#,
            r#""operator_id":"auditor","tenant_id":"north","status":"SUSPENDED""#,
            Denial::IdentityNotActive,
        ),
        (
            r#""workspace_id":"lab","tenant_id":"north""#,
            r#""workspace_id":"lab","tenant_id":"south""#,
            Denial::WorkspaceScopeMismatch,
        ),
        (
            r#""workspace_id":"lab","tenant_id":"north""#,
            r#""workspace_id":"dev","tenant_id":"north""#,
            Denial::WorkspaceScopeMismatch,
        ),
        (
            r#""workspace_id":"lab","tenant_id":"north","status":"ACTIVE""#,
            r#""workspace_id":"lab","tenant_id":"north","status":"CLOSED""#,
            Denial::WorkspaceNotActive,
        ),
    ] {
        let s = SAMPLE.replace(needle, replacement);
        assert_ne!(s, SAMPLE);
        assert_eq!(accepted(evaluate(&s)), AccessFinding::Denied(reason));
    }
    let mut tenant_wide = scope();
    tenant_wide.workspace = None;
    let data = SAMPLE.replace(r#""workspace":"lab""#, r#""workspace":null"#);
    assert_eq!(
        accepted(Capture::store(&data, tenant_wide, "EVIDENCE").at_capture()),
        AccessFinding::Denied(Denial::WorkspaceRequired)
    );
}

#[test]
fn replay_binds_reference_kind_scope_source_content_pin_and_observation_time() {
    let capture = Capture::store(SAMPLE, scope(), "EVIDENCE");
    let mut foreign = scope();
    foreign.workspace = Some(accepted(WorkspaceId::parse("other")));
    assert!(matches!(
        capture.replay(&foreign, "auditor", AT, &capture.digest),
        Err(Fault {
            code: FaultCode::Scope,
            ..
        })
    ));
    assert!(matches!(
        capture.replay(
            &capture.scope,
            "auditor",
            AT,
            &RawDigest::of(b"wrong snapshot")
        ),
        Err(Fault {
            code: FaultCode::Conflict,
            ..
        })
    ));
    assert!(matches!(
        capture.replay(
            &capture.scope,
            "auditor",
            "2030-01-01T12:00:00.001Z",
            &capture.digest
        ),
        Err(Fault {
            code: FaultCode::InconsistentCut,
            ..
        })
    ));
    assert!(matches!(
        evaluate(&SAMPLE.replace(r#""source_system":"demo""#, r#""source_system":"other""#)),
        Err(Fault {
            code: FaultCode::Scope,
            ..
        })
    ));
    assert!(matches!(
        Capture::store(SAMPLE, scope(), "REQUEST").at_capture(),
        Err(Fault {
            code: FaultCode::Scope,
            ..
        })
    ));
}

#[test]
fn ambiguous_rows_and_inconsistent_membership_tenancy_are_rejected() {
    let key = r#"{"operator_id":"auditor","tenant_id":"north","status":"ACTIVE"}"#;
    assert!(matches!(
        evaluate(&SAMPLE.replace(key, &format!("{key},{key}"))),
        Err(Fault {
            code: FaultCode::Conflict,
            ..
        })
    ));
    assert!(matches!(
        evaluate(&SAMPLE.replace(
            r#""membership_id":"member-1","tenant_id":"north""#,
            r#""membership_id":"member-1","tenant_id":"south""#
        )),
        Err(Fault {
            code: FaultCode::Scope,
            ..
        })
    ));
}

#[test]
fn every_declared_table_must_arrive_even_for_a_missing_tenant() {
    let empty_tenants = SAMPLE.replace(r#"[{"tenant_id":"north","status":"ACTIVE"}]"#, "[]");
    assert_eq!(
        accepted(evaluate(&empty_tenants)),
        AccessFinding::Denied(Denial::TenantNotActive)
    );
    for table in [
        "operators",
        "workspaces",
        "workspace_memberships",
        "roles",
        "role_permissions",
    ] {
        let missing =
            empty_tenants.replace(&format!(r#""{table}":"#), &format!(r#""absent_{table}":"#));
        assert!(
            matches!(
                evaluate(&missing),
                Err(Fault {
                    code: FaultCode::Shape,
                    ..
                })
            ),
            "accepted absent {table}"
        );
    }
}

#[test]
fn malformed_unmatched_facts_invalidate_the_whole_projection() {
    let other_actor = SAMPLE.replace(r#""principal_id":"auditor""#, r#""principal_id":"other""#);
    for (old, new) in [
        (
            r#""principal_type":"OPERATOR""#,
            r#""principal_type":"SYSTEM""#,
        ),
        (
            r#""valid_from":"2030-01-01T12:00:00.000Z""#,
            r#""valid_from":"2030-02-30T12:00:00.000Z""#,
        ),
        (
            r#""valid_until":"2030-01-01T13:00:00.000Z""#,
            r#""valid_until":10"#,
        ),
        (
            r#""operator_id":"auditor","tenant_id":"north""#,
            r#""operator_id":"auditor","tenant_id":false"#,
        ),
        (
            r#""workspace_id":"lab","tenant_id":"north","status":"ACTIVE""#,
            r#""workspace_id":"lab","tenant_id":"north","status":"RETIRED""#,
        ),
        (
            r#""roles": [{"role_id":"reviewer","status":"ACTIVE"}]"#,
            r#""roles": [{"role_id":"reviewer","status":null}]"#,
        ),
        (
            r#""roles": [{"role_id":"reviewer","status":"ACTIVE"}]"#,
            r#""roles": [{"role_id":"reviewer","status":"RETIRED"}]"#,
        ),
        (
            r#""role_permissions": [{"role_id":"reviewer","permission_key":"evidence.read"}]"#,
            r#""role_permissions": [{"role_id":"reviewer","permission_key":12}]"#,
        ),
    ] {
        let changed = other_actor.replace(old, new);
        assert_ne!(changed, other_actor);
        assert!(
            matches!(
                evaluate(&changed),
                Err(Fault {
                    code: FaultCode::Shape,
                    ..
                })
            ),
            "accepted malformed {new}"
        );
    }
    let other_workspace = SAMPLE.replace(
        r#""workspaces": ["#,
        r#""workspaces": [{"workspace_id":"elsewhere","tenant_id":7,"status":false},"#,
    );
    assert!(matches!(
        evaluate(&other_workspace),
        Err(Fault {
            code: FaultCode::Shape,
            ..
        })
    ));
    let overwidth = other_actor.replace(
        r#""principal_id":"other""#,
        &format!(r#""principal_id":"{}""#, "é".repeat(37)),
    );
    assert!(matches!(
        evaluate(&overwidth),
        Err(Fault {
            code: FaultCode::Shape,
            ..
        })
    ));
}

#[test]
fn every_primary_key_is_checked_before_evaluating_authority() {
    let empty_tenants = SAMPLE.replace(r#"[{"tenant_id":"north","status":"ACTIVE"}]"#, "[]");
    let grant = r#"{"role_id":"reviewer","permission_key":"evidence.read"}"#;
    for document in [SAMPLE, &empty_tenants] {
        let duplicate = document.replace(grant, &format!("{grant},{grant}"));
        assert!(matches!(
            evaluate(&duplicate),
            Err(Fault {
                code: FaultCode::Conflict,
                ..
            })
        ));
    }
    let other_method = r#"{"role_id":"reviewer","permission_key":"mission.read"}"#;
    let other_role = r#"{"role_id":"other-role","permission_key":"evidence.read"}"#;
    let distinct_pairs = SAMPLE.replace(grant, &format!("{grant},{other_method},{other_role}"));
    assert_eq!(
        accepted(evaluate(&distinct_pairs)),
        AccessFinding::Matched {
            role_ids: vec!["reviewer".into()]
        }
    );
}
