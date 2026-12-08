//! Authenticated owner-local release. Approval, reservation and observed files
//! are deliberately distinct. No external audience transport is implemented.
use super::{b, history_schema, n, storage, t, Evaluation, LocalAuthority, Schema, SessionSecret};
use super::approval::{current_producer,current_signer};
use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path,PathBuf};
use syneqis_decision_records::{recheck_consumed,Action};
use syneqis_kernel::{NativeRef,OperatorId,ProductScope,RawDigest,WireRead};
use syneqis_proposals::inspect::{self,ReadOutcome};
use syneqis_storage::{SqlValue,SqliteSession};
use syneqis_wire::{ApiC3938B54D1E7,Fault,FaultCode,Limits,Outcome,Value,WireV1};

const PERMISSION: &str = "release.publish_local";
const TABLES: &[(&str,&str)] = &[
    ("release_reservations","CREATE TABLE release_reservations (request_digest BLOB PRIMARY KEY NOT NULL REFERENCES record_requests(request_digest), action_digest BLOB NOT NULL CHECK(length(action_digest)=32), source_reference BLOB NOT NULL, owner TEXT NOT NULL, destination TEXT NOT NULL UNIQUE, position INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position), effect_position INTEGER NOT NULL REFERENCES record_effects(position)) STRICT"),
    ("release_publications","CREATE TABLE release_publications (request_digest BLOB PRIMARY KEY NOT NULL REFERENCES release_reservations(request_digest), position INTEGER NOT NULL UNIQUE REFERENCES authority_evaluations(position), envelope BLOB NOT NULL, digest BLOB NOT NULL UNIQUE CHECK(length(digest)=32)) STRICT"),
    ("release_attempts","CREATE TABLE release_attempts (position INTEGER PRIMARY KEY REFERENCES authority_evaluations(position), command TEXT NOT NULL CHECK(command IN ('RESERVE','PUBLISH')), request_digest BLOB NOT NULL CHECK(length(request_digest)=32), action_digest BLOB NOT NULL CHECK(length(action_digest)=32), reason TEXT NOT NULL, receipt_digest BLOB CHECK(receipt_digest IS NULL OR length(receipt_digest)=32)) STRICT"),
];
pub(super) fn schema() -> Schema { history_schema(TABLES) }
#[derive(Clone,Copy)]
pub enum Command { Reserve, Publish }
impl Command {
    fn label(self) -> &'static str { match self { Self::Reserve=>"RESERVE",Self::Publish=>"PUBLISH" } }
}
#[derive(Clone,Copy)]
pub struct Input<'a> {
    pub action: Action<'a>,
    pub request: &'a RawDigest,
    pub source: &'a NativeRef,
    /// Trusted owner directory's fixed release child, never a remote destination.
    pub destination: &'a Path,
}
#[derive(Debug)]
#[must_use]
pub struct Finding {
    pub authority_position: i64,
    pub reason: String,
    pub receipt: Option<RawDigest>,
}
fn fault(code:FaultCode)->Fault { Fault{code,locus:None} }
fn pin(value:&RawDigest)->SqlValue { b(value.as_bytes()) }
fn hex(value:&RawDigest)->String {
    value.as_bytes().iter().map(|x|format!("{x:02x}")).collect::<Vec<_>>().join("")
}
fn result(db:&mut SqliteSession,pos:i64,cmd:Command,input:&Input<'_>,reason:&str,receipt:Option<RawDigest>)->Outcome<Finding> {
    db.execute("INSERT INTO release_attempts(position,command,request_digest,action_digest,reason,receipt_digest) VALUES(?,?,?,?,?,?)",
        &[n(pos),t(cmd.label()),pin(input.request),pin(input.action.digest),t(reason),
          receipt.as_ref().map(pin).unwrap_or(SqlValue::Null)])?;
    Ok(Finding{authority_position:pos,reason:reason.into(),receipt})
}
fn destination(input:&Input<'_>)->Outcome<PathBuf> {
    let p=input.destination;
    if p.file_name().and_then(|x|x.to_str())!=Some("release") {
        return Err(fault(FaultCode::InvalidPath));
    }
    let parent=p.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or_else(||Path::new("."));
    if !fs::symlink_metadata(parent).map_err(|_|fault(FaultCode::Io))?.file_type().is_dir() {
        return Err(fault(FaultCode::InvalidPath));
    }
    let absolute=parent.canonicalize().map_err(|_|fault(FaultCode::Io))?.join("release");
    if absolute.to_str().is_none_or(|x|x.len()>4096) { return Err(fault(FaultCode::InvalidPath)); }
    Ok(absolute)
}
fn same_session(db:&mut SqliteSession,auth:&Evaluation,prior:i64,permission:&str)->Outcome<bool> {
    // Strict development continuity: a fresh session cannot replace the original
    // consumed or reserved session, even for the same operator.
    let rows=db.execute("SELECT 1 FROM authority_evaluations a JOIN authority_evaluations p
        ON p.session_id=a.session_id AND p.actor=a.actor AND p.generation=a.generation
        AND p.policy_digest=a.policy_digest AND p.source_system=a.source_system
        AND p.tenant=a.tenant AND p.workspace=a.workspace
        WHERE a.position=?1 AND p.position=?2 AND p.permission=?3 AND p.reason='GRANTED' AND a.reason='GRANTED'",
        &[n(auth.position),n(prior),t(permission)])?;
    Ok(!rows.is_empty())
}
fn cited(original:&BTreeMap<String,Value>,source:&NativeRef,source_pin:&RawDigest)->Outcome<bool> {
    let Some(Value::Array(items))=original.get("citations") else { return Err(storage()); };
    let [Value::Object(item)]=items.as_slice() else { return Ok(false); };
    let key=WireV1::canonical_wire(item.get("reference").ok_or_else(storage)?,&Limits::hard())?;
    Ok(key==source.canonical_wire_bytes() &&
        matches!(item.get("payload_sha256"),Some(Value::Text(s)) if s==&hex(source_pin)))
}
fn receipt(scope:&ProductScope,actor:&OperatorId,input:&Input<'_>,reserved:i64,effect:i64,position:i64)->Outcome<Vec<u8>> {
    let text=|s:&str|Value::Text(s.to_owned());
    WireV1::canonical_wire(&Value::Object(BTreeMap::from([
        ("schema".into(),text("syneqis-local-publication-receipt/v1")),
        ("source_system".into(),text(scope.source_system.as_str())),
        ("tenant".into(),text(scope.tenant.as_str())),
        ("workspace".into(),text(scope.workspace.as_ref().ok_or_else(storage)?.as_str())),
        ("actor".into(),text(actor.as_str())),
        ("request_sha256".into(),text(&hex(input.request))),
        ("action_sha256".into(),text(&hex(input.action.digest))),
        ("effect_position".into(),Value::Integer(effect)),
        ("reservation_position".into(),Value::Integer(reserved)),
        ("publication_position".into(),Value::Integer(position)),
    ])),&Limits::hard())
}
impl LocalAuthority {
    pub fn release(&mut self,secret:&SessionSecret,scope:&ProductScope,cmd:Command,input:&Input<'_>)->Outcome<Finding> {
        self.with_evaluation(secret,scope,PERMISSION,|db,auth| {
            let pos=auth.position;
            if !auth.may_request() { return result(db,pos,cmd,input,&auth.reason,None); }
            let actor=OperatorId::parse(auth.actor.as_deref().ok_or_else(storage)?)?;
            let origin=match recheck_consumed(db,scope,&actor,&auth.evaluated_at,input.action,input.request)? {
                Ok(origin)=>origin,
                Err(reason)=>return result(db,pos,cmd,input,&reason,None),
            };
            if !same_session(db,&auth,origin.effect_position,"approval.consume_local_record")? {
                return result(db,pos,cmd,input,"ORIGIN_SESSION_INACTIVE",None);
            }
            if !current_signer(db,scope,origin.signer_position,&auth.evaluated_at)? {
                return result(db,pos,cmd,input,"SIGNER_AUTHORITY_INACTIVE",None);
            }
            if let Some(reason)=current_producer(db,&auth,&origin.proposal)? {
                return result(db,pos,cmd,input,reason,None);
            }
            let source_pin=RawDigest::from_hex(syneqis_release::CUT_PIN)?;
            if !cited(&origin.proposal,input.source,&source_pin)? {
                return result(db,pos,cmd,input,"SOURCE_NOT_APPROVED",None);
            }
            let payload=match inspect::evidence(db,scope,input.source,&source_pin)? {
                ReadOutcome::Found{payload,..}=>payload,
                ReadOutcome::Refused(reason)=>return result(db,pos,cmd,input,&reason,None),
            };
            let plan=syneqis_release::prepare_fixture(scope,&payload)?;
            if plan.action_bytes()!=input.action.bytes {
                return result(db,pos,cmd,input,"RELEASE_PLAN_MISMATCH",None);
            }
            let dest=destination(input)?;
            let name=dest.to_str().ok_or_else(storage)?;
            let rows=db.execute("SELECT action_digest,source_reference,owner,destination,position,effect_position FROM release_reservations WHERE request_digest=?",&[pin(input.request)])?;
            let reserved=match rows.as_slice() {
                []=>{
                    if matches!(cmd,Command::Publish) { return result(db,pos,cmd,input,"RESERVATION_REQUIRED",None); }
                    if !db.execute("SELECT 1 FROM release_reservations WHERE destination=?",&[t(name)])?.is_empty() {
                        return result(db,pos,cmd,input,"DESTINATION_RESERVED",None);
                    }
                    match fs::symlink_metadata(&dest) {
                        Ok(_)=>return result(db,pos,cmd,input,"DESTINATION_OCCUPIED",None),
                        Err(e) if e.kind()==ErrorKind::NotFound=>(),
                        Err(_)=>return Err(fault(FaultCode::Io)),
                    }
                    db.execute("INSERT INTO release_reservations(request_digest,action_digest,source_reference,owner,destination,position,effect_position) VALUES(?,?,?,?,?,?,?)",
                        &[pin(input.request),pin(input.action.digest),b(input.source.canonical_wire_bytes()),t(actor.as_str()),t(name),n(pos),n(origin.effect_position)])?;
                    return result(db,pos,cmd,input,"RELEASE_RESERVED",None);
                }
                [row]=>match row.as_slice() {
                    [SqlValue::Blob(hash),SqlValue::Blob(reference),SqlValue::Text(owner),SqlValue::Text(path),SqlValue::Integer(p),SqlValue::Integer(effect)]
                        if hash.as_slice()==input.action.digest.as_bytes() &&
                        reference.as_slice()==input.source.canonical_wire_bytes() &&
                        owner==actor.as_str() && path==name && *effect==origin.effect_position => *p,
                    _=>return result(db,pos,cmd,input,"RESERVATION_MISMATCH",None),
                },
                _=>return Err(storage()),
            };
            if !same_session(db,&auth,reserved,PERMISSION)? {
                return result(db,pos,cmd,input,"RESERVATION_SESSION_INACTIVE",None);
            }
            if matches!(cmd,Command::Reserve) { return result(db,pos,cmd,input,"ALREADY_RESERVED",None); }
            let rows=db.execute("SELECT position,CASE WHEN length(envelope)<=16384 THEN envelope END,digest FROM release_publications WHERE request_digest=?",&[pin(input.request)])?;
            let existing=match rows.as_slice() {
                []=>None,
                [row]=>match row.as_slice() {
                    [SqlValue::Integer(p),SqlValue::Blob(env),SqlValue::Blob(digest)]=>{
                        let actual=RawDigest::of(env);
                        if digest.as_slice()!=actual.as_bytes() ||
                            receipt(scope,&actor,input,reserved,origin.effect_position,*p)?!=*env {
                            return Err(storage());
                        }
                        Some(actual)
                    },
                    _=>return Err(storage()),
                },
                _=>return Err(storage()),
            };
            let observed=match plan.confirm_local(&dest) {
                Ok(value)=>value,
                Err(_)=>return result(db,pos,cmd,input,"PUBLICATION_UNRESOLVED",None),
            };
            if let Some(hash)=existing {
                return result(db,pos,cmd,input,if observed {"ALREADY_PUBLISHED"} else {"PUBLICATION_MISSING"},
                    if observed {Some(hash)} else {None});
            }
            let mut recovered=observed;
            if !observed {
                // A failed post-rename sync is not an assertion of zero files.
                // Re-read and sync the exact group before recording completion.
                if plan.materialize_local(&dest).is_err() { recovered=true; }
                if !matches!(plan.confirm_local(&dest),Ok(true)) {
                    return result(db,pos,cmd,input,"PUBLICATION_UNRESOLVED",None);
                }
            }
            let envelope=receipt(scope,&actor,input,reserved,origin.effect_position,pos)?;
            let hash=RawDigest::of(&envelope);
            db.execute("INSERT INTO release_publications(request_digest,position,envelope,digest) VALUES(?,?,?,?)",
                &[pin(input.request),n(pos),b(&envelope),pin(&hash)])?;
            result(db,pos,cmd,input,if recovered {"RELEASE_RECOVERED"} else {"RELEASE_PUBLISHED"},Some(hash))
        })
    }
}
