//! Authenticated owner-local release. Approval, reservation and observed files
//! are deliberately distinct. No external audience transport is implemented.
use super::{b, history_schema, n, storage, t, Evaluation, LocalAuthority, Schema, SessionSecret};
use super::approval::{current_producer,current_signer};
use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path,PathBuf};
use syneqis_decision_records::{recheck_consumed,Action};
use syneqis_kernel::{NativeRef,OperatorId,ProductScope,RawDigest,WireRead,FromCheckedWire};
use syneqis_release::ReleasePredecessor;
use syneqis_proposals::inspect::{self,ReadOutcome};
use syneqis_storage::{SqlValue,SqliteSession};
use syneqis_wire::{ApiC3938B54D1E7,Fault,FaultCode,Limits,Outcome,Value,WireV1};

pub mod briefing;
const BRIEFING_PLAN: &str = "syneqis-local-briefing-release-plan/v1";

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
fn receipt(scope:&ProductScope,actor:&OperatorId,request:&RawDigest,action:&RawDigest,reserved:i64,effect:i64,position:i64)->Outcome<Vec<u8>> {
    let text=|s:&str|Value::Text(s.to_owned());
    WireV1::canonical_wire(&Value::Object(BTreeMap::from([
        ("schema".into(),text("syneqis-local-publication-receipt/v1")),
        ("source_system".into(),text(scope.source_system.as_str())),
        ("tenant".into(),text(scope.tenant.as_str())),
        ("workspace".into(),text(scope.workspace.as_ref().ok_or_else(storage)?.as_str())),
        ("actor".into(),text(actor.as_str())),
        ("request_sha256".into(),text(&hex(request))),
        ("action_sha256".into(),text(&hex(action))),
        ("effect_position".into(),Value::Integer(effect)),
        ("reservation_position".into(),Value::Integer(reserved)),
        ("publication_position".into(),Value::Integer(position)),
    ])),&Limits::hard())
}
/// Read a v2 predecessor commitment only from the exact approved action.
/// It is not authority: the actual previous publication is checked below.
fn predecessor(value:&BTreeMap<String,Value>)->Outcome<ReleasePredecessor>{
    let Some(Value::Object(prior))=value.get("predecessor") else{return Err(fault(FaultCode::Shape));};
    let read=|name:&str|match prior.get(name){
        Some(Value::Text(s))=>RawDigest::from_hex(s),_=>Err(fault(FaultCode::Shape))
    };
    Ok(ReleasePredecessor{request:read("request_sha256")?,action:read("action_sha256")?,
        publication:read("publication_sha256")?})
}

enum Profile {
    Original,
    Corrected(ReleasePredecessor),
    Briefing(RawDigest),
}

impl Profile {
    fn from_action(action: &[u8]) -> Outcome<Self> {
        let Ok(Value::Object(body)) = WireV1::parse_strict(action, &Limits::hard()) else {
            return Ok(Self::Original);
        };
        match body.get("schema") {
            Some(Value::Text(schema)) if schema == "syneqis-local-release-plan/v2" => {
                predecessor(&body).map(Self::Corrected)
            }
            Some(Value::Text(schema)) if schema == BRIEFING_PLAN => match body.get("source_cut_sha256") {
                Some(Value::Text(value)) => RawDigest::from_hex(value).map(Self::Briefing),
                _ => Err(fault(FaultCode::Shape)),
            },
            _ => Ok(Self::Original),
        }
    }

    fn source_pin(&self) -> Outcome<RawDigest> {
        match self {
            Self::Original => RawDigest::from_hex(syneqis_release::CUT_PIN),
            Self::Corrected(_) => RawDigest::from_hex(syneqis_release::CORRECTED_CUT_PIN),
            Self::Briefing(pin) => Ok(*pin),
        }
    }
}

/// Historical predecessor only. Require its original approved effect,
/// durable publication receipt, exact v1 source and the actual intact
/// private audience group. Current permission for v2 is checked by the
/// enclosing transaction; old expiry is not a new execution grant.
struct CheckedPublication {
    action: Vec<u8>,
    source: NativeRef,
    destination: PathBuf,
    owner: String,
    signer: String,
    position: i64,
}

fn checked_publication(db:&mut SqliteSession,scope:&ProductScope,prior:&ReleasePredecessor)->Outcome<Option<CheckedPublication>>{
    let rows=db.execute("SELECT r.action_digest,r.source_reference,r.owner,r.destination,r.position,r.effect_position,
        p.position,p.envelope,p.digest,q.action,q.action_digest,e.payload,e.payload_digest,q.actor,q.position,d.position,d.actor
        FROM release_reservations r JOIN release_publications p USING(request_digest)
        JOIN record_requests q USING(request_digest) JOIN record_effects e USING(request_digest)
        JOIN record_decisions d USING(request_digest)
        JOIN record_ledger l ON l.request_digest=r.request_digest AND l.position=e.position
        WHERE r.request_digest=? AND d.decision='APPROVED' AND l.event='LOCAL_RECORD_WRITTEN' AND r.effect_position=e.position",
        &[pin(&prior.request)])?;
    if rows.is_empty(){return Ok(None);}
    let [row]=rows.as_slice() else{return Err(storage());};
    let [SqlValue::Blob(action_pin),SqlValue::Blob(source),SqlValue::Text(owner),
        SqlValue::Text(destination),SqlValue::Integer(reserved),SqlValue::Integer(effect),
        SqlValue::Integer(published),SqlValue::Blob(envelope),SqlValue::Blob(publication_pin),
        SqlValue::Blob(action),SqlValue::Blob(request_action),SqlValue::Blob(payload),
        SqlValue::Blob(effect_digest),SqlValue::Text(requester),SqlValue::Integer(request_position),
        SqlValue::Integer(decision_position),SqlValue::Text(signer)]=row.as_slice()
        else{return Err(storage());};
    if action_pin.as_slice()!=prior.action.as_bytes() || publication_pin.as_slice()!=prior.publication.as_bytes()
        || request_action!=action_pin || effect_digest!=action_pin || payload!=action
        || RawDigest::of(action)!=prior.action || RawDigest::of(envelope)!=prior.publication
        || owner!=requester || signer==owner
        || !(request_position<decision_position&&decision_position<effect&&effect<reserved&&reserved<published)
    {return Ok(None);}
    let actor=OperatorId::parse(owner)?;
    if receipt(scope,&actor,&prior.request,&prior.action,*reserved,*effect,*published)?.as_slice()!=envelope.as_slice(){
        return Ok(None);
    }
    let source=NativeRef::try_from_wire(source,&Limits::hard())?;
    let destination=PathBuf::from(destination);
    if destination.file_name().and_then(|name|name.to_str())!=Some("release"){return Ok(None);}
    Ok(Some(CheckedPublication{action:action.to_vec(),source,destination,
        owner:owner.to_owned(),signer:signer.to_owned(),position:*published}))
}

fn previous_publication(db:&mut SqliteSession,scope:&ProductScope,prior:&ReleasePredecessor)->Outcome<bool>{
    let Some(publication)=checked_publication(db,scope,prior)? else{return Ok(false);};
    let old_pin=RawDigest::from_hex(syneqis_release::CUT_PIN)?;
    let cut=match inspect::evidence(db,scope,&publication.source,&old_pin)? {
        ReadOutcome::Found{payload,..}=>payload,
        ReadOutcome::Refused(_)=>return Ok(false),
    };
    let old=syneqis_release::prepare_fixture(scope,&cut)?;
    if old.action_bytes()!=publication.action.as_slice(){return Ok(false);}
    Ok(matches!(old.confirm_local(&publication.destination),Ok(true)))
}

/// The current fixed T04 contract has exactly one corrected source slot:
/// (source system, tenant, workspace, n10-t04-release, version 2).
/// All admitted v2 plans cite the same independently pinned corrected cut;
/// v1 plans can never cite it. The immutable evidence attachment and
/// reservation evaluation therefore encode the logical slot in schema 7
/// without changing historical tables or using action/predecessor digests
/// as identity. The caller has already checked the complete exact plan.
/// Run this check under the same BEGIN IMMEDIATE as reservation insertion.
fn successor_slot_available(db:&mut SqliteSession,scope:&ProductScope,request:&RawDigest)->Outcome<bool>{
    let source_pin=RawDigest::from_hex(syneqis_release::CORRECTED_CUT_PIN)?;
    let rows=db.execute("SELECT r.request_digest FROM release_reservations r
        JOIN decision_evidence e ON e.reference=r.source_reference
        JOIN authority_evaluations a ON a.position=r.position
        WHERE a.source_system=? AND a.tenant=? AND a.workspace=? AND e.payload_digest=?
        ORDER BY r.position LIMIT 2",
        &[t(scope.source_system.as_str()),t(scope.tenant.as_str()),
          t(scope.workspace.as_ref().ok_or_else(storage)?.as_str()),pin(&source_pin)])?;
    match rows.as_slice(){
        []=>Ok(true),
        [row]=>match row.as_slice(){
            [SqlValue::Blob(stored)] if stored.len()==32=>Ok(stored.as_slice()==request.as_bytes()),
            _=>Err(storage()),
        },
        // Never reinterpret an ambiguous already-damaged slot.
        _=>Err(storage()),
    }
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
            // A separately approved v2 plan may name only the exact fixed
            // source correction and an actually published v1 predecessor.
            // Non-v2 actions retain the historical v1 behavior.
            let profile=match Profile::from_action(input.action.bytes) {
                Ok(profile)=>profile,
                Err(_)=>return result(db,pos,cmd,input,"PREDECESSOR_BINDING",None),
            };
            let source_pin=profile.source_pin()?;
            if !cited(&origin.proposal,input.source,&source_pin)? {
                return result(db,pos,cmd,input,"SOURCE_NOT_APPROVED",None);
            }
            let payload=match inspect::evidence(db,scope,input.source,&source_pin)? {
                ReadOutcome::Found{payload,..}=>payload,
                ReadOutcome::Refused(reason)=>return result(db,pos,cmd,input,&reason,None),
            };
            let plan=match &profile {
                Profile::Corrected(prior)=>{
                    if prior.request==*input.request || !previous_publication(db,scope,prior)? {
                        return result(db,pos,cmd,input,"PREDECESSOR_PUBLICATION_MISMATCH",None);
                    }
                    syneqis_release::prepare_corrected_fixture(scope,&payload,prior)?
                }
                Profile::Briefing(_)=>syneqis_release::prepare_briefing(scope,&payload)?,
                Profile::Original=>syneqis_release::prepare_fixture(scope,&payload)?,
            };
            if plan.action_bytes()!=input.action.bytes {
                return result(db,pos,cmd,input,"RELEASE_PLAN_MISMATCH",None);
            }
            // Different valid v1 publications can yield different v2
            // descriptors. They still compete for the same logical slot.
            if matches!(profile,Profile::Corrected(_)) && !successor_slot_available(db,scope,input.request)?{
                return result(db,pos,cmd,input,"SUCCESSOR_ALREADY_RESERVED",None);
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
                            receipt(scope,&actor,input.request,input.action.digest,reserved,origin.effect_position,*p)?!=*env {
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
            let envelope=receipt(scope,&actor,input.request,input.action.digest,reserved,origin.effect_position,pos)?;
            let hash=RawDigest::of(&envelope);
            db.execute("INSERT INTO release_publications(request_digest,position,envelope,digest) VALUES(?,?,?,?)",
                &[pin(input.request),n(pos),b(&envelope),pin(&hash)])?;
            result(db,pos,cmd,input,if recovered {"RELEASE_RECOVERED"} else {"RELEASE_PUBLISHED"},Some(hash))
        })
    }
}
