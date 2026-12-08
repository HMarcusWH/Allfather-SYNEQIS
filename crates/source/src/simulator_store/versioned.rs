//! Bounded, append-only correction of the synthetic T04 source record.
//! This is an inert source-data correction, not a second execution, grant,
//! or decision. The historical producer's ordinary append route remains v1.
use super::*;
use crate::fixture::request::native_digest;

pub const T04_ORIGINAL_CUT_PIN:&str="4726c32eae1b09282e53dc3d5c0b2a95cba056cca5f07c76de27c009caefd43a";
pub const T04_CORRECTED_CUT_PIN:&str="ebeae3593cee899355f92ee2795311a767d02c943f5f96a5a37564cd058ca8cf";
const REQUEST_PIN_V1:&str="2cf6f45cab21f24d9c89d18f9d6ca9bb550c3d1b60f34a8f563e8bd1e40fd589";
const REQUEST_PIN_V2:&str="16002ac479b5c150e3707b37f7e7a23fdf8132f681643ede0a4f5a9eff5d9519";
const CORRECTION_DETAIL:&str="Recorded source correction at 2030-01-02T09:30:30.000Z; original refusal retained; no new execution.";
const ROWS:&str="SELECT position,source_system,tenant,workspace,record_kind,native_id,version,parent,dispatch,request_digest,units,stage,outcome,reason,envelope FROM fixture_rows ORDER BY position LIMIT 7";
const KINDS:[&str;3]=["REQUEST","CHECKPOINT","OUTCOME"];
const IDS:[&str;3]=["RQ-017","CK-1","OUT-1"];

fn scope()->Outcome<Scope>{
    Ok(Scope{source_system:Id::try_from_text("fixture-source")?,tenant:Id::try_from_text("tenant-a")?,
        workspace:Some(Id::try_from_text("lab-b")?),audience:Some(Id::try_from_text("review-lab")?)})
}
fn native_ref(kind:RecordKind,id:&str,version:&str)->Outcome<NativeRef>{
    let value=object([
        ("source_system",text("fixture-source")),("tenant",text("tenant-a")),
        ("workspace",text("lab-b")),("kind",text(kind_name(&kind))),
        ("native_id",text(id)),("version",text(version)),
    ]);
    NativeRef::try_from_wire(&WireV1::canonical_wire(&value,&limits())?,&limits())
}
fn request_preimage(configuration:&str)->Value {
    object([
        ("arguments",object([("fixture_id",text("OBJ-17"))])),
        ("configuration",text(configuration)),("operation",text("read-fixture")),
        ("principal",text("OP-1")),("prompt",text("prompt-a")),("request_id",text("RQ-017")),
        ("tenant",text("tenant-a")),("workspace",text("lab-b")),
    ])
}
fn pinned(snapshot:&Snapshot,pin:&str)->bool{
    hex(&WireV1::digest_checked_wire(snapshot))==pin
}
fn snapshot(rows:&[Vec<SqlValue>])->Outcome<Snapshot>{
    let ordered=rows.iter().map(|row|{
        match (row.first(),row.get(14)) {
            (Some(SqlValue::Integer(position)),Some(SqlValue::Blob(bytes)))=>Ok((*position,bytes.clone())),
            _=>Err(fault(FaultCode::Storage)),
        }
    }).collect::<Outcome<Vec<_>>>()?;
    crate::snapshot::build(&scope()?,"n10-fixture",ordered)
}
fn corrected_rows()->Outcome<Vec<Vec<SqlValue>>>{
    let request=native_digest(&request_preimage("cfg-b"))?;
    let configuration=native_digest(&text("cfg-b"))?;
    if hex(&request)!=REQUEST_PIN_V2 || hex(&native_digest(&request_preimage("cfg-a"))?)!=REQUEST_PIN_V1 {
        return Err(fault(FaultCode::Identity));
    }
    let request_ref=native_ref(RecordKind::Request,IDS[0],"2")?;
    let checkpoint_ref=native_ref(RecordKind::Checkpoint,IDS[1],"2")?;
    let mut result=Vec::new();
    for index in 0..3 {
        let kind=decode_kind(KINDS[index])?;
        let identity=native_ref(decode_kind(KINDS[index])?,IDS[index],"2")?;
        let prior=native_ref(decode_kind(KINDS[index])?,IDS[index],"1")?;
        let payload=match index {
            0=>object([("request_ref",parse(&request_ref)?),
                ("operation_id",text("read-fixture")),
                ("request_digest",digest_value(&request,"b02-native-v1")),
                ("configuration_digest",digest_value(&configuration,"b02-native-v1"))]),
            1=>object([("request_ref",parse(&request_ref)?),("checkpoint_id",text("CK-1")),
                ("decision",text("REFUSE")),("reason_code",text("EXECUTION_GRANT_NOT_FOUND")),
                ("clock",text("2030-01-02T09:30:00.000Z"))]),
            _=>object([("request_ref",parse(&request_ref)?),("outcome_status",text("REFUSED")),
                ("reason_code",text("EXECUTION_GRANT_NOT_FOUND"))]),
        };
        let links=match index {0=>vec![],1=>vec![parse(&request_ref)?],_=>vec![parse(&checkpoint_ref)?]};
        let data=object([("payload",payload),("links",Value::Array(links)),
            ("case_id",text("T04-foreign-workspace")),("request_digest",text(&hex(&request)))]);
        let position=index as i64+4;
        let row=NativeRow{identity,kind,sequence:position as u64,
            observed_at:Timestamp::try_from_text("2030-01-02T09:30:00.000Z")?,fields:NativeValue::Null};
        let original=make_envelope(&row,position,"n10-fixture",&data)?;
        let Value::Object(mut envelope)=parse(&original)? else{return Err(fault(FaultCode::Shape));};
        envelope.insert("limitations".into(),Value::Array(vec![object([
            ("code",text("SYNTHETIC_SOURCE_CORRECTION")),("reference",parse(&prior)?),
            ("detail",text(CORRECTION_DETAIL)),("affected_predicates",Value::Array(vec![])),
        ])]));
        let envelope=crate::owned_records::checked(&Value::Object(envelope))?;
        let (mut key,_)=native_fields(&row.identity)?;
        let mut stored=vec![SqlValue::Integer(position)];
        stored.append(&mut key);
        stored.extend([
            if index==0 {SqlValue::Null} else {sql_text(IDS[index-1])},
            SqlValue::Null,sql_text(REQUEST_PIN_V2),SqlValue::Integer(0),
            sql_text(if index==0 {"REQUEST"} else {"SCOPE_CHECK"}),
            if index==2 {sql_text("REFUSED")} else {SqlValue::Null},
            if index==0 {SqlValue::Null} else {sql_text("EXECUTION_GRANT_NOT_FOUND")},
            SqlValue::Blob(envelope.canonical_wire_bytes().to_vec()),
        ]);
        result.push(stored);
    }
    Ok(result)
}
fn verify_original(rows:&[Vec<SqlValue>],predecessor:&Snapshot)->Outcome<()>{
    if rows.len()!=3 || !pinned(&snapshot(rows)?,T04_ORIGINAL_CUT_PIN)
        || snapshot(rows)?.canonical_wire_bytes()!=predecessor.canonical_wire_bytes()
    {return Err(fault(FaultCode::Conflict));}
    // Check native row columns as well as the exact envelope bytes.
    for (i,row) in rows.iter().enumerate(){
        let wanted=vec![SqlValue::Integer(i as i64+1),sql_text("fixture-source"),sql_text("tenant-a"),
            sql_text("lab-b"),sql_text(KINDS[i]),sql_text(IDS[i]),sql_text("1"),
            if i==0 {SqlValue::Null}else{sql_text(IDS[i-1])},SqlValue::Null,
            sql_text(REQUEST_PIN_V1),SqlValue::Integer(0),sql_text(if i==0 {"REQUEST"}else{"SCOPE_CHECK"}),
            if i==2{sql_text("REFUSED")}else{SqlValue::Null},
            if i==0{SqlValue::Null}else{sql_text("EXECUTION_GRANT_NOT_FOUND")}];
        if row.get(..14)!=Some(wanted.as_slice()){return Err(fault(FaultCode::Identity));}
    }
    Ok(())
}
impl FixtureStore {
    /// Append the three fixed v2 source rows in one writer transaction.
    /// The original version remains intact; an exact retry reads it back.
    /// The trusted synthetic host selects the existing database and prior
    /// cut. There is no arbitrary mutation or execution permission here.
    pub fn correct_t04_configuration(&mut self,predecessor:&Snapshot,prior_pin:&Digest)->Outcome<Snapshot>{
        if self.release!="n10-fixture" || !matches!(prior_pin.profile,DigestProfile::Wire)
            || hex(prior_pin)!=T04_ORIGINAL_CUT_PIN || !pinned(predecessor,T04_ORIGINAL_CUT_PIN)
        {return Err(fault(FaultCode::Conflict));}
        let desired=corrected_rows()?;
        let expected=snapshot(&desired)?;
        if !pinned(&expected,T04_CORRECTED_CUT_PIN){return Err(fault(FaultCode::Identity));}
        self.sql.statement("BEGIN IMMEDIATE",&[])?;
        let result=(||{
            let original=self.sql.statement(ROWS,&[])?;
            if !matches!(original.len(),3|6){return Err(fault(FaultCode::Conflict));}
            verify_original(&original[..3],predecessor)?;
            // No local grant/claim/spend/mock for the refused request.
            if !self.sql.statement("SELECT grant_id FROM fixture_grants WHERE source_system=? AND tenant=? AND workspace=? LIMIT 1",&scoped(&scope()?)?)?.is_empty(){
                return Err(fault(FaultCode::Conflict));
            }
            if original.len()==3{
                for row in &desired{
                    self.sql.statement("INSERT INTO fixture_rows VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",row)?;
                }
            }else if original[3..]!=desired[..]{
                return Err(fault(FaultCode::Conflict));
            }
            let actual=self.sql.statement(ROWS,&[])?;
            if actual.len()!=6 || actual[..3]!=original[..3] || actual[3..]!=desired[..]{
                return Err(fault(FaultCode::Storage));
            }
            let observed=snapshot(&actual[3..])?;
            if observed.canonical_wire_bytes()!=expected.canonical_wire_bytes(){return Err(fault(FaultCode::Identity));}
            self.sql.statement("COMMIT",&[])?;
            Ok(observed)
        })();
        if result.is_err(){let _=self.sql.statement("ROLLBACK",&[]);}
        result
    }
}
