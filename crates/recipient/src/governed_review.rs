//! Read-only P05 basis and pure typed initial review for the fixed N10 T04
//! receiving profile. No function in this module grants authority or writes a
//! review. The N03 recipient-owned command authenticates and persists it.
use crate::audience::{self,VERIFIER,ReleaseVersion};
use crate::error::fault;
use crate::mapping::status_name;
use crate::receipt_binding::{array,as_text,digest_from,field,hexadecimal,limits,read,
    receipt_state,ref_set,same_digest,same_optional,wire_bytes};
use crate::{Api5CE92036E095,Intent,IntakeState,PredicateDraft,RecipientV1};
use std::collections::{BTreeMap,BTreeSet};
use std::path::Path;
use syneqis_wire::*;

pub mod reliance;

pub const BINDING_ID: &str = "n10-t04-required-events:v1";
/// Separate from the real N03 evaluation clock. This is the frozen synthetic
/// review event time, after the fixed synthetic verifier observation.
pub const FIXTURE_REVIEW_TIME: &str = "2030-01-02T09:33:00.000Z";
pub const MAX_CORRECTIONS: i64 = 64;
pub const BINDING_ID_V2:&str="n10-t04-required-events:v2";
pub fn binding_id(version:ReleaseVersion)->&'static str {
    match version {ReleaseVersion::V1=>BINDING_ID,ReleaseVersion::V2=>BINDING_ID_V2}
}
fn review_time(version:ReleaseVersion)->&'static str {
    match version {ReleaseVersion::V1=>FIXTURE_REVIEW_TIME,ReleaseVersion::V2=>"2030-01-02T09:35:00.000Z"}
}
fn correction_time(version:ReleaseVersion,sequence:i64)->String {
    let minute=match version {ReleaseVersion::V1=>34,ReleaseVersion::V2=>36};
    format!("2030-01-02T09:{minute}:00.{sequence:03}Z")
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Audience { Full, Limited }
impl Audience {
    pub fn parse(value: &str) -> Outcome<Self> {
        match value {
            "review-full" => Ok(Self::Full),
            "review-limited" => Ok(Self::Limited),
            _ => Err(fault(FaultCode::Scope)),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self { Self::Full=>"review-full", Self::Limited=>"review-limited" }
    }
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Disposition { SupportedScoped, Gap, ReviewRequired }
impl Disposition {
    pub fn parse(value: &str) -> Outcome<Self> {
        match value {
            "SUPPORTED_SCOPED" => Ok(Self::SupportedScoped),
            "GAP" => Ok(Self::Gap),
            "REVIEW_REQUIRED" => Ok(Self::ReviewRequired),
            _ => Err(fault(FaultCode::Unsupported)),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SupportedScoped=>"SUPPORTED_SCOPED", Self::Gap=>"GAP",
            Self::ReviewRequired=>"REVIEW_REQUIRED",
        }
    }
}

fn object<const N: usize>(entries: [(&str,Value);N]) -> Value {
    Value::Object(entries.into_iter().map(|(key,value)|(key.to_owned(),value)).collect::<BTreeMap<_,_>>())
}
fn text(value: &str) -> Value { Value::Text(value.to_owned()) }
fn digest(value: &Digest) -> Value {
    object([("algorithm",text("sha256")),("profile",text("syneqis-wire-v1")),
        ("hex",text(&hexadecimal(&value.sha256)))])
}
fn subject(version:ReleaseVersion)->Outcome<NativeRef>{NativeRef::try_from_wire(version.subject_bytes(),&limits())}

/// Compute the exact receiving identity without reading either audience.
pub fn intent_id(audience:Audience)->Outcome<String>{intent_id_for(audience,ReleaseVersion::V1)}
pub fn intent_id_for(audience:Audience,version:ReleaseVersion)->Outcome<String>{
    audience::n10_for(audience.as_str(),version)?.id(&subject(version)?)
}

/// Confirm that the trusted host selected a real existing schema-2 inbox,
/// including its immutable-history triggers. An empty inbox is allowed;
/// it cannot provide a review basis until an intent has been admitted.
pub fn check_inbox(path: &Path) -> Outcome<()> {
    let namespace = audience::n10(Audience::Full.as_str())?;
    crate::with_n10_snapshot(path, |snapshot| {
        snapshot.intent(namespace, &subject(ReleaseVersion::V1)?)?;
        Ok(())
    })
}

fn fixed_binding(version:ReleaseVersion)->Outcome<Binding>{
    Id::try_from_text(binding_id(version))?;
    let mut requirements=Vec::new();
    for (kind,bytes) in ["REQUEST","CHECKPOINT","OUTCOME"].into_iter().zip(version.refs()) {
        let reference = WireV1::parse_strict(bytes,&limits())?;
        requirements.push(object([("kind",text(kind)),("role",text("required-event")),
            ("required_ref",reference),("mandatory",Value::Bool(true)),("condition_id",text("ALWAYS"))]));
    }
    let binding = object([("schema_version",text("1.0")),("binding_id",text(binding_id(version))),
        ("framework",text("SYNTHETIC_T04")),("framework_edition",text("1")),
        ("control_id",text("N10-T04")),("predicate_id",text("required-events")),
        ("predicate_version",text(version.as_str())),("required_evidence",Value::Array(requirements)),
        ("applicability",text("APPLIES")),("review_owner",text("recipient-local"))]);
    Binding::try_from_wire(&wire_bytes(&binding)?,&limits())
}

/// Immutable, typed preparation from the actual admitted row. It is not a
/// bearer permission; the fields are private and the object has no write API.
pub struct Basis {
    audience: Audience,
    version:ReleaseVersion,
    intent: Intent,
    key: Vec<u8>,
    receipt: Receipt,
    binding: Binding,
    draft: PredicateDraft,
}
impl Basis {
    pub fn load(path:&Path,audience:Audience,receipt:&Receipt)->Outcome<Self>{
        Self::load_for(path,audience,ReleaseVersion::V1,receipt)
    }
    pub fn load_for(path:&Path,audience:Audience,version:ReleaseVersion,receipt:&Receipt)->Outcome<Self>{
        crate::with_n10_snapshot(path, |snapshot| Self::load_at(snapshot,audience,version,receipt))
    }
    /// Reuse a single inbox read transaction across a bounded history.
    pub fn load_at(snapshot:&mut crate::InboxSnapshot,audience:Audience,version:ReleaseVersion,
        receipt:&Receipt)->Outcome<Self>{
        let namespace=audience::n10_for(audience.as_str(),version)?;
        let [subject_bytes,checkpoint,outcome]=version.refs();
        let subject=subject(version)?;
        let intent=snapshot.intent(namespace,&subject)?
            .ok_or_else(||fault(FaultCode::MissingPrerequisite))?;
        let (manifest_pin,expected_pin,policy_pin,full)=namespace.pins()?;
        let actual=WireV1::digest_checked_wire(receipt);
        let value=read(receipt)?;
        let trust=match field(&value,"trust_digest")? {
            Value::Null=>None,
            value=>Some(digest_from(value)?),
        };
        let observed_state=receipt_state(&value)?;
        if !same_digest(&actual,&intent.receipt_digest)
            || !same_digest(&digest_from(field(&value,"bundle_digest")?)?,&intent.inputs.bundle)
            || !same_digest(&digest_from(field(&value,"expected_set_digest")?)?,&intent.inputs.expected)
            || !same_digest(&digest_from(field(&value,"policy_digest")?)?,&intent.inputs.policy)
            || !same_optional(trust.as_ref(),intent.inputs.trust.as_ref())
            || hexadecimal(&intent.inputs.bundle.sha256)!=manifest_pin
            || hexadecimal(&intent.inputs.expected.sha256)!=expected_pin
            || hexadecimal(&intent.inputs.policy.sha256)!=policy_pin
            || intent.inputs.verifier.as_str()!=VERIFIER || intent.inputs.at.as_str()!=version.clock()
            || as_text(field(&value,"verifier_release")?)?!=VERIFIER
            || as_text(field(&value,"observation_time")?)?!=version.clock()
            || std::mem::discriminant(&observed_state)!=std::mem::discriminant(&intent.state)
        { return Err(fault(FaultCode::Identity)); }
        let coverage=field(&value,"coverage")?;
        let expected=BTreeSet::from([subject_bytes.to_vec(),checkpoint.to_vec(),outcome.to_vec()]);
        let present=if full { expected.clone() } else { BTreeSet::from([subject_bytes.to_vec()]) };
        let withheld=expected.difference(&present).cloned().collect::<BTreeSet<_>>();
        if ref_set(field(coverage,"expected")?)?!=expected
            || ref_set(field(coverage,"present")?)?!=present
            || ref_set(field(coverage,"withheld")?)?!=withheld
            || !ref_set(field(coverage,"missing")?)?.is_empty()
            || !ref_set(field(coverage,"unexpected")?)?.is_empty()
            || !ref_set(field(coverage,"unresolved")?)?.is_empty()
        { return Err(fault(FaultCode::Identity)); }
        let checks=array(field(&value,"checks")?)?;
        let [_,_,coverage_check,links_check]=checks else { return Err(fault(FaultCode::Identity)); };
        let required=if full {"VALID"} else {"INCOMPLETE"};
        if as_text(field(coverage_check,"status")?)?!=required
            || as_text(field(links_check,"status")?)?!=required
        { return Err(fault(FaultCode::Identity)); }
        let binding=fixed_binding(version)?;
        let at=Timestamp::try_from_text(review_time(version))?;
        let draft=RecipientV1::evaluate_binding(&binding,&intent.key,receipt,&at)?;
        let key=namespace.key(&intent.key)?;
        Ok(Self { audience,version,intent,key,
            receipt:Receipt::try_from_wire(receipt.canonical_wire_bytes(),&limits())?,
            binding,draft })
    }
    pub fn audience(&self)->Audience { self.audience }
    pub fn version(&self)->ReleaseVersion {self.version}
    pub fn intent_id(&self)->&str { self.intent.id.as_str() }
    pub fn key_bytes(&self)->&[u8] { &self.key }
    pub fn envelope_digest(&self)->&Digest { &self.intent.envelope_digest }
    pub fn receipt(&self)->&Receipt { &self.receipt }
    pub fn binding(&self)->&Binding { &self.binding }
    pub fn evidence_status(&self)->&'static str { status_name(&self.draft.status) }
    pub fn intake_state(&self)->&'static str {
        match self.intent.state { IntakeState::Received=>"RECEIVED", _=>"PENDING" }
    }

    /// Construct the fixed initial review. A human disposition does not
    /// alter receipt truth, acknowledgement, native assessment or reliance.
    /// The caller must derive reviewer from a current N03 authenticated actor.
    pub fn initial_review(&self,reviewer:&str,disposition:Disposition,reason:&str)->Outcome<Review> {
        Id::try_from_text(reviewer)?;
        if reason.trim().is_empty() || reason.len()>1024 { return Err(fault(FaultCode::BadArguments)); }
        if disposition==Disposition::SupportedScoped && !matches!(self.draft.status,Status::Valid) {
            return Err(fault(FaultCode::MissingPrerequisite));
        }
        let id_preimage=object([("intent_id",text(self.intent_id())),("binding_id",text(binding_id(self.version)))]);
        let id=format!("review-{}",hexadecimal(&WireV1::digest_wire_value(&id_preimage,&limits())?.sha256));
        let body=object([("schema_version",text("1.0")),("review_id",text(&id)),
            ("native_assessment_id",Value::Null),("reviewer_id",text(reviewer)),
            ("review_time",text(review_time(self.version))),("binding_id",text(binding_id(self.version))),
            ("receipt_digest",digest(&self.intent.receipt_digest)),
            ("applicability",text("APPLIES")),("evidence_status",text(self.evidence_status())),
            ("scenario_outcome",text("NOT_EVALUATED")),("formal_claim",text("OPEN")),
            ("deployment_correspondence",text("UNESTABLISHED")),("current_reliance",text("UNKNOWN")),
            ("disposition",text(disposition.as_str())),("reason",text(reason)),("predecessor",Value::Null)]);
        Review::try_from_wire(&wire_bytes(&body)?,&limits())
    }

    /// Pure successor construction, not a write or an authorization. The
    /// governing transaction must supply the actual retained predecessor
    /// and its exact next sequence. All receipt dimensions are recomputed
    /// from this same basis; only the human disposition can change.
    pub fn corrected_review(&self,prior:&Review,sequence:i64,reviewer:&str,
        disposition:Disposition,reason:&str)->Outcome<Review>
    {
        if !(1..=MAX_CORRECTIONS).contains(&sequence) {return Err(fault(FaultCode::Limit));}
        let prior_value=read(prior)?;
        let prior_id=as_text(field(&prior_value,"review_id")?)?;
        Id::try_from_text(prior_id)?;
        let previous_time=if sequence==1 {review_time(self.version).to_owned()}
            else {correction_time(self.version,sequence-1)};
        if !same_digest(&digest_from(field(&prior_value,"receipt_digest")?)?,&self.intent.receipt_digest)
            || as_text(field(&prior_value,"binding_id")?)?!=binding_id(self.version)
            || as_text(field(&prior_value,"evidence_status")?)?!=self.evidence_status()
            || as_text(field(&prior_value,"review_time")?)?!=previous_time
            || !matches!(field(&prior_value,"native_assessment_id")?,Value::Null)
            || as_text(field(&prior_value,"current_reliance")?)?!="UNKNOWN"
        {return Err(fault(FaultCode::Identity));}
        let initial=self.initial_review(reviewer,disposition,reason)?;
        let mut body=match read(&initial)? {Value::Object(value)=>value,_=>return Err(fault(FaultCode::Shape))};
        let prior_digest=WireV1::digest_checked_wire(prior);
        let id_preimage=object([("profile",text("syneqis-n10-review-correction/v1")),
            ("intent_id",text(self.intent_id())),("binding_id",text(binding_id(self.version))),
            ("predecessor",text(prior_id)),("predecessor_digest",digest(&prior_digest)),
            ("sequence",Value::Integer(sequence))]);
        let id=format!("review-{}",hexadecimal(&WireV1::digest_wire_value(&id_preimage,&limits())?.sha256));
        body.insert("review_id".to_owned(),text(&id));
        body.insert("predecessor".to_owned(),text(prior_id));
        body.insert("review_time".to_owned(),text(&correction_time(self.version,sequence)));
        Review::try_from_wire(&wire_bytes(&Value::Object(body))?,&limits())
    }
}
