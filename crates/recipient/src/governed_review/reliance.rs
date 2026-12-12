//! Pure, bounded recipient reliance contract. Preparation is read-only;
//! replay consumes observations of committed history, not authority grants.
//! No operation here writes a reliance event or authorizes an effect.
use super::*;
use std::collections::{BTreeMap,BTreeSet};

/// A fixed synthetic evaluation cut, deliberately separate from real N03
/// authentication time. No production trust or current operational reliance
/// is established by evaluating this fixture.
pub const FIXTURE_RELIANCE_AT:&str="2030-01-02T09:37:00.000Z";
const FIXTURE_END:&str="2030-01-02T09:40:00.000Z";
const MAX_FACTS:usize=4096;

/// Exact reviewed evidence basis. Construction checks receipt, trust,
/// acknowledgement and review bytes; current reviewer authority and head
/// membership are NOT implied by this object. Only a separate N03
/// transaction may accept a reliance decision based on it.
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct PreparedBasis{
    audience:Audience,
    version:ReleaseVersion,
    intent_id:String,
    review_id:String,
    review_pin:[u8;32],
    expires_at:String,
    bytes:Vec<u8>,
    pin:[u8;32],
}
impl PreparedBasis{
    pub fn audience(&self)->Audience{self.audience}
    pub fn version(&self)->ReleaseVersion{self.version}
    pub fn intent_id(&self)->&str{&self.intent_id}
    pub fn review_id(&self)->&str{&self.review_id}
    pub fn review_pin(&self)->&[u8;32]{&self.review_pin}
    pub fn expires_at(&self)->&str{&self.expires_at}
    pub fn canonical_bytes(&self)->&[u8]{&self.bytes}
    pub fn pin(&self)->&[u8;32]{&self.pin}
}

/// Exact separately retained commitments supplied by the recipient owner.
pub struct RelianceInputs<'a>{
    pub receipt_pin:&'a Digest,
    pub review:&'a Review,
    pub review_pin:&'a Digest,
    pub trust:&'a HandoffTrust,
    pub trust_pin:&'a Digest,
    pub acknowledgement_pin:&'a Digest,
}
fn require_wire_pin(document:&dyn WireRead,pin:&Digest)->Outcome<()>{
    if !same_digest(&WireV1::digest_checked_wire(document),pin){
        return Err(fault(FaultCode::Identity));
    }
    Ok(())
}
fn make_basis(basis:&Basis,inputs:&RelianceInputs<'_>,ack:&Ack,expires_at:&str)->Outcome<PreparedBasis>{
    let review=read(inputs.review)?;
    let review_id=as_text(field(&review,"review_id")?)?;
    Id::try_from_text(review_id)?;
    let body=object([
        ("schema",text("syneqis-n10-reliance-basis/v1")),
        ("scope",text("SYNTHETIC_T04_ONLY")),
        ("release_lineage",text("n10-t04-release")),
        ("audience",text(basis.audience.as_str())),
        ("release_version",text(basis.version.as_str())),
        ("intent_id",text(basis.intent_id())),
        ("review_id",text(review_id)),
        ("binding_id",text(binding_id(basis.version))),
        ("key",WireV1::parse_strict(basis.key_bytes(),&limits())?),
        ("envelope_digest",digest(basis.envelope_digest())),
        ("receipt_digest",digest(inputs.receipt_pin)),
        ("review_digest",digest(inputs.review_pin)),
        ("trust_digest",digest(inputs.trust_pin)),
        ("acknowledgement_digest",digest(&WireV1::digest_checked_wire(ack))),
        ("fixture_at",text(FIXTURE_RELIANCE_AT)),
        ("expires_at",text(expires_at)),
    ]);
    let bytes=wire_bytes(&body)?;
    let pin=WireV1::digest_bytes(&bytes).sha256;
    Ok(PreparedBasis{audience:basis.audience,version:basis.version,intent_id:basis.intent_id().to_owned(),
        review_id:review_id.to_owned(),review_pin:inputs.review_pin.sha256,expires_at:expires_at.to_owned(),
        bytes,pin})
}
/// Prepare an eligible local reliance basis from the exact admitted receipt,
/// typed review, independently supplied fictional handoff and durable local
/// acknowledgement. Review authenticity/current-head membership, source
/// selection, current permission and durable decision remain separate.
/// The trusted host owns the inbox and independently retains the pins.
pub fn prepare(path:&Path,basis:&Basis,inputs:&RelianceInputs<'_>)->Outcome<PreparedBasis>{
    crate::with_n10_snapshot(path, |snapshot| prepare_at(snapshot,basis,inputs))
}
/// Reuse immutable inbox rows while checking each event's own commitments.
pub fn prepare_at(snapshot:&mut crate::InboxSnapshot,basis:&Basis,
    inputs:&RelianceInputs<'_>)->Outcome<PreparedBasis>{
    if basis.audience!=Audience::Full || !matches!(basis.intent.state,IntakeState::Received)
        || basis.evidence_status()!="VALID"{
        return Err(fault(FaultCode::MissingPrerequisite));
    }
    require_wire_pin(basis.receipt(),inputs.receipt_pin)?;
    require_wire_pin(inputs.review,inputs.review_pin)?;
    require_wire_pin(inputs.trust,inputs.trust_pin)?;
    if !same_optional(basis.intent.inputs.trust.as_ref(),Some(inputs.trust_pin)){
        return Err(fault(FaultCode::Identity));
    }
    let admitted=audience::N10Admission::new(inputs.receipt_pin,Some(inputs.trust),Some(inputs.trust_pin))?;
    if !admitted.trust_eligible(&basis.intent.inputs,basis.version)?{
        return Err(fault(FaultCode::MissingPrerequisite));
    }
    let trust=read(inputs.trust)?;
    let expiry=crate::receipt_binding::object(&trust)?.get("valid_until")
        .map(as_text).transpose()?.ok_or_else(||fault(FaultCode::MissingPrerequisite))?;
    Timestamp::try_from_text(expiry)?;
    if expiry<=FIXTURE_RELIANCE_AT{return Err(fault(FaultCode::MissingPrerequisite));}
    // The local fixture's validity ceiling is never extended by a supplied
    // longer-lived trust document.
    let expires_at=expiry.min(FIXTURE_END);
    let review=read(inputs.review)?;
    if !same_digest(&digest_from(field(&review,"receipt_digest")?)?,inputs.receipt_pin)
        || as_text(field(&review,"binding_id")?)?!=binding_id(basis.version)
        || as_text(field(&review,"evidence_status")?)?!="VALID"
        || as_text(field(&review,"applicability")?)?!="APPLIES"
        || as_text(field(&review,"current_reliance")?)?!="UNKNOWN"
        || as_text(field(&review,"formal_claim")?)?!="OPEN"
        || as_text(field(&review,"deployment_correspondence")?)?!="UNESTABLISHED"
        || !matches!(field(&review,"native_assessment_id")?,Value::Null){
        return Err(fault(FaultCode::Identity));
    }
    let review_at=as_text(field(&review,"review_time")?)?;
    Timestamp::try_from_text(review_at)?;
    if as_text(field(&review,"disposition")?)?!="SUPPORTED_SCOPED"
        || review_at<review_time(basis.version) || review_at>FIXTURE_RELIANCE_AT{
        return Err(fault(FaultCode::MissingPrerequisite));
    }
    let ns=audience::n10_for(basis.audience.as_str(),basis.version)?;
    let ack=snapshot.acknowledgement(ns,&basis.intent)?
        .ok_or_else(||fault(FaultCode::MissingPrerequisite))?;
    require_wire_pin(ack,inputs.acknowledgement_pin)?;
    let ack_value=read(ack)?;
    if as_text(field(&ack_value,"observed_time")?)?>FIXTURE_RELIANCE_AT{
        return Err(fault(FaultCode::MissingPrerequisite));
    }
    make_basis(basis,inputs,ack,expires_at)
}

/// Independently checked facts from one audience's append-only authority
/// history, ordered by actual durable authority position. These types
/// are inert observations. A caller cannot use them as a bearer grant.
/// Future persisted-event replay must reconstruct them from the ledger.
pub struct Fact{
    pub position:u64,
    pub event:Event,
}
pub enum Event{
    ReviewHead{version:ReleaseVersion,review_pin:[u8;32]},
    Supersession{prior_head:[u8;32],next_head:[u8;32],event_pin:[u8;32]},
    Activation{basis:PreparedBasis,selection_pin:Option<[u8;32]>},
    Withdrawal{activation_position:u64,basis_pin:[u8;32]},
    /// A separately authorized prohibition of positive reliance on the exact
    /// reviewed basis before its first activation. This is not an activation.
    ProtectiveWithdrawal{basis:PreparedBasis},
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum State{Unknown,CurrentScoped,Stale,Withdrawn}
impl State{
    pub fn as_str(self)->&'static str{
        match self {Self::Unknown=>"UNKNOWN",Self::CurrentScoped=>"CURRENT_SCOPED",
            Self::Stale=>"STALE",Self::Withdrawn=>"WITHDRAWN"}
    }
}
pub struct Observation{
    pub state:State,
    pub activation_position:Option<u64>,
    pub basis_pin:Option<[u8;32]>,
}
struct Activation<'a>{
    basis:&'a PreparedBasis,
    position:u64,
    withdrawn:bool,
    stale:bool,
}
fn index(version:ReleaseVersion)->usize{match version{ReleaseVersion::V1=>0,ReleaseVersion::V2=>1}}
fn bad()->Fault{fault(FaultCode::InvalidTransition)}
fn nonzero(pin:&[u8;32])->bool{pin.iter().any(|byte|*byte!=0)}

/// Fold a bounded, independently validated history prefix. No implicit
/// activation on receipt, acknowledgement, review or supersession.
/// A later head or source-version change permanently stales that
/// activation. Withdrawal targets one exact prior activation, never
/// reactivates a withdrawn basis and never changes historical records.
///
/// Authority position, not the synthetic document's event time, orders
/// changes. All fixture reliance decisions share the fixed evaluation
/// cut; queries before that cut are refused. Expiry is derived from the
/// separately bound fixture clock, not the real system clock.
pub fn derive(audience:Audience,version:ReleaseVersion,facts:&[Fact],as_of:u64,at:&Timestamp)->Outcome<Observation>{
    if at.as_str()<FIXTURE_RELIANCE_AT{return Err(bad());}
    // Historical inspection validates the requested authority-position cut;
    // later facts cannot change its order, size or semantic validity.
    // The durable reader queries only rows at or before the cut.
    let prefix:Vec<_>=facts.iter().filter(|fact|fact.position<=as_of).take(MAX_FACTS+1).collect();
    if prefix.len()>MAX_FACTS{return Err(fault(FaultCode::Limit));}
    if prefix.first().is_some_and(|fact|fact.position==0)||
        prefix.windows(2).any(|pair|pair[0].position>=pair[1].position){return Err(bad());}
    let mut heads:[Option<[u8;32]>;2]=[None,None];
    let mut seen_heads:[BTreeSet<[u8;32]>;2]=[BTreeSet::new(),BTreeSet::new()];
    let mut selection:Option<[u8;32]>=None;
    let mut activations:BTreeMap<u64,Activation<'_>>=BTreeMap::new();
    let mut seen_bases=BTreeSet::new();
    let mut latest:[Option<u64>;2]=[None,None];
    let mut protected:[Option<(u64,[u8;32])>;2]=[None,None];
    let mut protected_reviews:[BTreeSet<[u8;32]>;2]=[BTreeSet::new(),BTreeSet::new()];
    for fact in prefix{
        match &fact.event{
            Event::ReviewHead{version,review_pin}=>{
                let slot=index(*version);
                if !nonzero(review_pin)||!seen_heads[slot].insert(*review_pin){return Err(bad());}
                heads[slot]=Some(*review_pin);
                if let Some(position)=latest[slot]{
                    activations.get_mut(&position).ok_or_else(bad)?.stale=true;
                }
            },
            Event::Supersession{prior_head,next_head,event_pin}=>{
                if selection.is_some()||!nonzero(event_pin)||heads!=[Some(*prior_head),Some(*next_head)]{
                    return Err(bad());
                }
                selection=Some(*event_pin);
                if let Some(position)=latest[0]{
                    activations.get_mut(&position).ok_or_else(bad)?.stale=true;
                }
            },
            Event::Activation{basis,selection_pin}=>{
                let slot=index(basis.version);
                if audience!=Audience::Full||basis.audience!=audience||
                    basis.intent_id!=intent_id_for(audience,basis.version)?||
                    heads[slot]!=Some(basis.review_pin)||*selection_pin!=selection||
                    (slot==0)!=selection.is_none()||basis.expires_at.as_str()<=FIXTURE_RELIANCE_AT||
                    !nonzero(&basis.pin)||protected_reviews[slot].contains(&basis.review_pin)||!seen_bases.insert(basis.pin){
                    return Err(bad());
                }
                // A new activation must not silently replace a current
                // one. Only a changed reviewed basis can activate again.
                if let Some(prior)=latest[slot]{
                    let prior=activations.get(&prior).ok_or_else(bad)?;
                    if !prior.stale && !prior.withdrawn{return Err(bad());}
                    if prior.basis.review_pin==basis.review_pin{return Err(bad());}
                }
                activations.insert(fact.position,Activation{basis,position:fact.position,withdrawn:false,stale:false});
                latest[slot]=Some(fact.position);
            },
            Event::Withdrawal{activation_position,basis_pin}=>{
                let activation=activations.get_mut(activation_position).ok_or_else(bad)?;
                if activation.withdrawn||activation.basis.pin!=*basis_pin{return Err(bad());}
                activation.withdrawn=true;
            },
            Event::ProtectiveWithdrawal{basis}=>{
                let slot=index(basis.version);
                if audience!=Audience::Full||basis.audience!=audience||
                    basis.intent_id!=intent_id_for(audience,basis.version)?||heads[slot]!=Some(basis.review_pin)||
                    basis.expires_at.as_str()<=FIXTURE_RELIANCE_AT||!nonzero(&basis.pin)||
                    activations.values().any(|a|a.basis.version==basis.version&&a.basis.review_pin==basis.review_pin)||
                    !protected_reviews[slot].insert(basis.review_pin)||!seen_bases.insert(basis.pin){return Err(bad());}
                protected[slot]=Some((fact.position,basis.pin));
            }
        }
    }
    let slot=index(version);
    if let Some((position,pin))=protected[slot]{
        if latest[slot].is_none_or(|activation|activation<position){
            return Ok(Observation{state:State::Withdrawn,activation_position:None,basis_pin:Some(pin)});
        }
    }
    let Some(position)=latest[slot] else{
        return Ok(Observation{state:State::Unknown,activation_position:None,basis_pin:None});
    };
    let activation=activations.get(&position).ok_or_else(bad)?;
    let state=if activation.withdrawn{State::Withdrawn}
        else if activation.stale||at.as_str()>=activation.basis.expires_at.as_str(){State::Stale}
        else{State::CurrentScoped};
    Ok(Observation{state,activation_position:Some(activation.position),basis_pin:Some(activation.basis.pin)})
}

#[cfg(test)]
mod tests{
    use super::*;
    #[track_caller]
    fn ok<T>(value:Outcome<T>)->T{value.ok().expect("bounded reliance fixture")}
    fn basis(version:ReleaseVersion,review:u8,pin:u8)->PreparedBasis{
        PreparedBasis{audience:Audience::Full,version,intent_id:ok(intent_id_for(Audience::Full,version)),
            review_id:format!("review-{review}"),review_pin:[review;32],expires_at:FIXTURE_END.to_owned(),
            bytes:vec![],pin:[pin;32]}
    }
    fn head(position:u64,version:ReleaseVersion,review:u8)->Fact{
        Fact{position,event:Event::ReviewHead{version,review_pin:[review;32]}}
    }
    fn active(position:u64,basis:PreparedBasis,selection:Option<u8>)->Fact{
        Fact{position,event:Event::Activation{basis,selection_pin:selection.map(|x|[x;32])}}
    }
    fn supersede(position:u64,prior:u8,next:u8)->Fact{
        Fact{position,event:Event::Supersession{prior_head:[prior;32],next_head:[next;32],event_pin:[90;32]}}
    }
    fn withdraw(position:u64,target:u64,pin:u8)->Fact{
        Fact{position,event:Event::Withdrawal{activation_position:target,basis_pin:[pin;32]}}
    }
    fn at(value:&str)->Timestamp{ok(Timestamp::try_from_text(value))}
    fn state(version:ReleaseVersion,history:&[Fact],position:u64)->State{
        ok(derive(Audience::Full,version,history,position,&at(FIXTURE_RELIANCE_AT))).state
    }
    use ReleaseVersion::{V1,V2};

    #[test]
    fn receipt_review_and_supersession_do_not_activate_reliance(){
        let history=[head(1,V1,1),head(2,V2,2),supersede(3,1,2)];
        assert_eq!(state(V1,&history,3),State::Unknown);
        assert_eq!(state(V2,&history,3),State::Unknown);
        let invalid=[head(1,V2,2),active(2,basis(V2,2,12),None)];
        assert!(derive(Audience::Full,V2,&invalid,2,&at(FIXTURE_RELIANCE_AT)).is_err());
    }
    #[test]
    fn two_version_history_is_reconstructable_without_lookahead(){
        let history=[head(1,V1,1),active(3,basis(V1,1,11),None),head(4,V2,2),
            supersede(6,1,2),active(7,basis(V2,2,12),Some(90)),withdraw(10,7,12)];
        for (position,v1,v2) in [(0,State::Unknown,State::Unknown),(3,State::CurrentScoped,State::Unknown),
            (5,State::CurrentScoped,State::Unknown),(6,State::Stale,State::Unknown),
            (7,State::Stale,State::CurrentScoped),(10,State::Stale,State::Withdrawn)]{
            assert_eq!(state(V1,&history,position),v1);
            assert_eq!(state(V2,&history,position),v2);
        }
        let current=ok(derive(Audience::Full,V2,&history,7,&at(FIXTURE_RELIANCE_AT)));
        assert_eq!(current.activation_position,Some(7));
        assert_eq!(current.basis_pin,Some([12;32]));
    }
    #[test]
    fn later_review_stales_and_fresh_basis_needs_explicit_activation(){
        let history=[head(1,V1,1),active(2,basis(V1,1,11),None),head(3,V1,2),
            active(4,basis(V1,2,12),None),withdraw(5,2,11),withdraw(6,4,12)];
        assert_eq!(state(V1,&history,2),State::CurrentScoped);
        assert_eq!(state(V1,&history,3),State::Stale);
        assert_eq!(state(V1,&history,4),State::CurrentScoped);
        assert_eq!(state(V1,&history,5),State::CurrentScoped);
        assert_eq!(state(V1,&history,6),State::Withdrawn);
    }
    #[test]
    fn expired_basis_and_withdrawal_are_distinct(){
        let history=[head(1,V1,1),active(2,basis(V1,1,11),None),withdraw(3,2,11)];
        assert_eq!(ok(derive(Audience::Full,V1,&history,2,&at("2030-01-02T09:39:59.999Z"))).state,State::CurrentScoped);
        assert_eq!(ok(derive(Audience::Full,V1,&history,2,&at(FIXTURE_END))).state,State::Stale);
        assert_eq!(ok(derive(Audience::Full,V1,&history,3,&at(FIXTURE_END))).state,State::Withdrawn);
        assert!(derive(Audience::Full,V1,&history,2,&at("2030-01-02T09:36:59.999Z")).is_err());
    }
    #[test]
    fn wrong_selection_wrong_head_and_limited_positive_reliance_are_refused(){
        let cases=vec![
            vec![head(1,V1,1),active(2,basis(V1,2,11),None)],
            vec![head(1,V1,1),head(2,V2,2),supersede(3,1,2),active(4,basis(V1,1,11),Some(90))],
            vec![head(1,V1,1),head(2,V2,2),supersede(3,1,2),active(4,basis(V2,2,12),Some(91))],
            vec![head(1,V1,1),head(2,V2,2),supersede(3,2,1)],
            vec![head(1,V1,1),active(2,basis(V1,1,11),None),active(3,basis(V1,1,12),None)],
        ];
        for history in cases{
            assert!(derive(Audience::Full,V1,&history,u64::MAX,&at(FIXTURE_RELIANCE_AT)).is_err());
        }
        let history=[head(1,V1,1),active(2,basis(V1,1,11),None)];
        assert!(derive(Audience::Limited,V1,&history,2,&at(FIXTURE_RELIANCE_AT)).is_err());
    }
    #[test]
    fn withdrawn_basis_cannot_reactivate_and_wrong_withdrawals_are_refused(){
        let cases=vec![
            vec![head(1,V1,1),active(2,basis(V1,1,11),None),withdraw(3,2,12)],
            vec![head(1,V1,1),withdraw(2,1,11)],
            vec![head(1,V1,1),active(2,basis(V1,1,11),None),withdraw(3,2,11),withdraw(4,2,11)],
            vec![head(1,V1,1),active(2,basis(V1,1,11),None),withdraw(3,2,11),active(4,basis(V1,1,11),None)],
            vec![head(1,V1,1),active(2,basis(V1,1,11),None),head(3,V1,2),head(4,V1,1)],
        ];
        for history in cases{
            assert!(derive(Audience::Full,V1,&history,u64::MAX,&at(FIXTURE_RELIANCE_AT)).is_err());
        }
    }
    #[test]
    fn malformed_order_is_refused_and_future_payload_is_not_read(){
        let invalid=[head(1,V1,1),head(1,V1,2)];
        assert!(derive(Audience::Full,V1,&invalid,1,&at(FIXTURE_RELIANCE_AT)).is_err());
        let history=[head(1,V1,1),active(2,basis(V1,1,11),None),withdraw(3,2,99)];
        assert_eq!(state(V1,&history,2),State::CurrentScoped);
        assert!(derive(Audience::Full,V1,&history,3,&at(FIXTURE_RELIANCE_AT)).is_err());
    }

    #[test]
    fn future_order_and_count_do_not_change_a_valid_cut(){
        let mut history=vec![head(1,V1,1),active(2,basis(V1,1,11),None)];
        for _ in 0..MAX_FACTS+1 {history.push(head(4,V1,2));}
        assert_eq!(state(V1,&history,2),State::CurrentScoped);
        assert!(derive(Audience::Full,V1,&history,4,&at(FIXTURE_RELIANCE_AT)).is_err());
    }
    #[test]
    fn protective_withdrawal_has_no_activation_and_blocks_exact_review(){
        let protected=||Fact{position:2,event:Event::ProtectiveWithdrawal{basis:basis(V1,1,11)}};
        let history=[head(1,V1,1),protected()];
        assert_eq!(state(V1,&history,1),State::Unknown);
        let observed=ok(derive(Audience::Full,V1,&history,2,&at(FIXTURE_RELIANCE_AT)));
        assert_eq!(observed.state,State::Withdrawn);
        assert_eq!(observed.activation_position,None);
        assert_eq!(observed.basis_pin,Some([11;32]));
        let refused=[head(1,V1,1),protected(),active(3,basis(V1,1,12),None)];
        assert!(derive(Audience::Full,V1,&refused,3,&at(FIXTURE_RELIANCE_AT)).is_err());
        let next=[head(1,V1,1),protected(),head(3,V1,2),active(4,basis(V1,2,12),None)];
        assert_eq!(state(V1,&next,4),State::CurrentScoped);
    }
    #[test]
    fn activated_basis_requires_targeted_withdrawal_not_protection(){
        let history=[head(1,V1,1),active(2,basis(V1,1,11),None),
            Fact{position:3,event:Event::ProtectiveWithdrawal{basis:basis(V1,1,11)}}];
        assert!(derive(Audience::Full,V1,&history,3,&at(FIXTURE_RELIANCE_AT)).is_err());
    }

    // Private deterministic seam with the prior independently pinned
    // v1 receipt. It seeds the immutable intake row to isolate preparation;
    // acknowledgement is exercised through the real P05 write path.
    // The future installed witness must obtain all inputs from the actual
    // standalone verifier, intake and authenticated review commands.
    const RECEIPT:&[u8]=br#"{"bundle_digest":{"algorithm":"sha256","hex":"e87fa2259e5407c6a593f5e7782adb45cc4c5c4045b7007d4cde7d240e4b04a6","profile":"syneqis-wire-v1"},"checks":[{"basis":"RECOMPUTED_DISCLOSED","check_id":"DISCLOSED_INTEGRITY","checked_refs":[{"kind":"OUTCOME","native_id":"OUT-1","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"},{"kind":"CHECKPOINT","native_id":"CK-1","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"},{"kind":"REQUEST","native_id":"RQ-017","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"}],"gap":null,"status":"VALID"},{"basis":"INDEPENDENTLY_OBSERVED","check_id":"TRUST","checked_refs":[],"gap":null,"status":"VALID"},{"basis":"INDEPENDENTLY_OBSERVED","check_id":"EXPECTED_COVERAGE","checked_refs":[{"kind":"REQUEST","native_id":"RQ-017","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"},{"kind":"CHECKPOINT","native_id":"CK-1","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"},{"kind":"OUTCOME","native_id":"OUT-1","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"}],"gap":null,"status":"VALID"},{"basis":"RECOMPUTED_DISCLOSED","check_id":"REQUIRED_LINKS","checked_refs":[{"kind":"OUTCOME","native_id":"OUT-1","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"},{"kind":"CHECKPOINT","native_id":"CK-1","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"},{"kind":"REQUEST","native_id":"RQ-017","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"}],"gap":null,"status":"VALID"}],"coverage":{"expected":[{"kind":"REQUEST","native_id":"RQ-017","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"},{"kind":"CHECKPOINT","native_id":"CK-1","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"},{"kind":"OUTCOME","native_id":"OUT-1","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"}],"missing":[],"present":[{"kind":"REQUEST","native_id":"RQ-017","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"},{"kind":"CHECKPOINT","native_id":"CK-1","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"},{"kind":"OUTCOME","native_id":"OUT-1","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"}],"unexpected":[],"unresolved":[],"withheld":[]},"expected_set_digest":{"algorithm":"sha256","hex":"b842935499986d71df51880c00d35052de339ea262cda703ecfd38e610a57028","profile":"syneqis-wire-v1"},"limits":[{"affected_predicates":[],"code":"SYNTHETIC_N10_T04_ONLY","detail":"Fixed public synthetic T04 audience trace only; no native preimage, live authority, partner receipt or assessment established.","reference":null}],"observation_time":"2030-01-02T09:31:00.000Z","policy_digest":{"algorithm":"sha256","hex":"956632e16acd1e7df760b22ee73ee8c47a3bdca598d4692d4f60c4add24016b1","profile":"syneqis-wire-v1"},"receipt_id":"vr-a893a26b0246f34dc575b77c5a25356b6212ce00fb9d754e88d2c614582f8d4a","schema_version":"1.0","trust_digest":{"algorithm":"sha256","hex":"702b9171401c3ebcf66382390e2fca712ae03a61a9fab8110bf3376b34672fb6","profile":"syneqis-wire-v1"},"verifier_release":"syneqis-d0-verifier-2.4"}"#;
    const RECEIPT_PIN:&str="3e177feb212103e1d04b4ef0b43bcab03589def667ac776b30de3eb62be132c0";
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64,Ordering};
    use std::os::unix::fs::DirBuilderExt;
    use crate::{Api01143DAF75B1,SqliteSession,SqlValue};

    struct Scratch(PathBuf);
    impl Scratch{
        fn new()->Self{
            static NEXT:AtomicU64=AtomicU64::new(0);
            for _ in 0..64{
                let serial=NEXT.fetch_add(1,Ordering::Relaxed);
                let path=std::env::temp_dir().join(format!("syneqis-reliance-{}-{serial}",std::process::id()));
                match std::fs::DirBuilder::new().mode(0o700).create(&path){
                    Ok(())=>return Self(path),
                    Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>(),
                    Err(e)=>panic!("reliance scratch: {e}"),
                }
            }
            panic!("reliance scratch exhausted")
        }
    }
    impl Drop for Scratch{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
    struct Fixture{
        _scratch:Scratch,
        path:PathBuf,
        basis:Basis,
        receipt_pin:Digest,
        review:Review,
        review_pin:Digest,
        trust:HandoffTrust,
        trust_pin:Digest,
        ack:Ack,
        ack_pin:Digest,
    }
    fn sql(s:&str)->SqlValue{SqlValue::Text(s.to_owned())}
    impl Fixture{
        fn new(expiry:&str)->Self{
            let scratch=Scratch::new();
            let path=scratch.0.join("inbox.sqlite3");
            drop(ok(RecipientV1::open_n10_audience(&path,"review-full")));
            let receipt=ok(Receipt::try_from_wire(RECEIPT,&limits()));
            let original_pin=WireV1::digest_checked_wire(&receipt);
            assert_eq!(hexadecimal(&original_pin.sha256),RECEIPT_PIN);
            let mut receipt_value=match ok(read(&receipt)){Value::Object(value)=>value,_=>panic!("receipt")};
            let trust_value=object([
                ("schema_version",text("1.0")),("trust_id",text("n10-local-custodian-review-full")),
                ("producer_id",text("fixture-source")),("producer_release",text("n10-fixture")),
                ("package_digest",crate::receipt_binding::copied(receipt_value.get("bundle_digest").expect("bundle"))),
                ("expected_set_digest",crate::receipt_binding::copied(receipt_value.get("expected_set_digest").expect("expected"))),
                ("policy_digest",crate::receipt_binding::copied(receipt_value.get("policy_digest").expect("policy"))),
                ("issuer_id",text("fixture-review-custodian")),("method",text("OFFLINE_INDEPENDENT_HANDOFF")),
                ("valid_until",text(expiry)),
            ]);
            let trust=ok(HandoffTrust::try_from_wire(&ok(wire_bytes(&trust_value)),&limits()));
            let trust_pin=WireV1::digest_checked_wire(&trust);
            // Custom expiry is a new typed receipt basis for this separate
            // private fixture, never a mutation of an admitted receipt.
            receipt_value.insert("trust_digest".to_owned(),digest(&trust_pin));
            receipt_value.remove("receipt_id");
            let preimage=Value::Object(receipt_value);
            let id=hexadecimal(&ok(WireV1::digest_wire_value(&preimage,&limits())).sha256);
            let Value::Object(mut receipt_value)=preimage else{unreachable!()};
            receipt_value.insert("receipt_id".to_owned(),text(&format!("vr-{id}")));
            let receipt=ok(Receipt::try_from_wire(&ok(wire_bytes(&Value::Object(receipt_value))),&limits()));
            let receipt_pin=WireV1::digest_checked_wire(&receipt);
            if expiry==FIXTURE_END{
                assert_eq!(hexadecimal(&receipt_pin.sha256),RECEIPT_PIN);
                assert_eq!(hexadecimal(&trust_pin.sha256),"702b9171401c3ebcf66382390e2fca712ae03a61a9fab8110bf3376b34672fb6");
            }
            let ns=ok(audience::n10_for("review-full",V1));
            let subject=ok(subject(V1));
            let intent=ok(ns.id(&subject));
            let key=ok(ns.key(&subject));
            let (manifest,expected,policy,_)=ok(V1.pins("review-full"));
            {
                let mut db=ok(SqliteSession::open(&path));
                ok(db.execute("INSERT INTO intake_intents(intent_id,key_json,envelope_digest,bundle_digest,expected_digest,policy_digest,trust_digest,verifier_release,observed_at,receipt_digest,state) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    &[sql(&intent),SqlValue::Blob(key),sql(&"11".repeat(32)),sql(manifest),sql(expected),sql(policy),
                        sql(&hexadecimal(&trust_pin.sha256)),sql(VERIFIER),sql(V1.clock()),sql(&hexadecimal(&receipt_pin.sha256)),sql("RECEIVED")]));
            }
            let basis=ok(Basis::load(&path,Audience::Full,&receipt));
            let review=ok(basis.initial_review("fixture-reviewer",Disposition::SupportedScoped,"Bounded supported fixture."));
            let review_pin=WireV1::digest_checked_wire(&review);
            let ack_value=object([
                ("schema_version",text("1.0")),("ack_id",text("ack-fixture-reliance")),
                ("intake_key",text(&intent)),("bundle_digest",digest(&basis.intent.inputs.bundle)),
                ("receipt_digest",digest(&receipt_pin)),("native_record_id",text(&format!("local-synthetic-{intent}"))),
                ("state",text("ACKNOWLEDGED")),("observed_time",text("2030-01-02T09:32:00.000Z")),
            ]);
            let ack=ok(Ack::try_from_wire(&ok(wire_bytes(&ack_value)),&limits()));
            let ack_pin=WireV1::digest_checked_wire(&ack);
            Self{_scratch:scratch,path,basis,receipt_pin,review,review_pin,trust,trust_pin,ack,ack_pin}
        }
        fn inputs(&self)->RelianceInputs<'_>{
            RelianceInputs{receipt_pin:&self.receipt_pin,review:&self.review,review_pin:&self.review_pin,
                trust:&self.trust,trust_pin:&self.trust_pin,acknowledgement_pin:&self.ack_pin}
        }
        fn acknowledge(&self){
            let mut store=ok(RecipientV1::open_n10_audience(&self.path,"review-full"));
            let observed=ok(RecipientV1::record_ack(store.as_mut(),&self.basis.intent,&self.ack));
            assert_eq!(observed.canonical_wire_bytes(),self.ack.canonical_wire_bytes());
        }
        fn rows(&self)->Vec<Vec<Vec<SqlValue>>>{
            let mut db=ok(SqliteSession::open_read_only(&self.path));
            ["intake_intents","intake_events","acknowledgements","review_records","reliance_events"]
                .iter().map(|table|ok(db.execute(&format!("SELECT * FROM {table} ORDER BY 1"),&[]))).collect()
        }
    }

    #[test]
    fn one_cut_keeps_pending_and_rechecks_every_pin_on_a_cached_ack(){
        let f=Fixture::new(FIXTURE_END);
        ok(crate::with_n10_snapshot(&f.path, |snapshot| {
            assert!(matches!(prepare_at(snapshot,&f.basis,&f.inputs()),
                Err(Fault{code:FaultCode::MissingPrerequisite,..})));
            f.acknowledge();
            assert!(matches!(prepare_at(snapshot,&f.basis,&f.inputs()),
                Err(Fault{code:FaultCode::MissingPrerequisite,..})));
            Ok(())
        }));
        ok(crate::with_n10_snapshot(&f.path, |snapshot| {
            let first=prepare_at(snapshot,&f.basis,&f.inputs())?;
            let wrong=Digest{profile:DigestProfile::Wire,sha256:[0;32]};
            let changed=RelianceInputs{acknowledgement_pin:&wrong,..f.inputs()};
            assert!(matches!(prepare_at(snapshot,&f.basis,&changed),Err(Fault{code:FaultCode::Identity,..})));
            assert_eq!(first,prepare_at(snapshot,&f.basis,&f.inputs())?);
            Ok(())
        }));
    }

    #[test]
    fn exact_durable_acknowledgement_and_separate_pins_are_required(){
        let f=Fixture::new(FIXTURE_END);
        let before=f.rows();
        assert!(matches!(prepare(&f.path,&f.basis,&f.inputs()),Err(Fault{code:FaultCode::MissingPrerequisite,..})));
        assert_eq!(f.rows(),before);
        f.acknowledge();
        let before=f.rows();
        let prepared=ok(prepare(&f.path,&f.basis,&f.inputs()));
        assert_eq!(prepared.intent_id(),f.basis.intent_id());
        assert_eq!(prepared.review_pin(),&f.review_pin.sha256);
        assert_eq!(prepared.expires_at(),FIXTURE_END);
        assert_eq!(*prepared.pin(),WireV1::digest_bytes(prepared.canonical_bytes()).sha256);
        assert_eq!(prepared,ok(prepare(&f.path,&f.basis,&f.inputs())));
        let wrong=Digest{profile:DigestProfile::Wire,sha256:[0;32]};
        let raw=Digest{profile:DigestProfile::Raw,sha256:f.receipt_pin.sha256};
        for inputs in [
            RelianceInputs{receipt_pin:&wrong,..f.inputs()},
            RelianceInputs{receipt_pin:&raw,..f.inputs()},
            RelianceInputs{review_pin:&wrong,..f.inputs()},
            RelianceInputs{trust_pin:&wrong,..f.inputs()},
            RelianceInputs{acknowledgement_pin:&wrong,..f.inputs()},
        ]{
            assert!(matches!(prepare(&f.path,&f.basis,&inputs),Err(Fault{code:FaultCode::Identity,..})));
        }
        let gap=ok(f.basis.initial_review("fixture-reviewer",Disposition::Gap,"Explicit unresolved gap."));
        let gap_pin=WireV1::digest_checked_wire(&gap);
        assert!(matches!(prepare(&f.path,&f.basis,&RelianceInputs{review:&gap,review_pin:&gap_pin,..f.inputs()}),
            Err(Fault{code:FaultCode::MissingPrerequisite,..})));
        assert_eq!(f.rows(),before);
    }

    #[test]
    fn trust_valid_at_verification_can_expire_before_reliance_cut(){
        let expired=Fixture::new(FIXTURE_RELIANCE_AT);
        expired.acknowledge();
        let before=expired.rows();
        assert!(matches!(prepare(&expired.path,&expired.basis,&expired.inputs()),Err(Fault{code:FaultCode::MissingPrerequisite,..})));
        assert_eq!(expired.rows(),before);
        let short=Fixture::new("2030-01-02T09:38:00.000Z");
        short.acknowledge();
        let basis=ok(prepare(&short.path,&short.basis,&short.inputs()));
        assert_eq!(basis.expires_at(),"2030-01-02T09:38:00.000Z");
        let history=[Fact{position:1,event:Event::ReviewHead{version:V1,review_pin:*basis.review_pin()}},
            active(2,basis,None)];
        assert_eq!(ok(derive(Audience::Full,V1,&history,2,&at("2030-01-02T09:37:59.999Z"))).state,State::CurrentScoped);
        assert_eq!(ok(derive(Audience::Full,V1,&history,2,&at("2030-01-02T09:38:00.000Z"))).state,State::Stale);
    }
}
