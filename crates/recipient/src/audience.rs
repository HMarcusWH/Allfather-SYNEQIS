//! Native P05 storage identity for the bounded N10 T04 receiving profile.
//! The immutable original six-field NativeRef remains in the key preimage.
//! Audience and release revision are not written back into source identity.
use crate::error::fault;
use crate::receipt_binding::{array, as_text, copied, digest_from, field, hexadecimal, limits, object,
    read, receipt_state, ref_set, same_digest, same_optional, verify_coverage, wire_bytes};
use crate::{Api79AE0833C1C6, Intent, Prerequisites, RecipientV1};
use std::collections::BTreeSet;
use syneqis_wire::*;

pub(crate) const SUBJECT: &[u8] = br#"{"kind":"REQUEST","native_id":"RQ-017","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"}"#;
pub(crate) const LINEAGE: &str = "n10-t04-release";
pub(crate) const VERSION: &str = "1";
const SUBJECT_V2:&[u8]=br#"{"kind":"REQUEST","native_id":"RQ-017","source_system":"fixture-source","tenant":"tenant-a","version":"2","workspace":"lab-b"}"#;
const CHECKPOINT_V2:&[u8]=br#"{"kind":"CHECKPOINT","native_id":"CK-1","source_system":"fixture-source","tenant":"tenant-a","version":"2","workspace":"lab-b"}"#;
const OUTCOME_V2:&[u8]=br#"{"kind":"OUTCOME","native_id":"OUT-1","source_system":"fixture-source","tenant":"tenant-a","version":"2","workspace":"lab-b"}"#;

/// Explicit receiving profile. A native source revision is not inferred
/// from the offered receipt, a trust change, or a requester's version label.
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum ReleaseVersion { V1,V2 }
impl ReleaseVersion {
    pub fn as_str(self)->&'static str { match self {Self::V1=>VERSION,Self::V2=>"2"} }
    pub fn clock(self)->&'static str { match self {Self::V1=>CLOCK,Self::V2=>"2030-01-02T09:31:30.000Z"} }
    pub fn subject_bytes(self)->&'static [u8] {match self {Self::V1=>SUBJECT,Self::V2=>SUBJECT_V2}}
    pub(crate) fn refs(self)->[&'static [u8];3] {
        match self {Self::V1=>[SUBJECT,CHECKPOINT,OUTCOME_REF],Self::V2=>[SUBJECT_V2,CHECKPOINT_V2,OUTCOME_V2]}
    }
    pub fn pins(self,audience:&str)->Outcome<(&'static str,&'static str,&'static str,bool)> {
        n10_for(audience,self)?.pins()
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Namespace {
    Legacy,
    N10(&'static str,ReleaseVersion),
}

pub(crate) fn n10(audience: &str) -> Outcome<Namespace> {n10_for(audience,ReleaseVersion::V1)}
pub(crate) fn n10_for(audience:&str,version:ReleaseVersion)->Outcome<Namespace>{
    match audience {
        "review-full" => Ok(Namespace::N10("review-full",version)),
        "review-limited" => Ok(Namespace::N10("review-limited",version)),
        _ => Err(fault(FaultCode::Scope)),
    }
}

impl Namespace {
    pub(crate) fn version(self)->Outcome<ReleaseVersion>{
        match self {Self::N10(_,version)=>Ok(version),Self::Legacy=>Err(fault(FaultCode::Scope))}
    }
    pub(crate) fn pins(self) -> Outcome<(&'static str,&'static str,&'static str,bool)> {
        match self {
            Self::N10("review-full",ReleaseVersion::V1) => Ok((
                "e87fa2259e5407c6a593f5e7782adb45cc4c5c4045b7007d4cde7d240e4b04a6",
                "b842935499986d71df51880c00d35052de339ea262cda703ecfd38e610a57028",
                "956632e16acd1e7df760b22ee73ee8c47a3bdca598d4692d4f60c4add24016b1",true)),
            Self::N10("review-limited",ReleaseVersion::V1) => Ok((
                "c1e1c5aa31163b826e286e1fa74621eed73d89ec8136f97bb54935bca86e83ec",
                "614c2f94bcd1bc420ece674f7a00f626ab33e4808a7f1be17123f40b750c870e",
                "2665ba0032f02e7f4c4cbe3a97bd186f431c87018fe57690412f3fe68108ff50",false)),
            Self::N10("review-full",ReleaseVersion::V2)=>Ok((
                "4dc7dad002001632675413a4cdf930948bc49dfa1bba98ddfc75c3b85f22fbb8",
                "124be078ba22b3117d25e559486b0d551b6366ba774e807bc8f37b9efa067e79",
                "9c9e8844af3c71af88fe8a3b3b9bad07f6befb23afbdf448a1b35c499bc301ec",true)),
            Self::N10("review-limited",ReleaseVersion::V2)=>Ok((
                "01df1f0176267832063a3a09bd02625d56ca08c5e286e277f74c6ba5b027f5db",
                "79b04ab8385a508e4b6f4f78bab8fefcca8322fe524a5883efb9529733e07ef4",
                "ea128ff13425cd8c67f0cd2a1199a2fbe3174c7347f745bb373deeb9d8674d73",false)),
            _ => Err(fault(FaultCode::Scope)),
        }
    }

    pub(crate) fn require_review_profile(self) -> Outcome<()> {
        match self {
            Self::Legacy => Ok(()),
            Self::N10(..) => Err(fault(FaultCode::Unsupported)),
        }
    }

    pub(crate) fn validate_local_ack(self, intent: &Intent, value: &Value) -> Outcome<()> {
        if let Self::N10(..) = self {
            let local = format!("local-synthetic-{}", self.id(&intent.key)?);
            if intent.id.as_str() != self.id(&intent.key)?
                || as_text(field(value, "native_record_id")?)? != local
            {
                return Err(fault(FaultCode::Scope));
            }
        }
        Ok(())
    }

    pub(crate) fn schema_version(self) -> i64 {
        match self { Self::Legacy => 1, Self::N10(..) => 2 }
    }

    pub(crate) fn key(self, subject: &NativeRef) -> Outcome<Vec<u8>> {
        match self {
            Self::Legacy => Ok(subject.canonical_wire_bytes().to_vec()),
            Self::N10(audience,version) => {
                if subject.canonical_wire_bytes() != version.subject_bytes() {
                    return Err(fault(FaultCode::Scope));
                }
                wire_bytes(&Value::Object([
                    ("profile".to_owned(), Value::Text("syneqis-audience-intake/v1".to_owned())),
                    ("audience".to_owned(), Value::Text(audience.to_owned())),
                    ("release_lineage".to_owned(), Value::Text(LINEAGE.to_owned())),
                    ("release_version".to_owned(), Value::Text(version.as_str().to_owned())),
                    ("subject".to_owned(), read(subject)?),
                ].into_iter().collect()))
            }
        }
    }

    pub(crate) fn decode_key(self, bytes: &[u8]) -> Outcome<NativeRef> {
        let subject = match self {
            Self::Legacy => NativeRef::try_from_wire(bytes, &limits())?,
            Self::N10(..) => {
                let key = WireV1::parse_strict(bytes, &limits())?;
                NativeRef::try_from_wire(&wire_bytes(&copied(field(&key, "subject")?))?, &limits())?
            },
        };
        if self.key(&subject)?.as_slice() != bytes {
            return Err(fault(FaultCode::Identity));
        }
        Ok(subject)
    }

    pub(crate) fn id(self, subject: &NativeRef) -> Outcome<String> {
        Ok(format!("intent-{}", hexadecimal(&WireV1::digest_bytes(&self.key(subject)?).sha256)))
    }

    pub(crate) fn intake_identity(self, subject: &NativeRef, package: &FrozenPackage) -> Outcome<Id> {
        let manifest = read(package.manifest())?;
        let producer = as_text(field(&manifest, "producer_release")?)?;
        let scope = field(&manifest, "scope")?;
        match self {
            Self::Legacy => {
                // N10 has an explicit receiving identity contract. It must not
                // silently fall back to the original audience-free storage key.
                if producer == "n10-fixture" {
                    return Err(fault(FaultCode::Scope));
                }
            },
            Self::N10(audience,_) => {
                let (manifest_pin,_,_,_) = self.pins()?;
                if producer != "n10-fixture" || as_text(field(scope, "audience")?)? != audience
                    || hexadecimal(&WireV1::digest_manifest(package.manifest())?.sha256) != manifest_pin
                {
                    return Err(fault(FaultCode::Scope));
                }
            },
        }
        Id::try_from_text(&self.id(subject)?)
    }
}

pub(crate) const CLOCK: &str = "2030-01-02T09:31:00.000Z";
pub(crate) const VERIFIER: &str = "syneqis-d0-verifier-2.4";
pub(crate) const CHECKPOINT: &[u8] = br#"{"kind":"CHECKPOINT","native_id":"CK-1","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"}"#;
pub(crate) const OUTCOME_REF: &[u8] = br#"{"kind":"OUTCOME","native_id":"OUT-1","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"}"#;

/// Independently supplied receipt commitment and optional typed handoff.
/// The owner must retain the pins separately from the received package.
/// A digest alone is not evidence that the supplied handoff is eligible.
pub(crate) struct N10Admission {
    receipt_pin: Digest,
    trust: Option<HandoffTrust>,
    trust_pin: Option<Digest>,
}

impl N10Admission {
    pub(crate) fn new(receipt_pin: &Digest, trust: Option<&HandoffTrust>,
        trust_pin: Option<&Digest>) -> Outcome<Self>
    {
        if !matches!(receipt_pin.profile, DigestProfile::Wire) {
            return Err(fault(FaultCode::Identity));
        }
        let actual = trust.map(|value| WireV1::digest_checked_wire(value));
        if !same_optional(actual.as_ref(), trust_pin) {
            return Err(fault(FaultCode::Identity));
        }
        Ok(Self {
            receipt_pin: Digest { profile: DigestProfile::Wire, sha256: receipt_pin.sha256 },
            trust: trust.map(|value| HandoffTrust::try_from_wire(value.canonical_wire_bytes(), &limits())).transpose()?,
            trust_pin: actual,
        })
    }

    pub(crate) fn trust_eligible(&self, inputs: &ReceiptInputs,version:ReleaseVersion) -> Outcome<bool> {
        let Some(trust) = self.trust.as_ref() else { return Ok(false); };
        let value = read(trust)?;
        Ok(as_text(field(&value,"issuer_id")?)? == "fixture-review-custodian"
            && as_text(field(&value,"method")?)? == "OFFLINE_INDEPENDENT_HANDOFF"
            && as_text(field(&value,"producer_id")?)? == "fixture-source"
            && as_text(field(&value,"producer_release")?)? == "n10-fixture"
            && object(&value)?.get("valid_until").and_then(|value| as_text(value).ok())
                .is_some_and(|until| until > version.clock())
            && same_digest(&digest_from(field(&value,"package_digest")?)?, &inputs.bundle)
            && same_digest(&digest_from(field(&value,"expected_set_digest")?)?, &inputs.expected)
            && same_digest(&digest_from(field(&value,"policy_digest")?)?, &inputs.policy))
    }

    pub(crate) fn validate(&self, namespace: Namespace, intent: &Intent,
        package: &FrozenPackage, receipt: &Receipt, prerequisites: &Prerequisites)
        -> Outcome<()>
    {
        let (_,expected_pin,policy_pin,full) = namespace.pins()?;
        let version=namespace.version()?;
        let [subject_bytes,checkpoint,outcome]=version.refs();
        let subject = NativeRef::try_from_wire(subject_bytes,&limits())?;
        let id = namespace.intake_identity(&subject, package)?;
        let inputs = RecipientV1::bind_receipt(package, receipt, prerequisites)?;
        let receipt_digest = WireV1::digest_checked_wire(receipt);
        if !same_digest(&receipt_digest, &self.receipt_pin)
            || !same_optional(inputs.trust.as_ref(), self.trust_pin.as_ref())
            || hexadecimal(&inputs.expected.sha256) != expected_pin
            || hexadecimal(&inputs.policy.sha256) != policy_pin
            || !matches!(inputs.expected.profile, DigestProfile::Wire)
            || !matches!(inputs.policy.profile, DigestProfile::Wire)
            || inputs.verifier.as_str() != VERIFIER || inputs.at.as_str() != version.clock()
        {
            return Err(fault(FaultCode::Identity));
        }
        let value = read(receipt)?;
        verify_coverage(package,&value)?;
        let coverage = field(&value,"coverage")?;
        let expected = BTreeSet::from([subject_bytes.to_vec(),checkpoint.to_vec(),outcome.to_vec()]);
        let withheld = if full { BTreeSet::new() }
            else { BTreeSet::from([checkpoint.to_vec(),outcome.to_vec()]) };
        if ref_set(field(coverage,"expected")?)? != expected
            || ref_set(field(coverage,"withheld")?)? != withheld
            || !ref_set(field(coverage,"missing")?)?.is_empty()
            || !ref_set(field(coverage,"unresolved")?)?.is_empty()
            || !ref_set(field(coverage,"unexpected")?)?.is_empty()
        {
            return Err(fault(FaultCode::Identity));
        }
        let checks = array(field(&value,"checks")?)?;
        let [_, trust_check, coverage_check, links_check] = checks else {
            return Err(fault(FaultCode::Identity));
        };
        let trusted = self.trust_eligible(&inputs,version)?;
        let status = if full { "VALID" } else { "INCOMPLETE" };
        let trust_status = if trusted { "VALID" } else { "UNVERIFIED" };
        if as_text(field(trust_check,"status")?)? != trust_status
            || as_text(field(coverage_check,"status")?)? != status
            || as_text(field(links_check,"status")?)? != status
        {
            return Err(fault(FaultCode::Identity));
        }
        let state = receipt_state(&value)?;
        let member = package.members().iter().find(|row| row.identity().same_identity(&subject))
            .ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
        let checked = Intent { id, key: subject,
            envelope_digest: WireV1::digest_checked_wire(member.envelope()), receipt_digest, inputs, state };
        if !crate::inbox::same_intent(intent, &checked) {
            return Err(fault(FaultCode::Identity));
        }
        Ok(())
    }
}

impl crate::RecipientV1 {
    /// Only the two public synthetic release-v1 namespaces are admitted.
    /// This does not migrate or replace a legacy inbox.
    pub fn open_n10_audience(path: &std::path::Path, audience: &str)
        -> Outcome<Box<dyn crate::RecipientStore>>
    {
        Self::open_n10_audience_for(path,audience,ReleaseVersion::V1)
    }
    /// A v2 inbox uses the same immutable P05 schema with distinct keys.
    pub fn open_n10_audience_for(path:&std::path::Path,audience:&str,version:ReleaseVersion)
        ->Outcome<Box<dyn crate::RecipientStore>> {
        crate::store::open_n10(path,n10_for(audience,version)?,None)
    }

    /// The actual intake path requires the separately retained receipt pin
    /// and the exact optional handoff plus its separately retained pin.
    /// The plain audience opener is read/ack-only for N10.
    pub fn open_n10_intake(path: &std::path::Path, audience: &str,
        receipt_pin: &Digest, trust: Option<&HandoffTrust>, trust_pin: Option<&Digest>)
        -> Outcome<Box<dyn crate::RecipientStore>>
    {
        Self::open_n10_intake_for(path,audience,ReleaseVersion::V1,receipt_pin,trust,trust_pin)
    }
    pub fn open_n10_intake_for(path:&std::path::Path,audience:&str,version:ReleaseVersion,
        receipt_pin:&Digest,trust:Option<&HandoffTrust>,trust_pin:Option<&Digest>)
        ->Outcome<Box<dyn crate::RecipientStore>> {
        let admission=N10Admission::new(receipt_pin,trust,trust_pin)?;
        crate::store::open_n10(path,n10_for(audience,version)?,Some(admission))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[track_caller]
    fn ok<T>(value: Outcome<T>) -> T {
        match value {
            Ok(value) => value,
            Err(error) => {
                let reason = match error.code {
                    FaultCode::Encoding => "ENCODING",
                    FaultCode::Duplicate => "DUPLICATE",
                    FaultCode::OutOfRange => "OUT_OF_RANGE",
                    FaultCode::Limit => "LIMIT",
                    FaultCode::Unsupported => "UNSUPPORTED",
                    FaultCode::Shape => "SHAPE",
                    FaultCode::Scope => "SCOPE",
                    FaultCode::Identity => "IDENTITY",
                    FaultCode::Conflict => "CONFLICT",
                    FaultCode::InvalidTransition => "INVALID_TRANSITION",
                    FaultCode::Storage => "STORAGE",
                    FaultCode::Io => "IO",
                    FaultCode::Busy => "BUSY",
                    FaultCode::MissingPrerequisite => "MISSING_PREREQUISITE",
                    FaultCode::InvalidPath => "INVALID_PATH",
                    FaultCode::InconsistentCut => "INCONSISTENT_CUT",
                    FaultCode::BadArguments => "BAD_ARGUMENTS",
                };
                panic!("N10 boundary fixture failed: {reason}")
            }
        }
    }

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            static SERIAL: AtomicU64 = AtomicU64::new(0);
            for _ in 0..64 {
                let serial = SERIAL.fetch_add(1,Ordering::Relaxed);
                let path = std::env::temp_dir().join(format!(
                    "syneqis-recipient-boundary-{}-{serial}",std::process::id()));
                match std::fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
                    Err(e) => panic!("test scratch creation: {e}"),
                }
            }
            panic!("test scratch exhausted")
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }

    fn digest(byte: u8) -> Digest {
        Digest { profile: DigestProfile::Wire, sha256: [byte;32] }
    }

    fn intent(namespace: Namespace) -> Intent {
        let subject = ok(NativeRef::try_from_wire(SUBJECT,&limits()));
        Intent {
            id: ok(Id::try_from_text(&ok(namespace.id(&subject)))),
            key: subject,
            envelope_digest: digest(1), receipt_digest: digest(2),
            inputs: ReceiptInputs { bundle: digest(3), expected: digest(4),
                policy: digest(5), trust: Some(digest(6)),
                verifier: ok(Id::try_from_text(VERIFIER)),
                at: ok(Timestamp::try_from_text(CLOCK)) },
            state: crate::IntakeState::Received,
        }
    }

    #[test]
    fn direct_n10_transaction_cannot_append_without_validated_receipt_basis() {
        let scratch = Scratch::new();
        let db = scratch.0.join("inbox.sqlite3");
        let namespace = ok(n10("review-full"));
        let offered = intent(namespace);
        // Even a well-formed row, carrying the right namespaced identity,
        // is not a checked receipt admission. Read/ack openers cannot write it.
        for mut store in [
            ok(RecipientV1::open_n10_audience(&db,"review-full")),
            ok(RecipientV1::open_n10_intake(&db,"review-full",&offered.receipt_digest,None,None)),
        ] {
            assert!(matches!(store.require_review_profile(),
                Err(Fault { code: FaultCode::Unsupported, .. })));
            let mut tx = ok(store.begin());
            assert!(matches!(tx.append_intent(&offered),
                Err(Fault { code: FaultCode::MissingPrerequisite, .. })));
            assert!(ok(tx.find_intent(&offered.key)).is_none());
            ok(tx.commit());
        }
        let mut reopened = ok(RecipientV1::open_n10_audience(&db,"review-full"));
        let mut tx = ok(reopened.begin());
        assert!(ok(tx.find_intent(&offered.key)).is_none());
        ok(tx.rollback());
        assert!(Namespace::Legacy.require_review_profile().is_ok());
    }

    #[test]
    fn legacy_and_n10_initializers_never_reinterpret_each_others_database() {
        use crate::Api6E83CB2A0868;
        let scratch = Scratch::new();
        let legacy = scratch.0.join("legacy.sqlite3");
        let n10_db = scratch.0.join("n10.sqlite3");
        drop(ok(RecipientV1::open(&legacy)));
        assert!(matches!(RecipientV1::open_n10_audience(&legacy,"review-full"),
            Err(Fault { code: FaultCode::Storage, .. })));
        drop(ok(RecipientV1::open(&legacy)));
        drop(ok(RecipientV1::open_n10_audience(&n10_db,"review-full")));
        assert!(matches!(RecipientV1::open(&n10_db),
            Err(Fault { code: FaultCode::Storage, .. })));
        drop(ok(RecipientV1::open_n10_audience(&n10_db,"review-limited")));
    }

    #[test]
    fn n10_acknowledgement_is_local_and_namespaced_at_storage_boundary() {
        let full = ok(n10("review-full"));
        let limited = ok(n10("review-limited"));
        let offered = intent(full);
        let value = |id: String| Value::Object([
            ("native_record_id".to_owned(),Value::Text(id))
        ].into_iter().collect());
        let local = value(format!("local-synthetic-{}",offered.id.as_str()));
        assert!(full.validate_local_ack(&offered,&local).is_ok());
        assert!(matches!(limited.validate_local_ack(&offered,&local),
            Err(Fault { code: FaultCode::Scope, .. })));
        let claimed_native = value("partner-native-record".to_owned());
        assert!(matches!(full.validate_local_ack(&offered,&claimed_native),
            Err(Fault { code: FaultCode::Scope, .. })));
        assert!(Namespace::Legacy.validate_local_ack(&offered,&claimed_native).is_ok());
    }

    #[test]
    fn admission_rejects_unpaired_trust_pin_and_non_wire_receipt_pin() {
        assert!(N10Admission::new(&digest(1),None,None).is_ok());
        assert!(matches!(N10Admission::new(&digest(1),None,Some(&digest(2))),
            Err(Fault { code: FaultCode::Identity, .. })));
        let raw = Digest { profile: DigestProfile::Raw, sha256: [1;32] };
        assert!(matches!(N10Admission::new(&raw,None,None),
            Err(Fault { code: FaultCode::Identity, .. })));
    }

    #[test]
    fn original_reference_and_versioned_audience_keys_do_not_collapse() {
        let subject=NativeRef::try_from_wire(SUBJECT,&limits()).unwrap_or_else(|_|panic!("fixture"));
        let full=n10("review-full").unwrap_or_else(|_|panic!("fixture"));
        let limited=n10("review-limited").unwrap_or_else(|_|panic!("fixture"));
        let a=full.key(&subject).unwrap_or_else(|_|panic!("fixture"));
        let b=limited.key(&subject).unwrap_or_else(|_|panic!("fixture"));
        assert_ne!(a,b);
        assert!(limited.decode_key(&a).is_err());
        assert!(full.decode_key(&b).is_err());
        assert!(Namespace::Legacy.decode_key(&a).is_err());
        let original=full.decode_key(&a).unwrap_or_else(|_|panic!("fixture"));
        assert_eq!(original.canonical_wire_bytes(),SUBJECT);
        assert_eq!(Namespace::Legacy.id(&subject).unwrap_or_else(|_|panic!("fixture")),
            format!("intent-{}",hexadecimal(&WireV1::digest_checked_wire(&subject).sha256)));
    }
}

#[cfg(test)]
mod versioned_identity_tests {
    use super::*;
    #[test]
    fn fixed_audience_and_version_keys_are_distinct_and_not_interchangeable() {
        let ids=[
            ("review-full",ReleaseVersion::V1,"intent-9dfd6b68febc3783d12a92c21bc7a4c2068dcd5398c8c5a7587d1b2e4de5184e"),
            ("review-full",ReleaseVersion::V2,"intent-53ede8826f419fe30fe4c7605a225787ced2cd1bd3271c6a379cf30ed3a93855"),
            ("review-limited",ReleaseVersion::V1,"intent-5f642bb6056723a5a8adc6a774b19dae8557ab968ba3c08a3538ec901d79cf1f"),
            ("review-limited",ReleaseVersion::V2,"intent-6b81da302c6cb4ab4be46832874de8d74c12c4f642c574e411f2eb62707c90ce"),
        ];
        for (audience,version,wanted) in ids {
            let ns=n10_for(audience,version).ok().expect("fixed namespace");
            let subject=NativeRef::try_from_wire(version.subject_bytes(),&limits()).ok().expect("native reference");
            let key=ns.key(&subject).ok().expect("canonical key");
            assert_eq!(ns.id(&subject).ok().expect("intent"),wanted);
            assert_eq!(ns.decode_key(&key).ok().expect("decode").canonical_wire_bytes(),version.subject_bytes());
            for (other_audience,other_version,_) in ids {
                if audience!=other_audience||version!=other_version {
                    assert!(n10_for(other_audience,other_version).ok().unwrap().decode_key(&key).is_err());
                }
            }
            assert!(Namespace::Legacy.decode_key(&key).is_err());
            assert!(ns.require_review_profile().is_err());
        }
    }
}
