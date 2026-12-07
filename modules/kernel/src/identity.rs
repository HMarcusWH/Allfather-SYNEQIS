use std::fmt::Write;
use std::fs::File;
use std::io::Read;

use syneqis_wire::{
    ApiC3938B54D1E7, Fault, FaultCode, FromCheckedWire, Id, Limits, NativeRef, Outcome,
    ValidatedText, Value, WireV1,
};

fn shape_fault() -> Fault {
    Fault {
        code: FaultCode::Shape,
        locus: None,
    }
}

/// Lowercase UUIDv4 with RFC variant bits, as stored by the Loopia projection.
fn is_v4_uuid(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 36
        && bytes[14] == b'4'
        && matches!(bytes[19], b'8' | b'9' | b'a' | b'b')
        && bytes.iter().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                *byte == b'-'
            } else {
                matches!(byte, b'0'..=b'9' | b'a'..=b'f')
            }
        })
}

fn new_v4_uuid() -> std::io::Result<String> {
    // The supported Linux product host supplies the operating system's random source.
    let mut bytes = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let mut text = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        write!(text, "{byte:02x}").expect("writing to a String cannot fail");
    }
    Ok(text)
}

macro_rules! entity_ids {
    ($($name:ident),+ $(,)?) => {$(
        #[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name(String);

        impl $name {
            /// Read an existing product identifier in the CORE identifier grammar.
            pub fn parse(input: &str) -> Outcome<Self> {
                Id::try_from_text(input)?;
                Ok(Self(input.to_owned()))
            }

            /// Import an identifier from a column declared to contain Loopia UUIDv4 IDs.
            pub fn from_loopia_uuid(input: &str) -> Outcome<Self> {
                if !is_v4_uuid(input) {
                    return Err(shape_fault());
                }
                Ok(Self(input.to_owned()))
            }

            /// Create an opaque identifier on the supported Linux host.
            pub fn new_v4() -> std::io::Result<Self> {
                new_v4_uuid().map(Self)
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
    )+};
}

// Distinct types keep a tenant, operator, proposal and decision from becoming
// interchangeable simply because they happen to contain the same identifier.
entity_ids!(
    SourceSystemId,
    TenantId,
    WorkspaceId,
    OperatorId,
    ServiceIdentityId,
    ValkyrieId,
    CapabilityContractId,
    MissionId,
    EvidenceId,
    ProposalId,
    VerdictId,
    ApprovalRequestId,
    ArtifactId,
    DecisionId,
    CorrelationId,
);

/// Policy versions are identifiers and retain their exact spelling (including leading zeroes).
pub struct PolicyVersion(Id);

impl PolicyVersion {
    pub fn parse(input: &str) -> Outcome<Self> {
        Id::try_from_text(input).map(Self)
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct ProductScope {
    pub source_system: SourceSystemId,
    pub tenant: TenantId,
    pub workspace: Option<WorkspaceId>,
}

impl ProductScope {
    /// Author a native reference under this scope. CORE validates the complete
    /// record kind, opaque native identifier and revision using its wire schema.
    /// Import previously serialized references with `NativeRef::try_from_wire`.
    pub fn record_ref(
        &self,
        kind: &str,
        native_id: &str,
        version: &str,
        limits: &Limits,
    ) -> Outcome<NativeRef> {
        let workspace = self
            .workspace
            .as_ref()
            .map(|id| Value::Text(id.as_str().to_owned()))
            .unwrap_or(Value::Null);
        let fields = [
            (
                "source_system",
                Value::Text(self.source_system.as_str().to_owned()),
            ),
            ("tenant", Value::Text(self.tenant.as_str().to_owned())),
            ("workspace", workspace),
            ("kind", Value::Text(kind.to_owned())),
            ("native_id", Value::Text(native_id.to_owned())),
            ("version", Value::Text(version.to_owned())),
        ];
        let value = Value::Object(
            fields
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value))
                .collect(),
        );
        NativeRef::try_from_wire(&WireV1::canonical_wire(&value, limits)?, limits)
    }
}

/// Donor action classes, in increasing order. A valid rank only orders requests;
/// it confers no permission to perform one.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ActionClass {
    Observe,
    Analyze,
    ReleaseIntelligence,
    PrepareExternalAction,
    ExecuteConsequentialAction,
}

impl ActionClass {
    pub fn parse(text: &str) -> Outcome<Self> {
        match text {
            "OBSERVE" => Ok(Self::Observe),
            "ANALYZE" => Ok(Self::Analyze),
            "RELEASE_INTELLIGENCE" => Ok(Self::ReleaseIntelligence),
            "PREPARE_EXTERNAL_ACTION" => Ok(Self::PrepareExternalAction),
            "EXECUTE_CONSEQUENTIAL_ACTION" => Ok(Self::ExecuteConsequentialAction),
            _ => Err(shape_fault()),
        }
    }
}
