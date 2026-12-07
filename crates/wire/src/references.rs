use crate::{ApiA93320ED7B01, ContractKind, Limits, NativeRef, NativeRefTag, Outcome, Value, WireRead, WireV1};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct NativeIdentity<'a> {
    pub(crate) source_system: &'a str,
    pub(crate) tenant: &'a str,
    pub(crate) workspace: Option<&'a str>,
    pub(crate) kind: &'a str,
    pub(crate) native_id: &'a str,
    pub(crate) version: &'a str,
}

pub(crate) fn identity(value: &Value) -> Option<NativeIdentity<'_>> {
    let Value::Object(properties) = value else { return None };
    let text = |key| match properties.get(key)? {
        Value::Text(value) => Some(value.as_str()),
        _ => None,
    };
    let workspace = match properties.get("workspace")? {
        Value::Null => None,
        Value::Text(value) => Some(value.as_str()),
        _ => return None,
    };
    Some(NativeIdentity {
        source_system: text("source_system")?,
        tenant: text("tenant")?,
        workspace,
        kind: text("kind")?,
        native_id: text("native_id")?,
        version: text("version")?,
    })
}

impl ApiA93320ED7B01 for WireV1 {
    fn parse_native_ref(bytes: &[u8], limits: &Limits) -> Outcome<NativeRef> {
        crate::validation::decode::<NativeRefTag>(ContractKind::NativeRef, bytes, limits)
    }
}

impl NativeRef {
    pub fn same_identity(&self, other: &Self) -> bool {
        // The sealed constructor canonicalizes exactly the six identity fields.
        self.canonical_wire_bytes() == other.canonical_wire_bytes()
    }
}
