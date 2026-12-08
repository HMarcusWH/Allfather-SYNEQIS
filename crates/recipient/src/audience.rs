//! Native P05 storage identity for the bounded N10 T04 receiving profile.
//! The immutable original six-field NativeRef remains in the key preimage.
//! Audience and release revision are not written back into source identity.
use crate::error::fault;
use crate::receipt_binding::{as_text, copied, field, hexadecimal, limits, read, wire_bytes};
use syneqis_wire::*;

const SUBJECT: &[u8] = br#"{"kind":"REQUEST","native_id":"RQ-017","source_system":"fixture-source","tenant":"tenant-a","version":"1","workspace":"lab-b"}"#;
pub(crate) const LINEAGE: &str = "n10-t04-release";
pub(crate) const VERSION: &str = "1";

#[derive(Clone, Copy)]
pub(crate) enum Namespace {
    Legacy,
    N10(&'static str),
}

pub(crate) fn n10(audience: &str) -> Outcome<Namespace> {
    match audience {
        "review-full" => Ok(Namespace::N10("review-full")),
        "review-limited" => Ok(Namespace::N10("review-limited")),
        _ => Err(fault(FaultCode::Scope)),
    }
}

impl Namespace {
    pub(crate) fn schema_version(self) -> i64 {
        match self { Self::Legacy => 1, Self::N10(_) => 2 }
    }

    pub(crate) fn key(self, subject: &NativeRef) -> Outcome<Vec<u8>> {
        match self {
            Self::Legacy => Ok(subject.canonical_wire_bytes().to_vec()),
            Self::N10(audience) => {
                if subject.canonical_wire_bytes() != SUBJECT {
                    return Err(fault(FaultCode::Scope));
                }
                wire_bytes(&Value::Object([
                    ("profile".to_owned(), Value::Text("syneqis-audience-intake/v1".to_owned())),
                    ("audience".to_owned(), Value::Text(audience.to_owned())),
                    ("release_lineage".to_owned(), Value::Text(LINEAGE.to_owned())),
                    ("release_version".to_owned(), Value::Text(VERSION.to_owned())),
                    ("subject".to_owned(), read(subject)?),
                ].into_iter().collect()))
            }
        }
    }

    pub(crate) fn decode_key(self, bytes: &[u8]) -> Outcome<NativeRef> {
        let subject = match self {
            Self::Legacy => NativeRef::try_from_wire(bytes, &limits())?,
            Self::N10(_) => {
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
            Self::N10(audience) => {
                let manifest_pin = match audience {
                    "review-full" => "e87fa2259e5407c6a593f5e7782adb45cc4c5c4045b7007d4cde7d240e4b04a6",
                    "review-limited" => "c1e1c5aa31163b826e286e1fa74621eed73d89ec8136f97bb54935bca86e83ec",
                    _ => return Err(fault(FaultCode::Scope)),
                };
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

impl crate::RecipientV1 {
    /// Only the two public synthetic release-v1 namespaces are admitted.
    /// This does not migrate or replace a legacy inbox.
    pub fn open_n10_audience(path: &std::path::Path, audience: &str)
        -> Outcome<Box<dyn crate::RecipientStore>>
    {
        crate::store::open_n10(path, n10(audience)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
