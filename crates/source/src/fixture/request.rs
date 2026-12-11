use crate::owned_records::{from_native, hex, limits, object, text, to_native};
use crate::scope::{copy_scope, parse};
use crate::*;

pub(crate) fn native_digest(value: &Value) -> Outcome<Digest> {
    let encoded = WireV1::canonical_wire(value, &limits())?;
    B02Php::canonical_digest(&B02Php::decode_native_json(&encoded)?)
}

impl Api51176BBD0408 for ProducerV1 {
    fn bind(input: &RequestInput) -> Outcome<Request> {
        let digest = WireV1::digest_bytes(&input.raw_body);
        let binding = object([("body_sha256", text(&hex(&digest))), ("provenance", from_native(&input.native_provenance)?)]);
        Ok(Request {
            identity: NativeRef::try_from_wire(input.identity.canonical_wire_bytes(), &limits())?,
            scope: copy_scope(&input.scope)?, operation: Id::try_from_text(input.operation.as_str())?,
            grant: input.grant.as_ref().map(|value| NativeRef::try_from_wire(value.canonical_wire_bytes(), &limits())).transpose()?,
            principal: Id::try_from_text(input.principal.as_str())?, purpose: Id::try_from_text(input.purpose.as_str())?,
            configuration: Digest { profile: DigestProfile::NativeCanonical, sha256: input.configuration.sha256 },
            request_digest: B02Php::canonical_digest(&to_native(binding))?,
        })
    }

    fn digest(request: &Request) -> Outcome<Digest> {
        parse(&request.identity)?;
        Ok(Digest { profile: DigestProfile::NativeCanonical, sha256: request.request_digest.sha256 })
    }
}
