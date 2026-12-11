//! Supported offline input schemas describe closed objects of bounded integers. A new
//! schema vocabulary requires its own checked implementation before it can be received.
use super::{document::*, Error, Result};
use std::collections::BTreeSet;
use syneqis_wire::{Limits, Value};

fn supported_schema_id(id: &str) -> bool {
    // Catalogue v1 accepts absolute HTTPS schema IDs with ASCII host labels and paths.
    let Some((host, path)) = id.strip_prefix("https://").and_then(|s| s.split_once('/')) else {
        return false;
    };
    !path.is_empty()
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._~-".contains(&b))
        && !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

pub(crate) fn check(schema: &[u8], input: &[u8], limits: &Limits) -> Result<()> {
    let schema = parse(schema, limits)?;
    let spec = closed(
        &schema,
        &[
            "$id",
            "$schema",
            "type",
            "required",
            "properties",
            "additionalProperties",
        ],
    )
    .map_err(|_| Error::UnsupportedSchema)?;
    if text(&spec["$schema"])? != "https://json-schema.org/draft/2020-12/schema"
        || !supported_schema_id(text(&spec["$id"])?)
        || text(&spec["type"])? != "object"
        || !matches!(spec["additionalProperties"], Value::Bool(false))
    {
        return Err(Error::UnsupportedSchema);
    }
    let input = parse(input, limits)?;
    let fields = object(&input)?;
    let properties = object(&spec["properties"])?;
    let mut required_names = BTreeSet::new();
    for required in array(&spec["required"])? {
        let key = text(required)?;
        if !properties.contains_key(key) || !required_names.insert(key) {
            return Err(Error::UnsupportedSchema);
        }
        if !fields.contains_key(key) {
            return Err(Error::InputSchema);
        }
    }
    if fields.keys().any(|key| !properties.contains_key(key)) {
        return Err(Error::InputSchema);
    }
    for (key, property) in properties {
        let rule = closed(property, &["type", "minimum", "maximum"])
            .map_err(|_| Error::UnsupportedSchema)?;
        let range = number(&rule["minimum"])?..=number(&rule["maximum"])?;
        if text(&rule["type"])? != "integer" || range.is_empty() {
            return Err(Error::UnsupportedSchema);
        }
        if let Some(v) = fields.get(key) {
            let n = number(v).map_err(|_| Error::InputSchema)?;
            if !range.contains(&n) {
                return Err(Error::InputSchema);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_input_schema_rejects_unknown_vocabulary_and_invalid_instances() {
        let limits = Limits {
            bundle_bytes: 65536,
            object_bytes: 8192,
            members: 32,
            depth: 16,
            string_bytes: 1024,
            path_bytes: 240,
            array_items: 128,
            object_keys: 48,
            component_bytes: 64,
        };
        let schema = r#"{"$id":"https://demo.invalid/n","$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","required":["n"],"properties":{"n":{"type":"integer","minimum":0,"maximum":2}},"additionalProperties":false}"#;
        check(schema.as_bytes(), br#"{"n":2}"#, &limits).unwrap();
        for invalid in [
            r#"{}"#,
            r#"{"n":3}"#,
            r#"{"n":"2"}"#,
            r#"{"n":1,"extra":false}"#,
        ] {
            assert_eq!(
                check(schema.as_bytes(), invalid.as_bytes(), &limits),
                Err(Error::InputSchema)
            );
        }
        for invalid in [
            schema.replace("\"maximum\":2", "\"maximum\":2,\"multipleOf\":2"),
            schema.replace("https://demo.invalid/n", "broken id"),
            schema.replace("false}", "true}"),
        ] {
            assert_eq!(
                check(invalid.as_bytes(), b"{\"n\":1}", &limits),
                Err(Error::UnsupportedSchema)
            );
        }
    }
}
