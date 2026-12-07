use super::{Error, Result};
use std::collections::BTreeMap;
use syneqis_wire::{ApiC3938B54D1E7, Id, Limits, ValidatedText, Value, WireV1};

pub(crate) type Object = BTreeMap<String, Value>;

pub(crate) fn parse(bytes: &[u8], limits: &Limits) -> Result<Value> {
    WireV1::parse_strict(bytes, limits).map_err(|_| Error::Wire)
}

pub(crate) fn canonical(value: &Value, limits: &Limits) -> Result<Vec<u8>> {
    WireV1::canonical_wire(value, limits).map_err(|_| Error::Wire)
}

pub(crate) fn object(value: &Value) -> Result<&Object> {
    match value {
        Value::Object(fields) => Ok(fields),
        _ => Err(Error::Shape),
    }
}

pub(crate) fn closed<'a>(value: &'a Value, names: &[&str]) -> Result<&'a Object> {
    let fields = object(value)?;
    if fields.len() == names.len() && names.iter().all(|name| fields.contains_key(*name)) {
        Ok(fields)
    } else {
        Err(Error::Shape)
    }
}

pub(crate) fn text(value: &Value) -> Result<&str> {
    match value {
        Value::Text(s) => Ok(s),
        _ => Err(Error::Shape),
    }
}

pub(crate) fn id(value: &Value) -> Result<&str> {
    let s = text(value)?;
    Id::try_from_text(s).map_err(|_| Error::Shape)?;
    Ok(s)
}

pub(crate) fn array(value: &Value) -> Result<&[Value]> {
    match value {
        Value::Array(values) => Ok(values),
        _ => Err(Error::Shape),
    }
}

pub(crate) fn number(value: &Value) -> Result<i64> {
    match value {
        Value::Integer(n) => Ok(*n),
        _ => Err(Error::Shape),
    }
}
