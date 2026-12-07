use std::mem::discriminant;

use crate::*;

impl Api7C6E04D78F94 for ProducerV1 {
    fn derive_reliance(history: &[VersionEvent], as_of: u64) -> Outcome<Reliance> {
        let applicable = history.iter().filter(|event| event.sequence <= as_of);
        let Some(latest) = applicable.clone().max_by_key(|event| event.sequence) else {
            return Ok(Reliance::Unknown);
        };
        if applicable.filter(|event| event.sequence == latest.sequence).any(|event| {
            !event.identity.same_identity(&latest.identity)
                || !event.basis.same_identity(&latest.basis)
                || discriminant(&event.status) != discriminant(&latest.status)
        }) {
            return Ok(Reliance::Unknown);
        }
        Ok(match latest.status {
            Reliance::CurrentScoped => Reliance::CurrentScoped,
            Reliance::Stale => Reliance::Stale,
            Reliance::Withdrawn => Reliance::Withdrawn,
            Reliance::Unknown => Reliance::Unknown,
        })
    }
}
