use crate::*;

impl Api4F1806A870FA for ProducerV1 {
    fn reserve_attempt(store: &mut dyn SourceStore, grant: &Grant, claim: &Claim, attempt: &NativeRef, clock: &Clock) -> Outcome<SameKey<Reservation>> {
        let mut tx = store.begin()?;
        let result = tx.reserve_if_current(grant, claim, attempt, clock)?;
        tx.commit()?;
        Ok(result)
    }
}
