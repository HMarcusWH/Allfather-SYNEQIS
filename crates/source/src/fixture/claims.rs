use crate::*;

impl Api2476DE45EF50 for ProducerV1 {
    fn claim_dispatch(store: &mut dyn SourceStore, admission: &Admission, dispatch: &ScopedNativeId, request_digest: &Digest) -> Outcome<SameKey<Claim>> {
        let mut tx = store.begin()?;
        let result = tx.claim(admission, dispatch, request_digest)?;
        tx.commit()?;
        Ok(result)
    }
}
