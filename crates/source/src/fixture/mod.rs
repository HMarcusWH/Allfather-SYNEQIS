pub(crate) mod admission;
pub(crate) mod attempts;
pub(crate) mod authority;
pub(crate) mod claims;
pub(crate) mod clock;
pub(crate) mod grants;
pub(crate) mod mock_transport;
pub(crate) mod model_policy;
pub(crate) mod outcomes;
pub(crate) mod prompt_binding;
pub(crate) mod request;
pub(crate) mod scenario;
pub(crate) mod spend;

use crate::*;

impl Api4A8E445E1960 for ProducerV1 {
    fn run_case(spec: &CaseSpec, stimulus: &SourceStimulus, store: &mut dyn SourceStore) -> Outcome<Snapshot> {
        scenario::run(spec, stimulus, store)
    }
}
