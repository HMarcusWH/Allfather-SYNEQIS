//! Identity-owned entry point for registering and ticking an approved synthetic schedule.
use super::approval::current_producer;
use super::{history_schema, storage, LocalAuthority, Schema, SessionSecret};
use syneqis_kernel::{OperatorId, ProductScope};
pub use syneqis_monitoring::{descriptor, recurring_descriptor, Command, Finding, Recurrence};
use syneqis_wire::Outcome;

pub(super) fn schema() -> Schema {
    history_schema(syneqis_monitoring::TABLES)
}

pub(super) fn recurring_schema() -> Schema {
    history_schema(syneqis_monitoring::RECURRING_TABLES)
}

impl LocalAuthority {
    /// The current permission, domain disposition and any captured observation share a transaction.
    pub fn monitor(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        cmd: Command<'_>,
    ) -> Outcome<Finding> {
        self.with_evaluation(secret, scope, cmd.permission(), |db, auth| {
            if !auth.may_request() {
                return syneqis_monitoring::refuse(db, auth.position, &cmd, &auth.reason);
            }
            let actor = OperatorId::parse(auth.actor.as_deref().ok_or_else(storage)?)?;
            syneqis_monitoring::apply(db, scope, auth.position, &actor, &cmd, |db, original| {
                current_producer(db, &auth, original)
            })
        })
    }
}
