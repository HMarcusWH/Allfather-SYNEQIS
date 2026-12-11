//! Identity-owned entry point for registering and ticking an approved synthetic schedule.
use super::approval::current_producer;
use super::{history_schema, storage, LocalAuthority, Schema, SessionSecret};
use syneqis_kernel::{OperatorId, ProductScope};
pub use syneqis_monitoring::{descriptor, recurring_descriptor, CaptureBytes, Command, Finding, Recurrence};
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
        self.monitor_selected(secret, scope, cmd, false).map(|(finding, _)| finding)
    }

    /// Return the exact checked receipt and source bytes before the authorized transaction closes.
    pub fn monitor_with_capture(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        cmd: Command<'_>,
    ) -> Outcome<(Finding, Option<CaptureBytes>)> {
        self.monitor_selected(secret, scope, cmd, true)
    }

    fn monitor_selected(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        cmd: Command<'_>,
        include_bytes: bool,
    ) -> Outcome<(Finding, Option<CaptureBytes>)> {
        self.with_evaluation(secret, scope, cmd.permission(), |db, auth| {
            if !auth.may_request() {
                let finding = syneqis_monitoring::refuse(db, auth.position, &cmd, &auth.reason)?;
                return Ok((finding, None));
            }
            let actor = OperatorId::parse(auth.actor.as_deref().ok_or_else(storage)?)?;
            let finding = syneqis_monitoring::apply(db, scope, auth.position, &actor, &cmd, |db, original| {
                current_producer(db, &auth, original)
            })?;
            let bytes = if include_bytes {
                syneqis_monitoring::checked_capture(db, scope, &actor, &cmd, &finding)?
            } else {
                None
            };
            Ok((finding, bytes))
        })
    }
}
