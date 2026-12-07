use crate::error::fault;
use crate::*;

impl Api94CB0AECD6CF for ProducerV1 {
    fn at(timestamp: &Timestamp) -> Outcome<Clock> {
        Ok(Clock { at: Timestamp::try_from_text(timestamp.as_str())?, tick: 0 })
    }

    fn advance_to(clock: &mut Clock, next: &Timestamp) -> Outcome<()> {
        if next.as_str() < clock.at.as_str() { return Err(fault(FaultCode::InvalidTransition)); }
        let tick = clock.tick.checked_add(1).ok_or_else(|| fault(FaultCode::OutOfRange))?;
        clock.at = Timestamp::try_from_text(next.as_str())?;
        clock.tick = tick;
        Ok(())
    }
}
