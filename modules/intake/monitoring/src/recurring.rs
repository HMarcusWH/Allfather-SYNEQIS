//! Keep explicit occurrence identity stable across clock changes, retries and restarts.
use super::*;
use descriptor::millis;

struct Occurrence<'a, 'b> {
    capture: &'a Capture<'b>,
    index: u32,
    offset_ms: i64,
    due: i64,
    expiry: i64,
}

impl Occurrence<'_, '_> {
    fn envelope(&self, position: i64, now: &str) -> Outcome<Vec<u8>> {
        let mut fields = self.capture.fields(position, now)?;
        fields.remove("due_at");
        fields.remove("supersedes_request_sha256");
        let schedule = &self.capture.origin.descriptor;
        fields.extend(Fields::from([
            ("schema".into(), v("syneqis-synthetic-intake-capture/v2")),
            ("first_due_at".into(), v(&schedule.due)),
            ("first_expires_at".into(), v(&schedule.expiry)),
            ("occurrence".into(), Value::Integer(i64::from(self.index))),
            ("scheduled_offset_ms".into(), Value::Integer(self.offset_ms)),
        ]));
        encode(fields)
    }

    fn previous(
        &self,
        db: &mut SqliteSession,
        payload: &[u8],
    ) -> Outcome<Option<RecordedOccurrence>> {
        let rows = db.execute(
            "SELECT status,position,source_position,CASE WHEN length(payload)=?3 THEN payload END,
                payload_digest,envelope,digest FROM monitor_occurrences
                WHERE request_digest=?1 AND occurrence=?2",
            &[pin(self.capture.request), n(i64::from(self.index)), n(payload.len() as i64)],
        )?;
        if rows.is_empty() {
            return Ok(None);
        }
        let [SqlValue::Text(status), SqlValue::Integer(position), source_position, stored, payload_pin,
            envelope, hash] = only(&rows)?
        else {
            return Err(storage());
        };
        let original = origin::session_at(
            db, self.capture.scope, self.capture.actor, *position, "evidence.read",
        )?;
        let observed_at = millis(&original.now)?;
        if status == "EXPIRED" && observed_at >= self.expiry {
            return Ok(Some(RecordedOccurrence::Expired));
        }
        let (SqlValue::Integer(source_position), SqlValue::Blob(stored), SqlValue::Blob(payload_pin),
            SqlValue::Blob(envelope), SqlValue::Blob(hash)) =
            (source_position, stored, payload_pin, envelope, hash)
        else {
            return Err(storage());
        };
        let receipt = digest(hash)?;
        if status != "CAPTURED"
            || !(self.due..self.expiry).contains(&observed_at)
            || *source_position != self.capture.source_position
            || stored.as_slice() != payload
            || payload_pin.as_slice() != self.capture.origin.descriptor.source_digest.as_bytes()
            || self.envelope(*position, &original.now)? != *envelope
            || RawDigest::of(envelope) != receipt
        {
            return Err(storage());
        }
        Ok(Some(RecordedOccurrence::Captured(receipt)))
    }
}

enum RecordedOccurrence {
    Expired,
    Captured(RawDigest),
}

pub(super) fn tick(
    db: &mut SqliteSession,
    capture: &Capture<'_>,
    cmd: &Command<'_>,
    index: u32,
    position: i64,
    now: &str,
    payload: &[u8],
) -> Outcome<Finding> {
    let s = &capture.origin.descriptor;
    let recurrence = s.recurrence.ok_or_else(storage)?;
    let offset_ms = recurrence.offset(index).ok_or_else(storage)?;
    let occurrence = Occurrence {
        capture,
        index,
        offset_ms,
        due: millis(&s.due)? + offset_ms,
        expiry: millis(&s.expiry)? + offset_ms,
    };
    if let Some(recorded) = occurrence.previous(db, payload)? {
        return match recorded {
            RecordedOccurrence::Expired => refuse(db, position, cmd, "OCCURRENCE_EXPIRED"),
            RecordedOccurrence::Captured(pin) => {
                result(db, position, cmd, "ALREADY_CAPTURED", Some(pin))
            }
        };
    }
    let observed_at = millis(now)?;
    if observed_at >= occurrence.expiry {
        db.execute(
            "INSERT INTO monitor_occurrences(request_digest,occurrence,position,status) VALUES(?,?,?,'EXPIRED')",
            &[pin(capture.request), n(i64::from(index)), n(position)],
        )?;
        return refuse(db, position, cmd, "OCCURRENCE_EXPIRED");
    }
    if observed_at < occurrence.due {
        return refuse(db, position, cmd, "NOT_DUE");
    }
    if let Some(reason) = capture.origin.current_basis(db, capture.scope)? {
        return refuse(db, position, cmd, reason);
    }
    let envelope = occurrence.envelope(position, now)?;
    let receipt = RawDigest::of(&envelope);
    db.execute(
        "INSERT INTO monitor_occurrences(request_digest,occurrence,position,status,source_position,payload,
            payload_digest,envelope,digest) VALUES(?,?,?,'CAPTURED',?,?,?,?,?)",
        &[pin(capture.request),n(i64::from(index)),n(position),n(capture.source_position),b(payload),
          pin(&s.source_digest),b(&envelope),pin(&receipt)],
    )?;
    result(db, position, cmd, "CAPTURED", Some(receipt))
}
