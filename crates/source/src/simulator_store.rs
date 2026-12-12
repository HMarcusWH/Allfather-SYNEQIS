use std::collections::BTreeSet;
mod versioned;
pub use versioned::{T04_ORIGINAL_CUT_PIN,T04_CORRECTED_CUT_PIN};

use crate::error::fault;
use crate::fixture::scenario::{Event, Seed};
use crate::owned_records::{digest_value, field, from_native, hex, limits, make_envelope, number, object, optional, string, text, to_native};
use crate::scope::{copy_scope, kind_name, parse, reference, same_scope};
use crate::*;

const MIGRATION: &str = include_str!("../migrations/001_fixture.sql");
const GRANT: &str = "SELECT principal,grant_state,valid_from,valid_until,attempt_cap,bound_digest FROM fixture_grants WHERE source_system=? AND tenant=? AND workspace=? AND grant_id=?";
const ROW: &str = "SELECT position,request_digest,envelope FROM fixture_rows WHERE source_system=? AND tenant=? AND workspace=? AND record_kind=? AND native_id=? AND version=?";
const DISPATCH: &str = "SELECT position,request_digest,envelope FROM fixture_rows WHERE source_system=? AND tenant=? AND workspace=? AND record_kind=? AND dispatch=?";

pub struct FixtureStore {
    sql: Box<dyn SqlSession>,
    callback: Box<dyn LocalCallback>,
    release: String,
    seed: Option<Seed>,
    // Only the connection that committed a new reservation can enter its callback.
    // A reopen cannot recreate a permit from a durable reservation.
    mock_permits: BTreeSet<(Vec<u8>, [u8; 32])>,
    pending_permit: Option<(Vec<u8>, [u8; 32])>,
}

fn sql_text(value: &str) -> SqlValue { SqlValue::Text(value.to_owned()) }

fn scoped(scope: &Scope) -> Outcome<Vec<SqlValue>> {
    Ok(vec![sql_text(scope.source_system.as_str()), sql_text(scope.tenant.as_str()),
        sql_text(scope.workspace.as_ref().ok_or_else(|| fault(FaultCode::Scope))?.as_str())])
}

// The caller holds either the snapshot read transaction or the reservation
// writer lock. Check the same cut's lengths before transferring BLOBs through
// the SQLite worker. A v1 snapshot is a single bounded wire object.
fn bounded_rows(sql: &dyn SqlSession, scope: &Scope, reservations: bool) -> Outcome<Vec<(i64, i64, Vec<u8>)>> {
    let limits = limits();
    let mut keys = scoped(scope)?;
    keys.push(SqlValue::Integer(i64::from(limits.members) + 1));
    let predicate = if reservations { "record_kind='ATTEMPT_RESERVATION'" } else { "version='1'" };
    let select = format!(
        "FROM fixture_rows WHERE source_system=? AND tenant=? AND workspace=? AND {predicate} ORDER BY position LIMIT ?"
    );
    let sizes = one(sql.statement(
        &format!("SELECT COUNT(*),COALESCE(SUM(size),0) FROM (SELECT length(envelope) AS size {select})"),
        &keys,
    )?)?;
    let Some([SqlValue::Integer(count), SqlValue::Integer(bytes)]) = sizes.as_deref() else {
        return Err(fault(FaultCode::Storage));
    };
    if *count > i64::from(limits.members) || *bytes > limits.object_bytes as i64 {
        return Err(fault(FaultCode::Limit));
    }
    let rows = sql.statement(&format!("SELECT position,units,envelope {select}"), &keys)?;
    if rows.len() as i64 != *count { return Err(fault(FaultCode::InconsistentCut)); }
    rows.into_iter().map(|mut row| {
        let Some(SqlValue::Blob(raw)) = row.pop() else { return Err(fault(FaultCode::Storage)); };
        match row.as_slice() {
            [SqlValue::Integer(position), SqlValue::Integer(units)] => Ok((*position, *units, raw)),
            _ => Err(fault(FaultCode::Storage)),
        }
    }).collect()
}

// The v1 table has no grant column. Recover the exact six-part reference
// from each immutable reservation and reconcile its committed spend. Never
// silently discard a malformed reservation or charge another grant for it.
fn spent_units(sql: &dyn SqlSession, grant: &Grant) -> Outcome<i64> {
    let mut spent = 0i64;
    let exact = ScopeEligibility { tenant_wide_kinds: Vec::new() };
    for (position, units, bytes) in bounded_rows(sql, &grant.scope, true)? {
        let row = parse(&Envelope::try_from_wire(&bytes, &limits())?)?;
        let source = WireV1::canonical_wire(field(&row, "source_ref")?, &limits())?;
        let attempt = NativeRef::try_from_wire(&source, &limits())?;
        let reservation = crate::reconciliation::reservation_row(&row, &attempt)
            .ok_or_else(|| fault(FaultCode::Conflict))?;
        ProducerV1::validate_scoped_ref(&grant.scope, &attempt, RecordKind::AttemptReservation, &exact)?;
        ProducerV1::validate_scoped_ref(&grant.scope, &reservation.grant, RecordKind::GrantDefinition, &exact)?;
        if u64::try_from(position).ok() != Some(reservation.position)
            || units != 1 || reservation.units != 1
            || string(field(&row, "position")?)? != position.to_string()
            || string(field(field(&row, "disclosed_digest")?, "hex")?)?
                != hex(&WireV1::digest_wire_value(field(&row, "payload")?, &limits())?)
        {
            return Err(fault(FaultCode::Conflict));
        }
        if grant.identity.same_identity(&reservation.grant) {
            spent = spent.checked_add(units).ok_or_else(|| fault(FaultCode::OutOfRange))?;
        }
    }
    Ok(spent)
}

fn native_fields(reference: &NativeRef) -> Outcome<(Vec<SqlValue>, String)> {
    let value = parse(reference)?;
    let str = |key| string(field(&value, key)?);
    let kind = str("kind")?.to_owned();
    Ok((vec![sql_text(str("source_system")?), sql_text(str("tenant")?), sql_text(str("workspace")?),
        sql_text(&kind), sql_text(str("native_id")?), sql_text(str("version")?)], kind))
}

fn one(rows: Vec<Vec<SqlValue>>) -> Outcome<Option<Vec<SqlValue>>> {
    let mut rows = rows.into_iter();
    let first = rows.next();
    if rows.next().is_some() { return Err(fault(FaultCode::Conflict)); }
    Ok(first)
}

fn sql_nullable(value: Option<&str>) -> SqlValue { value.map_or(SqlValue::Null, sql_text) }

fn schema_rows(sql: &dyn SqlSession) -> Outcome<BTreeSet<String>> {
    sql.statement("SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL", &[])?
        .into_iter().map(|row| match row.as_slice() {
            [SqlValue::Text(ddl)] => Ok(normalize_ddl(ddl)),
            _ => Err(fault(FaultCode::Storage)),
        }).collect()
}

fn normalize_ddl(text: &str) -> String { text.split_whitespace().collect::<Vec<_>>().join(" ") }

fn pragma_integer(sql: &dyn SqlSession, pragma: &str) -> Outcome<i64> {
    match one(sql.statement(pragma, &[])?)?.as_deref() {
        Some([SqlValue::Integer(value)]) => Ok(*value),
        _ => Err(fault(FaultCode::Storage)),
    }
}

fn admit_schema(sql: &dyn SqlSession) -> Outcome<()> {
    if pragma_integer(sql, "PRAGMA application_id")? != 0 {
        return Err(fault(FaultCode::Storage));
    }
    // The pinned migration terminates each top-level statement with a semicolon and LF.
    // Keep its DDL and version update inside the same transaction as the admission check.
    let body = MIGRATION.strip_prefix("BEGIN IMMEDIATE;\n")
        .and_then(|script| script.strip_suffix("COMMIT;\n"))
        .ok_or_else(|| fault(FaultCode::Storage))?;
    let statements = body.split_terminator(";\n");
    let expected: BTreeSet<_> = statements.clone().filter(|ddl| ddl.starts_with("CREATE "))
        .map(|ddl| normalize_ddl(&ddl.replace(" IF NOT EXISTS", ""))).collect();
    let mut schema = schema_rows(sql)?;
    match pragma_integer(sql, "PRAGMA user_version")? {
        0 => {
            if !schema.is_empty() { return Err(fault(FaultCode::Storage)); }
            for statement in statements {
                sql.statement(statement, &[])?;
            }
            if pragma_integer(sql, "PRAGMA user_version")? != 1 { return Err(fault(FaultCode::Storage)); }
            schema = schema_rows(sql)?;
        }
        1 => (),
        _ => return Err(fault(FaultCode::Unsupported)),
    }
    if schema != expected { return Err(fault(FaultCode::Storage)); }
    Ok(())
}

impl FixtureStore {
    pub fn open(sql: Box<dyn SqlSession>, callback: Box<dyn LocalCallback>, release: &str) -> Outcome<Self> {
        Id::try_from_text(release)?;
        // Reserve the writer for competing initializers. Ordinary compatible reopens need only a read transaction.
        let begin = if pragma_integer(sql.as_ref(), "PRAGMA user_version")? == 0 { "BEGIN IMMEDIATE" } else { "BEGIN" };
        sql.statement(begin, &[])?;
        let result = admit_schema(sql.as_ref()).and_then(|()| sql.statement("COMMIT", &[]));
        if let Err(error) = result {
            let _ = sql.statement("ROLLBACK", &[]);
            return Err(error);
        }
        Ok(Self { sql, callback, release: release.to_owned(), seed: None, mock_permits: BTreeSet::new(), pending_permit: None })
    }

    fn seed(&self) -> Outcome<&Seed> { self.seed.as_ref().ok_or_else(|| fault(FaultCode::MissingPrerequisite)) }

    fn grant_row(&self, scope: &Scope, id: &str) -> Outcome<Option<Vec<SqlValue>>> {
        let mut keys = scoped(scope)?;
        keys.push(sql_text(id));
        one(self.sql.statement(GRANT, &keys)?)
    }

    fn verified_grant(&self, seed: &Seed) -> Outcome<i64> {
        if !same_scope(&seed.scope, &seed.request.scope) { return Err(fault(FaultCode::Scope)); }
        let state = self.grant_row(&seed.request.scope, &seed.grant_id)?.ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
        let [SqlValue::Text(principal), SqlValue::Text(status), SqlValue::Text(from), SqlValue::Text(until), SqlValue::Integer(cap), SqlValue::Text(bound)] = state.as_slice() else {
            return Err(fault(FaultCode::Storage));
        };
        if status != "ADMITTED" || principal != seed.request.principal.as_str()
            || from != seed.valid_from.as_str() || until != seed.valid_until.as_str()
            || bound != &hex(&seed.bound_request_digest)
            || seed.at.as_str() < from.as_str() || seed.at.as_str() >= until.as_str()
            || bound != &hex(&seed.request.request_digest) || u64::try_from(*cap).ok() != Some(seed.attempt_cap)
        {
            return Err(fault(FaultCode::InvalidTransition));
        }
        Ok(*cap)
    }

    fn dispatch_row(&self, scope: &Scope, kind: &str, dispatch: &str) -> Outcome<Option<Vec<SqlValue>>> {
        let mut keys = scoped(scope)?;
        keys.extend([sql_text(kind), sql_text(dispatch)]);
        one(self.sql.statement(DISPATCH, &keys)?)
    }

    fn next_position(&self) -> Outcome<i64> {
        let result = one(self.sql.statement("SELECT COALESCE(MAX(position),0) FROM fixture_rows", &[])?)?;
        match result.as_deref() {
            Some([SqlValue::Integer(last)]) if *last >= 0 => last.checked_add(1).ok_or_else(|| fault(FaultCode::OutOfRange)),
            _ => Err(fault(FaultCode::Storage)),
        }
    }

    fn match_seed_dispatch(dispatch: &ScopedNativeId, seed: &Seed) -> bool {
        dispatch.source_system.as_str() == seed.request.scope.source_system.as_str()
            && dispatch.tenant.as_str() == seed.request.scope.tenant.as_str()
            && dispatch.workspace.as_ref().map(Id::as_str) == seed.request.scope.workspace.as_ref().map(Id::as_str)
            && dispatch.native_id.as_str() == "D-1"
    }
}

impl SourceStore for FixtureStore {
    fn prepare_fixture(&mut self, stimulus: &SourceStimulus) -> Outcome<()> {
        let seed = Seed::load(stimulus)?;
        let cap = i64::try_from(seed.attempt_cap).map_err(|_| fault(FaultCode::OutOfRange))?;
        let mut values = scoped(&seed.scope)?;
        let expected = [sql_text(&seed.binding_principal), sql_text("ADMITTED"), sql_text(seed.valid_from.as_str()),
            sql_text(seed.valid_until.as_str()), SqlValue::Integer(cap), sql_text(&hex(&seed.bound_request_digest))];
        values.push(sql_text(&seed.grant_id));
        values.extend(expected);
        self.sql.statement("INSERT INTO fixture_grants VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING", &values)?;
        let existing = self.grant_row(&seed.scope, &seed.grant_id)?.ok_or_else(|| fault(FaultCode::Storage))?;
        // Fixture setup owns the original binding. A later revocation belongs
        // to the persisted lifecycle and must be observed when admitting work.
        let [principal, SqlValue::Text(state), rest @ ..] = existing.as_slice() else {
            return Err(fault(FaultCode::Storage));
        };
        if !matches!(state.as_str(), "ADMITTED" | "REVOKED") || !equal_sql(principal, &values[4])
            || rest.len() != 4 || !rest.iter().zip(&values[6..]).all(|(stored, wanted)| equal_sql(stored, wanted))
        {
            return Err(fault(FaultCode::Conflict));
        }
        self.seed = Some(seed);
        Ok(())
    }

    fn begin(&mut self) -> Outcome<Box<dyn SourceTx + '_>> {
        self.sql.statement("BEGIN IMMEDIATE", &[])?;
        Ok(Box::new(Transaction { store: self, active: true }))
    }

    fn open_reader(&self, scope: Scope) -> Outcome<Box<dyn Reader + '_>> {
        scoped(&scope)?;
        Ok(Box::new(FixtureReader { store: self, scope }))
    }

    fn inspect(&self, key: &NativeRef) -> Outcome<Option<NativeRow>> {
        let (keys, kind) = native_fields(key)?;
        let data = parse(key)?;
        if kind == "GRANT_DEFINITION" {
            if string(field(&data, "version")?)? != "1" { return Ok(None); }
            let mut query = keys;
            query.remove(5);
            query.remove(3);
            let Some(state) = one(self.sql.statement(GRANT, &query)?)? else { return Ok(None) };
            let [SqlValue::Text(principal), SqlValue::Text(status), SqlValue::Text(from), SqlValue::Text(until), SqlValue::Integer(cap), SqlValue::Text(bound)] = state.as_slice() else {
                return Err(fault(FaultCode::Storage));
            };
            return Ok(Some(NativeRow { identity: NativeRef::try_from_wire(key.canonical_wire_bytes(), &limits())?,
                kind: RecordKind::GrantDefinition, sequence: 0, observed_at: Timestamp::try_from_text(from)?,
                fields: to_native(object([("principal", text(principal)), ("grant_state", text(status)), ("valid_from", text(from)),
                    ("valid_until", text(until)), ("attempt_cap", Value::Integer(*cap)), ("bound_digest", text(bound))])),
            }));
        }
        one(self.sql.statement(ROW, &keys)?)?.map(|stored| unpack(&stored, &data, &kind)).transpose()
    }

    fn invoke_local_mock(&mut self, dispatch: &ScopedNativeId, attempt: &NativeRef, request: &Digest) -> Outcome<()> {
        let seed = self.seed()?;
        if !Self::match_seed_dispatch(dispatch, seed) || !matches!(request.profile, DigestProfile::NativeCanonical)
            || request.sha256 != seed.request.request_digest.sha256
            || !attempt.same_identity(&reference(&seed.request.scope, RecordKind::AttemptReservation, "AT-1")?)
        {
            return Err(fault(FaultCode::Identity));
        }
        self.verified_grant(seed)?;
        let claim = self.dispatch_row(&seed.request.scope, "DISPATCH_CLAIM", "D-1")?;
        let reserve = self.dispatch_row(&seed.request.scope, "ATTEMPT_RESERVATION", "D-1")?;
        let observed = self.dispatch_row(&seed.request.scope, "MOCK_OBSERVATION", "D-1")?;
        if claim.is_none() || reserve.is_none() || observed.is_some() { return Err(fault(FaultCode::InvalidTransition)); }
        let permit = (attempt.canonical_wire_bytes().to_vec(), request.sha256);
        if !self.mock_permits.remove(&permit) { return Err(fault(FaultCode::InvalidTransition)); }
        self.callback.entered(dispatch, attempt, request)
    }
}

fn equal_sql(left: &SqlValue, right: &SqlValue) -> bool {
    match (left, right) {
        (SqlValue::Text(left), SqlValue::Text(right)) => left == right,
        (SqlValue::Integer(left), SqlValue::Integer(right)) => left == right,
        (SqlValue::Null, SqlValue::Null) => true,
        (SqlValue::Blob(left), SqlValue::Blob(right)) => left == right,
        _ => false,
    }
}

fn decode_kind(kind: &str) -> Outcome<RecordKind> {
    match kind {
        "REQUEST" => Ok(RecordKind::Request), "CHECKPOINT" => Ok(RecordKind::Checkpoint),
        "DISPATCH_CLAIM" => Ok(RecordKind::DispatchClaim), "ATTEMPT_RESERVATION" => Ok(RecordKind::AttemptReservation),
        "MOCK_OBSERVATION" => Ok(RecordKind::MockObservation), "OUTCOME" => Ok(RecordKind::Outcome),
        _ => Err(fault(FaultCode::Unsupported)),
    }
}

fn unpack(stored: &[SqlValue], expected: &Value, kind: &str) -> Outcome<NativeRow> {
    let [SqlValue::Integer(position), SqlValue::Text(request_digest), SqlValue::Blob(bytes)] = stored else {
        return Err(fault(FaultCode::Storage));
    };
    let envelope = Envelope::try_from_wire(bytes, &limits())?;
    let value = parse(&envelope)?;
    let source_ref = field(&value, "source_ref")?;
    let encoded = WireV1::canonical_wire(source_ref, &limits())?;
    if encoded != WireV1::canonical_wire(expected, &limits())? { return Err(fault(FaultCode::Identity)); }
    Ok(NativeRow { identity: NativeRef::try_from_wire(&encoded, &limits())?, kind: decode_kind(kind)?,
        sequence: u64::try_from(*position).map_err(|_| fault(FaultCode::Storage))?,
        observed_at: Timestamp::try_from_text(string(field(&value, "event_time")?)?)?,
        fields: to_native(object([("request_digest", text(request_digest)), ("envelope", value)])),
    })
}

struct Transaction<'a> { store: &'a mut FixtureStore, active: bool }

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if self.active { let _ = self.store.sql.statement("ROLLBACK", &[]); }
        self.store.pending_permit = None;
    }
}

impl SourceTx for Transaction<'_> {
    fn append(&mut self, row: &NativeRow) -> Outcome<()> {
        let (key, kind) = native_fields(&row.identity)?;
        // Historical fixture transactions cannot create or reinterpret
        // a corrected source version through the ordinary append route.
        if key.get(5)!=Some(&sql_text("1")) { return Err(fault(FaultCode::Unsupported)); }
        if kind != kind_name(&row.kind) { return Err(fault(FaultCode::Identity)); }
        let seed = self.store.seed()?;
        ProducerV1::validate_scoped_ref(&seed.request.scope, &row.identity, decode_kind(&kind)?, &ScopeEligibility { tenant_wide_kinds: Vec::new() })?;
        let data = from_native(&row.fields)?;
        let request_digest = string(field(&data, "request_digest")?)?;
        if request_digest != hex(&seed.request.request_digest) { return Err(fault(FaultCode::Conflict)); }
        if matches!(row.kind, RecordKind::Checkpoint | RecordKind::Outcome) {
            if let Some(prior) = self.store.inspect(&row.identity)? {
                let position = i64::try_from(prior.sequence).map_err(|_| fault(FaultCode::OutOfRange))?;
                let incoming = make_envelope(row, position, &self.store.release, &data)?;
                let stored = crate::owned_records::project(&prior, None)?;
                return if incoming.canonical_wire_bytes() == stored.canonical_wire_bytes() {
                    Ok(())
                } else { Err(fault(FaultCode::Conflict)) };
            }
        }
        // Repeat the final authority check under the same writer transaction
        // as a new acceptance. Historical outcomes already returned above.
        if matches!(row.kind, RecordKind::Outcome) {
            let status = string(field(field(&data, "payload")?, "outcome_status")?)?;
            if optional(field(&data, "outcome")?)? != Some(status) {
                return Err(fault(FaultCode::Conflict));
            }
            if status == "ACCEPTED" { self.store.verified_grant(seed)?; }
        }
        let position = self.store.next_position()?;
        if row.sequence != 0 && u64::try_from(position).ok() != Some(row.sequence) { return Err(fault(FaultCode::Conflict)); }
        let envelope = make_envelope(row, position, &self.store.release, &data)?;
        let mut values = vec![SqlValue::Integer(position)];
        values.extend(key);
        values.extend([
            sql_nullable(optional(field(&data, "parent")?)?), sql_nullable(optional(field(&data, "dispatch")?)?),
            sql_text(request_digest), SqlValue::Integer(number(field(&data, "units")?)?), sql_text(string(field(&data, "stage")?)?),
            sql_nullable(optional(field(&data, "outcome")?)?), sql_nullable(optional(field(&data, "reason")?)?),
            SqlValue::Blob(envelope.canonical_wire_bytes().to_vec()),
        ]);
        self.store.sql.statement("INSERT INTO fixture_rows VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", &values)?;
        Ok(())
    }

    fn claim(&mut self, admission: &Admission, dispatch: &ScopedNativeId, request: &Digest) -> Outcome<SameKey<Claim>> {
        let seed = self.store.seed()?;
        if !matches!(admission.decision, Decision::Allow) || !FixtureStore::match_seed_dispatch(dispatch, seed)
            || !admission.request.same_identity(&seed.request.identity) || admission.binding.sha256 != request.sha256
            || seed.request.request_digest.sha256 != request.sha256
            || !matches!(admission.binding.profile, DigestProfile::NativeCanonical)
            || !matches!(request.profile, DigestProfile::NativeCanonical)
        {
            return Ok(SameKey::Conflict);
        }
        let checkpoint = reference(&seed.request.scope, RecordKind::Checkpoint, "CK-1")?;
        let stored = self.store.inspect(&checkpoint)?.ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
        let data = from_native(&stored.fields)?;
        let payload = field(field(&data, "envelope")?, "payload")?;
        if !admission.observation.same_identity(&checkpoint) || admission.checkpoint.as_str() != "CK-1"
            || string(field(&data, "request_digest")?)? != hex(request)
            || string(field(payload, "decision")?)? != "ALLOW"
            || string(field(payload, "checkpoint_id")?)? != admission.checkpoint.as_str()
            || WireV1::canonical_wire(field(payload, "request_ref")?, &limits())? != admission.request.canonical_wire_bytes()
        {
            return Ok(SameKey::Conflict);
        }
        self.store.verified_grant(seed)?;
        let claim_ref = reference(&seed.request.scope, RecordKind::DispatchClaim, "CL-1")?;
        if let Some(record) = self.store.dispatch_row(&seed.request.scope, "DISPATCH_CLAIM", "D-1")? {
            let Some(SqlValue::Text(existing_digest)) = record.get(1) else { return Err(fault(FaultCode::Storage)) };
            if existing_digest != &hex(request) { return Ok(SameKey::Conflict); }
            let row = unpack(&record, &parse(&claim_ref)?, "DISPATCH_CLAIM")?;
            return Ok(SameKey::Existing(claim(seed, row.identity, row.sequence)?));
        }
        let position = self.store.next_position()?;
        let row = seed.row(Event { kind: RecordKind::DispatchClaim, id: "CL-1", parent: Some(("RQ-017", &seed.request.identity)),
            dispatch: Some("D-1"), units: 0, stage: "CLAIM", outcome: None, reason: None,
            payload: object([("dispatch_ref", text("D-1")), ("request_digest", digest_value(request, "b02-native-v1")),
                ("claim_ref", parse(&claim_ref)?), ("commit_position", Value::Integer(position))]),
        })?;
        let created = claim(seed, claim_ref, position as u64)?;
        self.append(&row)?;
        Ok(SameKey::Created(created))
    }

    fn reserve_if_current(&mut self, grant: &Grant, claim: &Claim, attempt: &NativeRef, at: &Clock) -> Outcome<SameKey<Reservation>> {
        let seed = self.store.seed()?;
        if !same_scope(&grant.scope, &seed.scope) || !FixtureStore::match_seed_dispatch(&claim.dispatch, seed)
            || claim.digest.sha256 != seed.request.request_digest.sha256 || !claim.request.same_identity(&seed.request.identity)
            || !grant.identity.same_identity(&reference(&seed.scope, RecordKind::GrantDefinition, &seed.grant_id)?)
            || !attempt.same_identity(&reference(&seed.request.scope, RecordKind::AttemptReservation, "AT-1")?)
            || at.at.as_str() != seed.at.as_str() || grant.attempt_cap != seed.attempt_cap
            || !claim.identity.same_identity(&reference(&seed.scope, RecordKind::DispatchClaim, "CL-1")?)
            || !matches!(claim.digest.profile, DigestProfile::NativeCanonical)
            || !matches!(grant.definition.profile, DigestProfile::NativeCanonical)
            || grant.definition.sha256 != seed.bound_request_digest.sha256
            || !matches!(grant.configuration.profile, DigestProfile::NativeCanonical)
            || grant.configuration.sha256 != seed.request.configuration.sha256
            || grant.principal.as_str() != seed.binding_principal
            || grant.purpose.as_str() != seed.request.purpose.as_str()
            || grant.valid_from.as_str() != seed.valid_from.as_str()
            || grant.valid_until.as_str() != seed.valid_until.as_str()
        {
            return Ok(SameKey::Conflict);
        }
        let cap = self.store.verified_grant(seed)?;
        let stored_claim = self.store.inspect(&claim.identity)?.ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
        if stored_claim.sequence != claim.position || !matches!(stored_claim.kind, RecordKind::DispatchClaim)
            || string(field(&from_native(&stored_claim.fields)?, "request_digest")?)? != hex(&claim.digest)
        {
            return Ok(SameKey::Conflict);
        }
        if let Some(record) = self.store.dispatch_row(&seed.request.scope, "ATTEMPT_RESERVATION", "D-1")? {
            let Some(SqlValue::Text(existing_digest)) = record.get(1) else { return Err(fault(FaultCode::Storage)) };
            if existing_digest != &hex(&claim.digest) { return Ok(SameKey::Conflict); }
            let row = unpack(&record, &parse(attempt)?, "ATTEMPT_RESERVATION")?;
            let fields = from_native(&row.fields)?;
            let previous = crate::reconciliation::reservation_row(field(&fields, "envelope")?, &row.identity)
                .ok_or_else(|| fault(FaultCode::Conflict))?;
            if !previous.grant.same_identity(&grant.identity) || previous.position != row.sequence
                || previous.units != 1 || !FixtureStore::match_seed_dispatch(&previous.dispatch, seed)
            {
                return Ok(SameKey::Conflict);
            }
            return Ok(SameKey::Existing(previous));
        }
        if spent_units(self.store.sql.as_ref(), grant)? >= cap {
            return Err(fault(FaultCode::InvalidTransition));
        }
        let position = self.store.next_position()?;
        let row = seed.row(Event { kind: RecordKind::AttemptReservation, id: "AT-1", parent: Some(("CL-1", &claim.identity)),
            dispatch: Some("D-1"), units: 1, stage: "RESERVE", outcome: None, reason: None,
            payload: object([("attempt_ref", parse(attempt)?), ("grant_ref", parse(&grant.identity)?),
                ("dispatch_ref", text("D-1")), ("spent_units", Value::Integer(1)), ("commit_position", Value::Integer(position))]),
        })?;
        let created = reservation(seed, grant, NativeRef::try_from_wire(attempt.canonical_wire_bytes(), &limits())?, position as u64)?;
        self.append(&row)?;
        self.store.pending_permit = Some((attempt.canonical_wire_bytes().to_vec(), claim.digest.sha256));
        Ok(SameKey::Created(created))
    }

    fn commit(mut self: Box<Self>) -> Outcome<()> {
        self.store.sql.statement("COMMIT", &[])?;
        if let Some(permit) = self.store.pending_permit.take() {
            self.store.mock_permits.insert(permit);
        }
        self.active = false;
        Ok(())
    }

    fn rollback(mut self: Box<Self>) -> Outcome<()> {
        self.store.sql.statement("ROLLBACK", &[])?;
        self.active = false;
        Ok(())
    }
}

fn dispatch(seed: &Seed) -> Outcome<ScopedNativeId> {
    let scope = copy_scope(&seed.request.scope)?;
    Ok(ScopedNativeId { source_system: scope.source_system, tenant: scope.tenant, workspace: scope.workspace, native_id: Id::try_from_text("D-1")? })
}

fn claim(seed: &Seed, identity: NativeRef, position: u64) -> Outcome<Claim> {
    Ok(Claim { identity, dispatch: dispatch(seed)?, request: reference(&seed.request.scope, RecordKind::Request, "RQ-017")?,
        digest: Digest { profile: DigestProfile::NativeCanonical, sha256: seed.request.request_digest.sha256 }, position })
}

fn reservation(seed: &Seed, grant: &Grant, attempt: NativeRef, position: u64) -> Outcome<Reservation> {
    Ok(Reservation { attempt, grant: NativeRef::try_from_wire(grant.identity.canonical_wire_bytes(), &limits())?,
        dispatch: dispatch(seed)?, position, units: 1 })
}

struct FixtureReader<'a> { store: &'a FixtureStore, scope: Scope }

impl Reader for FixtureReader<'_> {
    fn freeze(&mut self) -> Outcome<Snapshot> {
        self.store.sql.statement("BEGIN", &[])?;
        let rows = bounded_rows(self.store.sql.as_ref(), &self.scope, false);
        self.store.sql.statement(if rows.is_ok() { "COMMIT" } else { "ROLLBACK" }, &[])?;
        let ordered = rows?.into_iter().map(|(position, _, bytes)| (position, bytes)).collect();
        crate::snapshot::build(&self.scope, &self.store.release, ordered)
    }
}

impl ApiE3AAFE3D39F2 for ProducerV1 {
    fn begin(store: &mut dyn SourceStore) -> Outcome<Box<dyn SourceTx + '_>> { store.begin() }
    fn append(tx: &mut dyn SourceTx, row: &NativeRow) -> Outcome<()> { tx.append(row) }
    fn commit(tx: Box<dyn SourceTx + '_>) -> Outcome<()> { tx.commit() }
    fn rollback(tx: Box<dyn SourceTx + '_>) -> Outcome<()> { tx.rollback() }
    fn inspect(store: &dyn SourceStore, key: &NativeRef) -> Outcome<Option<NativeRow>> { store.inspect(key) }
}
