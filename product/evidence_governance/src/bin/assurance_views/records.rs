use super::*;

const KINDS: &[&str] = &["CONTROL", "POLICY", "ASSIGNMENT", "ACKNOWLEDGMENT", "ROLE", "GATE",
    "ARTIFACT", "ACCESS", "HANDOFF", "COLLECTION", "CONNECTOR", "NOTICE", "DELIVERY"];

pub(super) struct Row {
    pub kind: String,
    pub id: String,
    pub revision: String,
    pub author: String,
    pub previous: Option<usize>,
    pub digest: RawDigest,
    pub details: Value,
}

impl Row {
    pub(super) fn reference(&self) -> Value {
        object([
            ("kind", text(&self.kind)),
            ("id", text(&self.id)),
            ("revision", text(&self.revision)),
            ("sha256", text(&hex(self.digest))),
        ])
    }
}

pub(super) struct Catalogue {
    pub rows: Vec<Row>,
    heads: BTreeMap<(String, String), usize>,
    positions: BTreeMap<(String, String, String), usize>,
}

impl Catalogue {
    pub(super) fn parse(input: &Value) -> Outcome<Self> {
        let mut catalogue = Self { rows: Vec::new(), heads: BTreeMap::new(), positions: BTreeMap::new() };
        for raw in array(input, 128)? {
            let item = closed(raw, &["kind", "id", "revision", "author", "predecessor", "details"])?;
            let kind = enum_text(item, "kind", KINDS)?.to_owned();
            let id = local_id(string(item, "id")?)?.to_owned();
            let revision = local_id(string(item, "revision")?)?.to_owned();
            let owner = actor(string(item, "author")?)?.to_owned();
            let predecessor = get(item, "predecessor")?;
            let key = (kind.clone(), id.clone());
            let prior = catalogue.heads.get(&key).copied();
            match (predecessor, prior) {
                (Value::Null, None) => {}
                (value, Some(expected)) => {
                    let actual = catalogue.resolve(value, &kind)?;
                    if actual != expected || catalogue.rows[actual].id != id {
                        return Err(fault(FaultCode::InconsistentCut));
                    }
                }
                _ => return Err(fault(FaultCode::InconsistentCut)),
            }
            let index = catalogue.rows.len();
            if catalogue.positions.insert((kind.clone(), id.clone(), revision.clone()), index).is_some() {
                return Err(fault(FaultCode::Duplicate));
            }
            catalogue.heads.insert(key, index);
            catalogue.rows.push(Row {
                kind, id, revision, author: owner, previous: prior,
                digest: RawDigest::of(&canonical(raw)?),
                details: WireV1::parse_strict(&canonical(get(item, "details")?)?, &Limits::hard())?,
            });
        }
        Ok(catalogue)
    }

    pub(super) fn current(&self, index: usize) -> bool {
        let row = &self.rows[index];
        self.heads[&(row.kind.clone(), row.id.clone())] == index
    }

    pub(super) fn resolve(&self, reference: &Value, kind: &str) -> Outcome<usize> {
        let fields = closed(reference, &["kind", "id", "revision", "sha256"])?;
        if string(fields, "kind")? != kind {
            return Err(fault(FaultCode::Identity));
        }
        let id = local_id(string(fields, "id")?)?;
        let revision = local_id(string(fields, "revision")?)?;
        let index = *self.positions.get(&(kind.to_owned(), id.to_owned(), revision.to_owned()))
            .ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
        if self.rows[index].digest != pin(fields, "sha256")? {
            return Err(fault(FaultCode::Identity));
        }
        Ok(index)
    }

    pub(super) fn linked(&self, f: &Fields, key: &str, kind: &str, consumer: usize) -> Outcome<usize> {
        let parent = self.resolve(get(f, key)?, kind)?;
        if parent >= consumer {
            return Err(fault(FaultCode::InconsistentCut));
        }
        Ok(parent)
    }
}

struct Incident {
    sha256: RawDigest,
    state: String,
    actor: String,
    case_id: String,
    position: i64,
    recorded_at: Timestamp,
}

pub(super) struct Incidents {
    events: BTreeMap<(String, i64), Incident>,
}

impl Incidents {
    pub(super) fn parse(value: &Value, scope: &ProductScope, audience: Audience) -> Outcome<Self> {
        let mut events = BTreeMap::new();
        for row in array(value, 32)? {
            let row = closed(row, &["event_sha256", "event"])?;
            let event = get(row, "event")?;
            let bytes = canonical(event)?;
            let digest = pin(row, "event_sha256")?;
            let event = closed(event, &["schema", "scope", "audience", "case_id", "position", "predecessor", "kind",
                "state", "action", "command_id", "command_sha256", "reason", "owner", "assignee", "actor", "evaluated_at",
                "authority_position", "audience_authority_position", "policy_generation", "policy_sha256", "evidence", "details"])?;
            if RawDigest::of(&bytes) != digest
                || string(event, "schema")? != "syneqis-i01-case-event/v1"
                || string(event, "kind")? != "INCIDENT"
            {
                return Err(fault(FaultCode::Identity));
            }
            if &product_scope(get(event, "scope")?)? != scope || string(event, "audience")? != audience.as_str() {
                return Err(fault(FaultCode::Scope));
            }
            let case_id = local_id(string(event, "case_id")?)?.to_owned();
            let position = integer(event, "position")?;
            if position <= 0 {
                return Err(fault(FaultCode::Shape));
            }
            let record = Incident { sha256: digest, state: local_id(string(event, "state")?)?.to_owned(),
                actor: actor(string(event, "actor")?)?.to_owned(), case_id: case_id.clone(), position,
                recorded_at: date(event, "evaluated_at")? };
            if events.insert((case_id, position), record).is_some() {
                return Err(fault(FaultCode::Duplicate));
            }
        }
        Ok(Self { events })
    }

    pub(super) fn lineage(&self, value: &Value, cutoff: &Timestamp) -> Outcome<(Value, String)> {
        let fields = closed(value, &["case_id", "position", "event_sha256"])?;
        let case_id = local_id(string(fields, "case_id")?)?;
        let position = integer(fields, "position")?;
        let pinned = pin(fields, "event_sha256")?;
        let event = self.events.get(&(case_id.to_owned(), position))
            .ok_or_else(|| fault(FaultCode::MissingPrerequisite))?;
        if event.sha256 != pinned || event.recorded_at.as_str() >= cutoff.as_str() {
            return Err(fault(FaultCode::Identity));
        }
        Ok((object([
            ("case_id", text(&event.case_id)),
            ("position", Value::Integer(event.position)),
            ("event_sha256", text(&hex(event.sha256))),
            ("state", text(&event.state)),
            ("basis", text("PINNED_LOCAL_INCIDENT_RECEIPT")),
        ]), event.actor.clone()))
    }
}
