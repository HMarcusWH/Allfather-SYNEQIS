//! Local mission and proposal admission under the current operator policy.
//! Every submission evaluates the pinned agent contract under the same writer
//! lock that records its domain outcome. No operation in this module executes a proposal.
use super::eligibility::record_check;
use super::{
    evaluate_at, history_schema, required_policy, storage, CapabilityRequest, Compatibility, LocalAuthority, Schema,
    SessionSecret,
};
use syneqis_kernel::{MissionId, OperatorId, ProductScope, Timestamp, ValidatedText};
use syneqis_proposals::{
    apply, record_refusal, submission_position, submission_scope_refusal, Command, INDEXES, TABLES,
};
use syneqis_wire::Outcome;

pub use syneqis_proposals::{
    Admission, Citation, ConfigurationUse, EvidenceInput, EvidenceRestriction, MissionSpec, ProposalInput,
    ProposalProfile, RestrictionInput, MAX_EVIDENCE_BYTES,
};

pub(super) fn schema() -> Schema {
    let mut schema = history_schema(TABLES);
    schema.extend(
        INDEXES
            .iter()
            .map(|&(name, sql)| (name.to_owned(), sql.to_owned())),
    );
    schema
}

impl LocalAuthority {
    pub fn create_mission(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        mission: &MissionSpec<'_>,
    ) -> Outcome<Admission> {
        self.admit_decision(secret, scope, Command::CreateMission(*mission))
    }

    pub fn activate_mission(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        mission: &MissionId,
    ) -> Outcome<Admission> {
        self.admit_decision(secret, scope, Command::ActivateMission(mission))
    }

    pub fn attach_evidence(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        evidence: &EvidenceInput<'_>,
    ) -> Outcome<Admission> {
        self.admit_decision(secret, scope, Command::AttachEvidence(*evidence))
    }

    pub fn restrict_evidence(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        restriction: &RestrictionInput<'_>,
    ) -> Outcome<Admission> {
        self.admit_decision(secret, scope, Command::RestrictEvidence(*restriction))
    }

    pub fn submit_proposal(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        proposal: &ProposalInput<'_>,
    ) -> Outcome<Admission> {
        self.admit_decision(secret, scope, Command::SubmitProposal(*proposal))
    }

    /// Commit the scoped selection and four original pins in the submitted
    /// envelope. The action payload is unchanged for approval and execution.
    pub fn submit_configured_proposal(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        proposal: &ProposalInput<'_>,
        basis: ConfigurationUse<'_>,
    ) -> Outcome<Admission> {
        self.admit_decision(secret, scope, Command::SubmitConfigured(*proposal, basis))
    }

    fn admit_decision(
        &mut self,
        secret: &SessionSecret,
        scope: &ProductScope,
        command: Command<'_>,
    ) -> Outcome<Admission> {
        command.validate()?;
        let (permission, capability) = match &command {
            Command::CreateMission(_) => ("mission.create", None),
            Command::ActivateMission(_) => ("mission.activate", None),
            Command::AttachEvidence(_) => ("evidence.submit", None),
            Command::RestrictEvidence(_) => ("evidence.annotate", None),
            Command::SubmitProposal(input) | Command::SubmitConfigured(input, _) => {
                let request = CapabilityRequest {
                    agent: input.agent,
                    contract: input.contract,
                    version: input.version,
                    tool: input.profile.tool(),
                    operation: input.profile.operation(),
                    action_class: input.profile.action_class(),
                    output: input.profile.output(),
                    data_scope: input.profile.data_scope(),
                };
                ("proposal.submit", Some(request))
            }
        };
        self.with_evaluation(secret, scope, permission, |db, auth| {
            let actor = auth.actor.as_deref().map(OperatorId::parse).transpose()?;
            // A proposal-only operator may inspect only the agent assigned to their mission.
            if let Command::SubmitProposal(proposal) | Command::SubmitConfigured(proposal, _) = &command {
                if auth.may_request() {
                    let operator = actor.as_ref().ok_or_else(storage)?;
                    if let Some(reason) = submission_scope_refusal(db, scope, operator, proposal)? {
                        return record_refusal(
                            db,
                            scope,
                            auth.position,
                            Some(operator),
                            &command,
                            reason,
                        );
                    }
                }
            }
            // The evidence row for an M02 refusal includes the proposed tuple,
            // but the checker does not inspect the agent registry on that path.
            let refusal = match capability {
                Some(request) => match record_check(db, &auth, &request)? {
                    Some(Compatibility::MatchesProfile) => None,
                    Some(Compatibility::Refused(reason)) => Some(reason),
                    None if !auth.may_request() => Some(auth.reason.as_str()),
                    None => return Err(storage()),
                },
                None if !auth.may_request() => Some(auth.reason.as_str()),
                None => None,
            };
            if let Some(reason) = refusal {
                return record_refusal(db, scope, auth.position, actor.as_ref(), &command, reason);
            }
            if let Command::SubmitConfigured(proposal, usage) = &command {
                let operator = actor.as_ref().ok_or_else(storage)?;
                let policy = required_policy(db)?;
                let at = Timestamp::try_from_text(&auth.evaluated_at)?;
                let access = evaluate_at(db, &policy, secret, scope, "adaptation.read", &at)?;
                if !access.may_request() {
                    return record_refusal(db, scope, auth.position, Some(operator), &command, "CONFIGURATION_READ_DENIED");
                }
                let position = submission_position(db, operator, proposal, auth.position)?;
                let pins = syneqis_adaptation::Pins {
                    configuration: usage.configuration, prompt: usage.prompt,
                    provider: usage.provider, schema: usage.schema,
                };
                if let Some(reason) = syneqis_adaptation::check_use(
                    db, scope, position, usage.slot, usage.selection, pins,
                )? {
                    return record_refusal(db, scope, auth.position, Some(operator), &command, reason);
                }
            }
            apply(
                db,
                scope,
                auth.position,
                actor.as_ref().ok_or_else(storage)?,
                &command,
            )
        })
    }
}
