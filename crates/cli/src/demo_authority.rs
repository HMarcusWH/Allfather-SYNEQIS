//! Local fixtures for the installed authority and mission demonstrations.
use std::fs::DirBuilder;
use std::io::ErrorKind;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

use syneqis_identity::local::registry::{AgentRole, AgentState, ContractProfile, ContractState};
use syneqis_identity::local::{Governed, LocalAuthority, SessionSecret};
use syneqis_kernel::{
    CapabilityContractId, ProductScope, RawDigest, Timestamp, ValidatedText, ValkyrieId,
};
use syneqis_wire::{FaultCode, Outcome};

use super::{fault, flag_values};

pub(super) const DATABASE: &str = "authority.sqlite3";

pub(super) fn open_new(args: &[String], policy: &[u8], pin: &str) -> Outcome<LocalAuthority> {
    let flags = flag_values(args, &["--out"])?;
    let output = Path::new(flags["--out"]);
    // A single mkdir operation claims a fresh owner-private directory.
    DirBuilder::new()
        .mode(0o700)
        .create(output)
        .map_err(|error| {
            fault(if error.kind() == ErrorKind::AlreadyExists {
                FaultCode::Conflict
            } else {
                FaultCode::Io
            })
        })?;
    let mut authority = LocalAuthority::open(&output.join(DATABASE))?;
    authority.install_policy(None, policy, &RawDigest::from_hex(pin)?)?;
    Ok(authority)
}

pub(super) fn activate_research_agent(
    authority: &mut LocalAuthority,
    secret: &SessionSecret,
    scope: &ProductScope,
    agent: &ValkyrieId,
    contract: &CapabilityContractId,
    version: i64,
) -> Outcome<()> {
    applied(authority.register_agent(secret, scope, agent, AgentRole::Researcher)?)?;
    applied(authority.draft_contract(
        secret,
        scope,
        agent,
        contract,
        version,
        ContractProfile::ResearchNote,
        &Timestamp::try_from_text("2000-01-01T00:00:00.000Z")?,
        None,
    )?)?;
    applied(authority.transition_contract(
        secret,
        scope,
        agent,
        contract,
        ContractState::Draft,
        ContractState::Active,
    )?)?;
    applied(authority.transition_agent(
        secret,
        scope,
        agent,
        AgentState::Draft,
        AgentState::Active,
    )?)?;
    Ok(())
}

pub(super) fn applied(outcome: Governed<()>) -> Outcome<()> {
    match outcome {
        Governed::Completed(()) => Ok(()),
        Governed::Denied(_) => Err(fault(FaultCode::Identity)),
    }
}
