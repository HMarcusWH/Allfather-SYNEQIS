//! Local fixtures for the installed authority and mission demonstrations.
use std::fs::DirBuilder;
use std::io::ErrorKind;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use syneqis_identity::local::registry::{AgentRole, AgentState, ContractProfile, ContractState};
use syneqis_identity::local::{Governed, LocalAuthority, SessionSecret};
use syneqis_kernel::{
    CapabilityContractId, ProductScope, RawDigest, Timestamp, ValidatedText, ValkyrieId,
};
use syneqis_wire::{FaultCode, Outcome};

use super::{fault, flag_values};

pub(super) const DATABASE: &str = "authority.sqlite3";

pub(super) fn open_new(
    args: &[String],
    policy: &[u8],
    pin: &str,
) -> Outcome<(LocalAuthority, PathBuf)> {
    let flags = flag_values(args, &["--out"])?;
    open_new_at(Path::new(flags["--out"]), policy, pin)
}

pub(super) fn open_new_at(
    output: &Path,
    policy: &[u8],
    pin: &str,
) -> Outcome<(LocalAuthority, PathBuf)> {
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
    let database = output.join(DATABASE);
    let mut authority = LocalAuthority::open(&database)?;
    authority.install_policy(None, policy, &RawDigest::from_hex(pin)?)?;
    Ok((authority, database))
}

pub(super) fn activate_agent(
    authority: &mut LocalAuthority,
    secret: &SessionSecret,
    scope: &ProductScope,
    agent: &ValkyrieId,
    contract: &CapabilityContractId,
    version: i64,
    profile: ContractProfile,
) -> Outcome<()> {
    let role = match profile {
        ContractProfile::ResearchNote => AgentRole::Researcher,
        ContractProfile::ReplayAssessment => AgentRole::Reviewer,
    };
    applied(authority.register_agent(secret, scope, agent, role)?)?;
    applied(authority.draft_contract(
        secret,
        scope,
        agent,
        contract,
        version,
        profile,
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
