//! Host-owned authority provisioning and scoped session observation.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use syneqis_identity::local::arbiter_policy::PolicyHead;
use syneqis_identity::local::{LocalAuthority, SessionSecret};
use syneqis_kernel::{OperatorId, ProductScope, RawDigest, SourceSystemId, TenantId, WorkspaceId};
use syneqis_wire::{CliReply, FaultCode, Outcome, Value};

use super::adjudication_demo::{object, text};
use super::{database_sidecars, distinct_paths, fault, flag_values, hex, limits, read_input, success};

fn scope(flags: &BTreeMap<&str, &str>) -> Outcome<ProductScope> {
    Ok(ProductScope {
        source_system: SourceSystemId::parse(flags["--source-system"])?,
        tenant: TenantId::parse(flags["--tenant"])?,
        workspace: Some(WorkspaceId::parse(flags["--workspace"])?),
    })
}

fn positive(value: &str) -> Outcome<i64> {
    value.parse().ok().filter(|n| *n > 0).ok_or_else(|| fault(FaultCode::BadArguments))
}

fn open(database: &Path, can_create: bool, input: &[&Path]) -> Outcome<LocalAuthority> {
    let [wal, shm, journal] = database_sidecars(database);
    let mut paths = vec![database, &wal, &shm, &journal];
    paths.extend_from_slice(input);
    distinct_paths(&paths)?;
    match fs::symlink_metadata(database) {
        Ok(metadata) if metadata.is_file() => (),
        Ok(_) => return Err(fault(FaultCode::InvalidPath)),
        Err(error) if can_create && error.kind() == io::ErrorKind::NotFound => {
            OpenOptions::new().write(true).create_new(true).mode(0o600).open(database)
                .map_err(|error| fault(if error.kind() == io::ErrorKind::AlreadyExists {
                    FaultCode::Conflict
                } else { FaultCode::Io }))?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(fault(FaultCode::MissingPrerequisite));
        }
        Err(_) => return Err(fault(FaultCode::Io)),
    }
    LocalAuthority::open(database)
}

fn install_policy(args: &[String]) -> Outcome<CliReply> {
    let flags = flag_values(args, &["--db", "--policy", "--policy-sha256", "--expected-generation"])?;
    let database = Path::new(flags["--db"]);
    let policy = Path::new(flags["--policy"]);
    let expected = match flags["--expected-generation"] {
        "new" => None,
        generation => Some(positive(generation)?),
    };
    let pin = RawDigest::from_hex(flags["--policy-sha256"])?;
    let bytes = read_input(policy, limits().object_bytes)?;
    if RawDigest::of(&bytes) != pin {
        return Err(fault(FaultCode::Identity));
    }
    let generation = open(database, expected.is_none(), &[policy])?.install_policy(expected, &bytes, &pin)?;
    success(object([
        ("generation", Value::Integer(generation)),
        ("policy_sha256", text(&hex(pin.as_bytes()))),
    ]))
}

fn issue_session(args: &[String]) -> Outcome<CliReply> {
    let flags = flag_values(args, &["--db", "--operator", "--ttl-seconds", "--credential-out"])?;
    let database = Path::new(flags["--db"]);
    let output = Path::new(flags["--credential-out"]);
    let actor = OperatorId::parse(flags["--operator"])?;
    let ttl = flags["--ttl-seconds"].parse::<u32>().ok().filter(|v| (1..=3600).contains(v))
        .ok_or_else(|| fault(FaultCode::BadArguments))?;
    let mut authority = open(database, false, &[output])?;
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(output)
        .map_err(|error| fault(if error.kind() == io::ErrorKind::AlreadyExists {
            FaultCode::Conflict
        } else { FaultCode::Io }))?;
    let result = authority.issue_session(&actor, ttl).and_then(|session| {
        let token = hex(session.secret.as_bytes());
        if writeln!(file, "{token}").and_then(|()| file.sync_all()).is_err() {
            authority.revoke_session(&session.session_id)?;
            return Err(fault(FaultCode::Io));
        }
        success(object([
            ("session_id", text(&session.session_id)),
            ("expires_at", text(&session.expires_at)),
            ("operator", text(actor.as_str())),
        ]))
    });
    drop(file);
    if result.is_err() {
        fs::remove_file(output).map_err(|_| fault(FaultCode::Io))?;
    }
    result
}

fn revoke_session(args: &[String]) -> Outcome<CliReply> {
    let flags = flag_values(args, &["--db", "--session-id"])?;
    let id = flags["--session-id"];
    open(Path::new(flags["--db"]), false, &[])?.revoke_session(id)?;
    success(object([("session_id", text(id)), ("status", text("REVOKED"))]))
}

pub(super) fn read_session() -> Outcome<SessionSecret> {
    let mut buffer = Vec::new();
    io::stdin().take(66).read_to_end(&mut buffer).map_err(|_| fault(FaultCode::Io))?;
    let line = std::str::from_utf8(&buffer).map_err(|_| fault(FaultCode::Encoding))?;
    let raw = RawDigest::from_hex(line.strip_suffix('\n').unwrap_or(line))?;
    Ok(SessionSecret::from_bytes(*raw.as_bytes()))
}

fn check_session(args: &[String]) -> Outcome<CliReply> {
    let flags = flag_values(args, &["--db", "--source-system", "--tenant", "--workspace", "--permission"])?;
    let scope = scope(&flags)?;
    let session = read_session()?;
    let finding = open(Path::new(flags["--db"]), false, &[])?.evaluate(&session, &scope, flags["--permission"])?;
    let granted = finding.may_request();
    let mut reply = success(object([
        ("reason", Value::Text(finding.reason)),
        ("actor", finding.actor.map(Value::Text).unwrap_or(Value::Null)),
        ("generation", Value::Integer(finding.generation)),
        ("authority_position", Value::Integer(finding.position)),
        ("policy_sha256", text(&hex(finding.policy_digest.as_bytes()))),
    ]))?;
    if !granted {
        reply.exit_code = 20;
    }
    Ok(reply)
}

fn arbiter_policy(args: &[String], activate: bool) -> Outcome<CliReply> {
    let flags = if activate {
        flag_values(args, &["--db", "--source-system", "--tenant", "--workspace", "--expected-revision",
                           "--expected-sha256", "--approved-sha256"])?
    } else {
        flag_values(args, &["--db", "--source-system", "--tenant", "--workspace"])?
    };
    let scope = scope(&flags)?;
    let mut authority = open(Path::new(flags["--db"]), false, &[])?;
    let head = if activate {
        let expected = PolicyHead {
            revision: flags["--expected-revision"].parse().ok().filter(|n| *n >= 0)
                .ok_or_else(|| fault(FaultCode::BadArguments))?,
            digest: RawDigest::from_hex(flags["--expected-sha256"])?,
        };
        authority.install_arbiter_policy(&scope, expected, &RawDigest::from_hex(flags["--approved-sha256"])?)?
    } else {
        authority.arbiter_policy_head(&scope)?
    };
    success(object([("revision", Value::Integer(head.revision)), ("sha256", text(&hex(head.digest.as_bytes())))]))
}

pub(super) fn run(args: &[String]) -> Outcome<CliReply> {
    match args.split_first().map(|(command, arguments)| (command.as_str(), arguments)) {
        Some(("--help", [])) => success(object([
            ("command", text("authority-local")),
            ("operations", Value::Array([
                "install-policy", "issue-session", "revoke-session", "check-session", "arbiter-head",
                "activate-arbiter-policy",
            ].into_iter().map(text).collect())),
        ])),
        Some(("install-policy", args)) => install_policy(args),
        Some(("issue-session", args)) => issue_session(args),
        Some(("revoke-session", args)) => revoke_session(args),
        Some(("check-session", args)) => check_session(args),
        Some(("arbiter-head", args)) => arbiter_policy(args, false),
        Some(("activate-arbiter-policy", args)) => arbiter_policy(args, true),
        _ => Err(fault(FaultCode::BadArguments)),
    }
}
