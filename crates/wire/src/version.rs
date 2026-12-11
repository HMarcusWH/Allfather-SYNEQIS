use crate::error::fault;
use crate::{Api356B251B55B0, ContractKind, FaultCode, Outcome, ProfileId, WireV1};

impl Api356B251B55B0 for WireV1 {
    fn parse_profile(text: &str) -> Outcome<ProfileId> {
        match text {
            "syneqis-wire-v1" | "sha256-raw-v1" | "b02-native-v1" | "b02-chain-v1"
            | "b02-journal-v1" | "b02-journal-v2" | "b02-m10-genesis-v1" | "b02-m10-payload-v1"
            | "b02-m10-chain-v1" => Ok(ProfileId(text.to_owned())),
            _ => Err(fault(FaultCode::Unsupported)),
        }
    }

    fn accept_version(_kind: ContractKind, version: &str, profile: &ProfileId) -> Outcome<()> {
        if version == "1.0" && profile.as_str() == "syneqis-wire-v1" {
            Ok(())
        } else {
            Err(fault(FaultCode::Unsupported))
        }
    }
}
