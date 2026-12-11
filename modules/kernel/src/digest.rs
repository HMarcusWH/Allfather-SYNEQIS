use syneqis_wire::{
    Api43BE90E95A9E, ApiC3938B54D1E7, ApiFBD8261435E0, B01Ts, B02Php, Fault, FaultCode, Limits,
    NativeValue, Outcome, WireRead, WireV1,
};

/// SHA-256 over the supplied bytes without decoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RawDigest([u8; 32]);

impl RawDigest {
    /// Parse an externally supplied lowercase raw SHA-256 pin.
    pub fn from_hex(hex: &str) -> Outcome<Self> {
        parse_sha256(hex).map(Self)
    }

    pub fn of(bytes: &[u8]) -> Self {
        Self(WireV1::digest_bytes(bytes).sha256)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// SHA-256 over the canonical bytes of a strict wire value or checked wire document.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WireDigest([u8; 32]);

impl WireDigest {
    pub fn of(document: &dyn WireRead) -> Self {
        Self(WireV1::digest_checked_wire(document).sha256)
    }

    pub fn from_json(bytes: &[u8], limits: &Limits) -> Outcome<Self> {
        let value = WireV1::parse_strict(bytes, limits)?;
        Ok(Self(WireV1::digest_wire_value(&value, limits)?.sha256))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeReceiver {
    B01TypeScript,
    B02Php,
}

/// The native SHA-256 family includes both the original receiver and the operation.
/// This metadata belongs to product records. Existing wire profile tags retain their spelling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeProfile {
    Canonical(NativeReceiver),
    Chain(NativeReceiver),
}

#[derive(Clone, Copy, Debug)]
pub struct NativeDigest {
    profile: NativeProfile,
    sha256: [u8; 32],
}

impl NativeDigest {
    pub fn profile(&self) -> NativeProfile {
        self.profile
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.sha256
    }

    /// Read the exact lowercase hex encoding emitted by the native stores.
    pub fn from_hex(profile: NativeProfile, hex: &str) -> Outcome<Self> {
        let sha256 = parse_sha256(hex)?;
        Ok(Self { profile, sha256 })
    }

    /// Comparing across receivers or between canonical and chained records is undefined.
    pub fn matches(&self, other: &Self) -> Outcome<bool> {
        if self.profile != other.profile {
            return Err(profile_fault());
        }
        Ok(self.sha256 == other.sha256)
    }
}

fn parse_sha256(hex: &str) -> Outcome<[u8; 32]> {
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(Fault {
            code: FaultCode::Shape,
            locus: None,
        });
    }
    let mut sha256 = [0u8; 32];
    for (index, byte) in sha256.iter_mut().enumerate() {
        let at = index * 2;
        *byte = u8::from_str_radix(&hex[at..at + 2], 16).expect("checked ASCII hex pair");
    }
    Ok(sha256)
}

fn profile_fault() -> Fault {
    Fault {
        code: FaultCode::Unsupported,
        locus: None,
    }
}

impl NativeReceiver {
    fn decode(self, bytes: &[u8]) -> Outcome<NativeValue> {
        match self {
            Self::B01TypeScript => B01Ts::decode_native_json(bytes),
            Self::B02Php => B02Php::decode_native_json(bytes),
        }
    }

    pub fn canonical_bytes(self, json: &[u8]) -> Outcome<Vec<u8>> {
        let value = self.decode(json)?;
        match self {
            Self::B01TypeScript => B01Ts::canonicalize(&value),
            Self::B02Php => B02Php::canonicalize(&value),
        }
    }

    pub fn canonical_digest(self, json: &[u8]) -> Outcome<NativeDigest> {
        let value = self.decode(json)?;
        let digest = match self {
            Self::B01TypeScript => B01Ts::canonical_digest(&value)?,
            Self::B02Php => B02Php::canonical_digest(&value)?,
        };
        Ok(NativeDigest {
            profile: NativeProfile::Canonical(self),
            sha256: digest.sha256,
        })
    }

    /// Replay the exact predecessor text in an existing donor record. This includes
    /// the empty string at genesis and any other opaque predecessor accepted by CORE.
    pub fn replay_chain(self, predecessor: &str, json: &[u8]) -> Outcome<NativeDigest> {
        let value = self.decode(json)?;
        let digest = match self {
            Self::B01TypeScript => B01Ts::chain_digest(predecessor, &value)?,
            Self::B02Php => B02Php::chain_digest(predecessor, &value)?,
        };
        Ok(NativeDigest {
            profile: NativeProfile::Chain(self),
            sha256: digest.sha256,
        })
    }

    /// Append to a typed product chain; absence of a predecessor starts a chain.
    pub fn chain(self, previous: Option<&NativeDigest>, json: &[u8]) -> Outcome<NativeDigest> {
        let mut predecessor = String::new();
        if let Some(previous) = previous {
            if previous.profile != NativeProfile::Chain(self) {
                return Err(profile_fault());
            }
            use std::fmt::Write;
            for byte in previous.sha256 {
                write!(predecessor, "{byte:02x}").expect("writing to String cannot fail");
            }
        }
        self.replay_chain(&predecessor, json)
    }
}
