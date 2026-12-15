//! Green / Yellow / Red trust engine.
//!
//! Pure and total: no I/O, no clock, no ambient state. Fail-closed by
//! construction — anything that is not provably healthy degrades the level.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrustLevel {
    Green,
    Yellow,
    Red,
}

impl TrustLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Green => "green",
            Self::Yellow => "yellow",
            Self::Red => "red",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "green" => Some(Self::Green),
            "yellow" => Some(Self::Yellow),
            "red" => Some(Self::Red),
            _ => None,
        }
    }

    /// Privileged operations require a fully healthy identity.
    pub fn allows_privileged(&self) -> bool {
        matches!(self, Self::Green)
    }

    /// VPN grants require a fully healthy identity.
    pub fn allows_vpn(&self) -> bool {
        matches!(self, Self::Green)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustInputs {
    pub mfa_enrolled: bool,
    pub device_approved: bool,
    pub device_revoked: bool,
    pub user_suspended: bool,
    pub session_revoked: bool,
    pub session_expired: bool,
}

/// Policy (exact):
/// - any hard failure -> `Red`
/// - missing MFA or unapproved device -> `Yellow`
/// - otherwise -> `Green`
pub fn evaluate(inputs: &TrustInputs) -> TrustLevel {
    if inputs.session_revoked
        || inputs.session_expired
        || inputs.user_suspended
        || inputs.device_revoked
    {
        return TrustLevel::Red;
    }
    if !inputs.mfa_enrolled || !inputs.device_approved {
        return TrustLevel::Yellow;
    }
    TrustLevel::Green
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy() -> TrustInputs {
        TrustInputs {
            mfa_enrolled: true,
            device_approved: true,
            device_revoked: false,
            user_suspended: false,
            session_revoked: false,
            session_expired: false,
        }
    }

    #[test]
    fn green_when_everything_is_healthy() {
        assert_eq!(evaluate(&healthy()), TrustLevel::Green);
    }

    #[test]
    fn each_hard_failure_is_red() {
        let triggers: [fn(&mut TrustInputs); 4] = [
            |i| i.session_revoked = true,
            |i| i.session_expired = true,
            |i| i.user_suspended = true,
            |i| i.device_revoked = true,
        ];
        for trigger in triggers {
            let mut inputs = healthy();
            trigger(&mut inputs);
            assert_eq!(evaluate(&inputs), TrustLevel::Red);
        }
    }

    #[test]
    fn red_wins_over_yellow() {
        let mut inputs = healthy();
        inputs.mfa_enrolled = false;
        inputs.session_revoked = true;
        assert_eq!(evaluate(&inputs), TrustLevel::Red);
    }

    #[test]
    fn missing_mfa_is_yellow() {
        let mut inputs = healthy();
        inputs.mfa_enrolled = false;
        assert_eq!(evaluate(&inputs), TrustLevel::Yellow);
    }

    #[test]
    fn unapproved_device_is_yellow() {
        let mut inputs = healthy();
        inputs.device_approved = false;
        assert_eq!(evaluate(&inputs), TrustLevel::Yellow);
    }

    #[test]
    fn only_green_allows_privileged_and_vpn() {
        assert!(TrustLevel::Green.allows_privileged());
        assert!(TrustLevel::Green.allows_vpn());
        assert!(!TrustLevel::Yellow.allows_privileged());
        assert!(!TrustLevel::Yellow.allows_vpn());
        assert!(!TrustLevel::Red.allows_privileged());
        assert!(!TrustLevel::Red.allows_vpn());
    }

    #[test]
    fn as_str_parse_roundtrip() {
        for level in [TrustLevel::Green, TrustLevel::Yellow, TrustLevel::Red] {
            assert_eq!(TrustLevel::parse(level.as_str()), Some(level));
        }
        assert_eq!(TrustLevel::parse("blue"), None);
    }
}
