//! Read-only interpretation of a validated LDAP password-policy observation.
//!
//! This module does not bind, issue a portal session, verify credentials, or
//! perform any password change. Its inputs must come from the trusted LDAPS
//! response on the same request, after normal result-code handling and strict
//! policy-control decoding. Do not construct them from client JSON.
//! Candidate only: not wired into any identity/authentication route.
//
// References:
// https://datatracker.ietf.org/doc/html/draft-behera-ldap-password-policy-11
// https://www.openldap.org/doc/admin25/OpenLDAP-Admin-Guide.pdf
// The ppolicy specification is an Internet-Draft, not an RFC.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirectoryResult {
    BindSucceeded,
    BindDenied,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Warning {
    ExpiringInSeconds(u32),
    GraceAuthenticationsRemaining(u32),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyError {
    PasswordExpired,
    AccountLocked,
    ChangeAfterReset,
    Other,
}

/// Receipt is descriptive only. NotReported is not an assertion of no policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlObservation {
    NotReported,
    Validated {
        warning: Option<Warning>,
        error: Option<PolicyError>,
    },
    InvalidOrUnsupported,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PasswordObservation {
    NotReported,
    NoWarningReported,
    ExpiringInSeconds(u32),
    ChangeRequired,
    ExpiredGraceReported,
    Denied,
    Unavailable,
    Unknown,
}

/// This function exposes policy facts, not authentication decisions.
/// In particular, a denied bind never becomes a successful/renewal result.
pub fn observe(result: DirectoryResult, policy: ControlObservation) -> PasswordObservation {
    use ControlObservation::{InvalidOrUnsupported, Validated};
    use DirectoryResult::{BindDenied, BindSucceeded};
    use PasswordObservation::{ChangeRequired, Denied, ExpiredGraceReported, ExpiringInSeconds, NoWarningReported, Unknown};
    match result {
        BindDenied => return Denied,
        DirectoryResult::Unavailable => return PasswordObservation::Unavailable,
        BindSucceeded => {}
    }
    match policy {
        ControlObservation::NotReported => PasswordObservation::NotReported,
        InvalidOrUnsupported => Unknown,
        Validated { warning, error } => {
            // A policy error takes priority. Only known success-compatible
            // change-after-reset is displayed as a positive requirement.
            match error {
                Some(PolicyError::ChangeAfterReset) => match warning {
                    Some(Warning::GraceAuthenticationsRemaining(_)) => Unknown,
                    _ => ChangeRequired,
                },
                Some(_) => Unknown,
                None => match warning {
                    None => NoWarningReported,
                    Some(Warning::ExpiringInSeconds(n)) => ExpiringInSeconds(n),
                    Some(Warning::GraceAuthenticationsRemaining(_)) => ExpiredGraceReported,
                },
            }
        }
    }
}


use lber::common::TagClass;
use lber::parse::parse_tag;
use lber::structure::{PL, StructureTag};

pub const PASSWORD_POLICY_OID: &str = "1.3.6.1.4.1.42.2.27.8.5.1";
const MAX_POLICY_BYTES: usize = 64;

fn nonnegative_i31(bytes: &[u8]) -> Option<u32> {
    // The policy draft bounds values to maxInt. BER INTEGER is signed.
    // No negative, overlong or non-minimal integer representations.
    if bytes.is_empty() || bytes.len() > 4 || bytes[0] & 0x80 != 0
        || (bytes.len() > 1 && bytes[0] == 0 && bytes[1] & 0x80 == 0)
    {
        return None;
    }
    let value = bytes.iter().fold(0u32, |n, b| (n << 8) | u32::from(*b));
    (value <= i32::MAX as u32).then_some(value)
}

fn context_integer(tag: &StructureTag) -> Option<u32> {
    if tag.class != TagClass::Context {
        return None;
    }
    match &tag.payload {
        PL::P(value) => nonnegative_i31(value),
        PL::C(_) => None,
    }
}

fn decode_policy_value(raw: &[u8]) -> Option<ControlObservation> {
    // Keep the input small before invoking the existing dependency's BER
    // parser; require consumption of the complete typed response.
    if raw.is_empty() || raw.len() > MAX_POLICY_BYTES {
        return None;
    }
    let (remaining, sequence) = parse_tag(raw).ok()?;
    if !remaining.is_empty() || sequence.class != TagClass::Universal || sequence.id != 16 {
        return None;
    }
    let PL::C(elements) = sequence.payload else { return None };
    if elements.len() > 2 {
        return None;
    }
    let mut warning = None;
    let mut error = None;
    for e in elements {
        if e.class != TagClass::Context {
            return None;
        }
        match e.id {
            // Explicit warning CHOICE containing one context-specific integer.
            0 if warning.is_none() && error.is_none() => {
                let PL::C(choice) = e.payload else { return None };
                if choice.len() != 1 {
                    return None;
                }
                let n = context_integer(&choice[0])?;
                warning = Some(match choice[0].id {
                    0 => Warning::ExpiringInSeconds(n),
                    1 => Warning::GraceAuthenticationsRemaining(n),
                    _ => return None,
                });
            }
            // The known error enumeration is encoded as implicit context [1].
            1 if error.is_none() => {
                error = Some(match context_integer(&e)? {
                    0 => PolicyError::PasswordExpired,
                    1 => PolicyError::AccountLocked,
                    2 => PolicyError::ChangeAfterReset,
                    3..=9 => PolicyError::Other,
                    _ => return None,
                });
            }
            _ => return None,
        }
    }
    Some(ControlObservation::Validated { warning, error })
}

/// Interpret only values selected by the trusted LDAP adapter from the actual
/// password-policy response OID. Absence is not "no policy". No authorization
/// is created from these values.
pub fn read_policy_values<'a>(values: impl IntoIterator<Item = Option<&'a [u8]>>) -> ControlObservation {
    let mut matching = values.into_iter();
    let Some(value) = matching.next() else {
        return ControlObservation::NotReported;
    };
    if matching.next().is_some() {
        return ControlObservation::InvalidOrUnsupported;
    }
    value.and_then(decode_policy_value)
        .unwrap_or(ControlObservation::InvalidOrUnsupported)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ordinary_directory_policy_observations() {
        let success = DirectoryResult::BindSucceeded;
        let control = |warning,error| ControlObservation::Validated {warning,error};
        let cases = [
            (ControlObservation::NotReported, PasswordObservation::NotReported),
            (control(None,None), PasswordObservation::NoWarningReported),
            (control(Some(Warning::ExpiringInSeconds(60)),None),
             PasswordObservation::ExpiringInSeconds(60)),
            (control(None,Some(PolicyError::ChangeAfterReset)),
             PasswordObservation::ChangeRequired),
            (control(Some(Warning::ExpiringInSeconds(60)),Some(PolicyError::ChangeAfterReset)),
             PasswordObservation::ChangeRequired),
            (control(Some(Warning::GraceAuthenticationsRemaining(0)),None),
             PasswordObservation::ExpiredGraceReported),
        ];
        for (receipt, expected) in cases {
            assert_eq!(observe(success,receipt),expected);
        }
    }

    #[test]
    fn ordinary_no_grace_expiry_remains_denied() {
        assert_eq!(observe(DirectoryResult::BindDenied,
            ControlObservation::Validated { warning:None,error:Some(PolicyError::PasswordExpired) }),
            PasswordObservation::Denied);
    }

    #[test]
    fn ordinary_directory_unavailability_is_not_normal() {
        assert_eq!(observe(DirectoryResult::Unavailable,ControlObservation::NotReported),
            PasswordObservation::Unavailable);
    }
    // Standards-conforming synthetic response controls. No network or real
    // LDAP account; native LDAPS oracle separately verifies actual authority.
    #[test]
    fn ordinary_policy_wire_observations() {
        use PasswordObservation::*;
        let success = DirectoryResult::BindSucceeded;
        let cases: &[(&[u8], PasswordObservation)] = &[
            (&[0x30, 0x00], NoWarningReported),
            (&[0x30, 0x05, 0xa0, 0x03, 0x80, 0x01, 60], ExpiringInSeconds(60)),
            (&[0x30, 0x03, 0x81, 0x01, 2], ChangeRequired),
            (&[0x30, 0x08, 0xa0, 0x03, 0x80, 0x01, 60, 0x81, 0x01, 2], ChangeRequired),
            (&[0x30, 0x05, 0xa0, 0x03, 0x81, 0x01, 0], ExpiredGraceReported),
        ];
        for (bytes, expected) in cases {
            assert_eq!(observe(success, read_policy_values([Some(*bytes)])), *expected);
        }
        assert_eq!(observe(success, read_policy_values(std::iter::empty::<Option<&[u8]>>())), NotReported);
    }

    #[test]
    fn expired_without_grace_wire_receipt_remains_denied() {
        let value: &[u8] = &[0x30, 0x03, 0x81, 0x01, 0];
        assert_eq!(observe(DirectoryResult::BindDenied, read_policy_values([Some(value)])),
            PasswordObservation::Denied);
    }

}
