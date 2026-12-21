//! Read-only adapter for actual ldap3 response controls. Not used by login.
use ldap3::controls::{Control, RawControl};
use super::password_policy_observation::{self, ControlObservation, PASSWORD_POLICY_OID};

/// A noncritical policy request for a future versioned observation path.
/// Not installed on existing binds by this candidate.
pub fn policy_request() -> RawControl {
    RawControl { ctype: PASSWORD_POLICY_OID.to_owned(), crit: false, val: None }
}

/// Only the policy OID from the same trusted LDAP response is forwarded.
pub fn read_policy_control(controls: &[Control]) -> ControlObservation {
    password_policy_observation::read_policy_values(controls.iter()
        .filter(|control| control.1.ctype == PASSWORD_POLICY_OID)
        .map(|control| control.1.val.as_deref()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::password_policy_observation::{observe, DirectoryResult, PasswordObservation};

    #[test]
    fn ordinary_adapter_observes_explicit_change_after_reset() {
        // Valid normal response, not an authentication or authorization test.
        let control = Control(None, RawControl {
            ctype: PASSWORD_POLICY_OID.to_owned(), crit: false,
            val: Some(vec![0x30, 0x03, 0x81, 0x01, 2]),
        });
        assert_eq!(observe(DirectoryResult::BindSucceeded, read_policy_control(&[control])),
            PasswordObservation::ChangeRequired);
        let request=policy_request();
        assert_eq!(request.ctype,PASSWORD_POLICY_OID);
        assert!(!request.crit && request.val.is_none());
    }
}
