//! Versioned, read-only observation envelope. No authentication decision,
//! account identifiers, capabilities, session fields, or credential material.
//! This candidate is intentionally NOT registered in an HTTP/UDS route.
//! Decoding is for a future trusted-service observation consumer, never client input.
use serde::{Deserialize, Serialize};
use super::password_policy_observation::{ControlObservation, DirectoryResult, PolicyError, Warning};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
enum Schema {
    #[serde(rename = "directory_password_observation_v1")]
    V1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum DirectoryResultV1 { BindSucceeded, BindDenied, Unavailable }

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case", deny_unknown_fields)]
enum WarningV1 { ExpiringSeconds(u32), GraceRemaining(u32) }

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PolicyErrorV1 { Expired, Locked, ChangeAfterReset, Other }

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum ReceiptV1 {
    NotReported {},
    Validated { warning: Option<WarningV1>, policy_error: Option<PolicyErrorV1> },
    InvalidOrUnsupported {},
}

/// Descriptive facts only; there is deliberately no `ok`, `authorized`,
/// `session`, or method that derives a permission from the observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationV1 {
    schema: Schema,
    directory_result: DirectoryResultV1,
    receipt: ReceiptV1,
}

impl ObservationV1 {
    /// Only call for the actual trusted directory operation and its same-response
    /// typed receipt. This transport neither performs nor repeats that operation.
    pub fn from_observed(result: DirectoryResult, receipt: ControlObservation) -> Self {
        let directory_result = match result {
            DirectoryResult::BindSucceeded => DirectoryResultV1::BindSucceeded,
            DirectoryResult::BindDenied => DirectoryResultV1::BindDenied,
            DirectoryResult::Unavailable => DirectoryResultV1::Unavailable,
        };
        let receipt = match receipt {
            ControlObservation::NotReported => ReceiptV1::NotReported {},
            ControlObservation::InvalidOrUnsupported => ReceiptV1::InvalidOrUnsupported {},
            ControlObservation::Validated { warning, error } => ReceiptV1::Validated {
                warning: warning.map(|w| match w {
                    Warning::ExpiringInSeconds(n) => WarningV1::ExpiringSeconds(n),
                    Warning::GraceAuthenticationsRemaining(n) => WarningV1::GraceRemaining(n),
                }),
                policy_error: error.map(|e| match e {
                    PolicyError::PasswordExpired => PolicyErrorV1::Expired,
                    PolicyError::AccountLocked => PolicyErrorV1::Locked,
                    PolicyError::ChangeAfterReset => PolicyErrorV1::ChangeAfterReset,
                    PolicyError::Other => PolicyErrorV1::Other,
                }),
            },
        };
        Self { schema: Schema::V1, directory_result, receipt }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn compare(result: DirectoryResult, receipt: ControlObservation, expected: Value) {
        let observation = ObservationV1::from_observed(result, receipt);
        let actual=serde_json::to_value(observation).unwrap();
        assert_eq!(actual,expected);
        let decoded: ObservationV1=serde_json::from_value(actual).unwrap();
        assert_eq!(observation,decoded);
    }

    #[test]
    fn ordinary_authoritative_observations_roundtrip_as_separate_facts() {
        use DirectoryResult::*;
        use ControlObservation::*;
        compare(BindSucceeded, NotReported, json!({"schema":"directory_password_observation_v1","directory_result":"bind_succeeded","receipt":{"state":"not_reported"}}));
        compare(BindSucceeded,Validated{warning:None,error:None},json!({"schema":"directory_password_observation_v1","directory_result":"bind_succeeded","receipt":{"state":"validated","warning":null,"policy_error":null}}));
        compare(BindSucceeded,Validated{warning:Some(Warning::ExpiringInSeconds(120)),error:None},json!({"schema":"directory_password_observation_v1","directory_result":"bind_succeeded","receipt":{"state":"validated","warning":{"kind":"expiring_seconds","value":120},"policy_error":null}}));
        compare(BindSucceeded,Validated{warning:None,error:Some(PolicyError::ChangeAfterReset)},json!({"schema":"directory_password_observation_v1","directory_result":"bind_succeeded","receipt":{"state":"validated","warning":null,"policy_error":"change_after_reset"}}));
        // A genuine authority refusal remains explicitly a refusal; a reported
        // reason is descriptive and cannot create a capability.
        compare(BindDenied,Validated{warning:None,error:Some(PolicyError::PasswordExpired)},json!({"schema":"directory_password_observation_v1","directory_result":"bind_denied","receipt":{"state":"validated","warning":null,"policy_error":"expired"}}));
        compare(BindSucceeded,Validated{warning:Some(Warning::GraceAuthenticationsRemaining(1)),error:None},json!({"schema":"directory_password_observation_v1","directory_result":"bind_succeeded","receipt":{"state":"validated","warning":{"kind":"grace_remaining","value":1},"policy_error":null}}));
        compare(Unavailable,InvalidOrUnsupported,json!({"schema":"directory_password_observation_v1","directory_result":"unavailable","receipt":{"state":"invalid_or_unsupported"}}));
    }

    #[test]
    fn separate_schema_and_closed_fields_reject_old_or_unrelated_contracts() {
        let cases=[
            json!({"ok":true}),
            json!({"schema":"directory_password_observation_v2","directory_result":"bind_succeeded","receipt":{"state":"not_reported"}}),
            json!({"schema":"directory_password_observation_v1","directory_result":"unknown","receipt":{"state":"not_reported"}}),
            json!({"schema":"directory_password_observation_v1","directory_result":"bind_succeeded","receipt":{"state":"not_reported"},"ok":true}),
            json!({"schema":"directory_password_observation_v1","directory_result":"bind_succeeded","receipt":{"state":"not_reported","unrelated":"field"}}),
            json!({"schema":"directory_password_observation_v1","directory_result":"unavailable","receipt":{"state":"invalid_or_unsupported","unrelated":"field"}}),
            json!({"schema":"directory_password_observation_v1","directory_result":"bind_succeeded","receipt":{"state":"validated","warning":{"kind":"expiring_seconds","value":120,"unrelated":"field"},"policy_error":null}}),
            json!({"schema":"directory_password_observation_v1","directory_result":"bind_succeeded","receipt":{"state":"validated","warning":{"kind":"expiring_seconds","value":-1},"policy_error":null}}),
        ];
        for (i,case) in cases.into_iter().enumerate() { assert!(serde_json::from_value::<ObservationV1>(case).is_err(), "unexpected observation contract case {i}"); }
    }
}
