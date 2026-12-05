// SPDX-License-Identifier: Apache-2.0

use crate::SecretValue;

#[test]
fn secret_redaction_happens_during_serialization() {
    let redacted = SecretValue::redacted("top-secret");
    let json = serde_json::to_string(&redacted).expect("serialize");
    assert_eq!(json, "\"[redacted]\"");
    assert!(!json.contains("top-secret"));

    let revealed = SecretValue::revealed("root-only");
    let json = serde_json::to_string(&revealed).expect("serialize");
    assert_eq!(json, "\"root-only\"");
    assert!(!format!("{revealed:?}").contains("root-only"));
}
