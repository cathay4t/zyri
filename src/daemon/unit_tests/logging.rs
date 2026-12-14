// SPDX-License-Identifier: Apache-2.0

use super::format_event;

#[test]
fn structured_logs_escape_untrusted_values() {
    let line = format_event(
        "apply_failed",
        &[
            ("task_id", "17"),
            ("profile", "bad\nname"),
            ("error", "quoted \"value\" and \\"),
        ],
    );
    assert_eq!(
        line,
        "zyrid event=\"apply_failed\" task_id=\"17\" profile=\"bad\\nname\" \
         error=\"quoted \\\"value\\\" and \\\\\""
    );
    assert_eq!(line.lines().count(), 1);
}

#[test]
fn control_characters_use_unicode_escapes() {
    let line = format_event("test", &[("field", "a\u{1}b")]);
    assert_eq!(line, "zyrid event=\"test\" field=\"a\\u0001b\"");
}
