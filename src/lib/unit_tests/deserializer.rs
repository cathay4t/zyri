// SPDX-License-Identifier: Apache-2.0

use serde::Deserialize;

use crate::deserializer::{
    bool_or_string, number_as_string, option_bool_or_string,
    option_enum_string_or_integer, option_i32_or_string, option_i64_or_string,
    option_number_as_string, option_u8_or_string, option_u16_or_string,
    option_u32_or_string, option_u64_hex_or_string, option_u64_or_string,
    u8_or_string, u16_or_string, u32_or_string,
};

#[derive(Debug, PartialEq, Deserialize)]
struct TestOptionBool {
    #[serde(default, deserialize_with = "option_bool_or_string")]
    v: Option<bool>,
}

#[derive(Debug, PartialEq, Deserialize)]
struct TestRequiredBool {
    #[serde(deserialize_with = "bool_or_string")]
    v: bool,
}

#[derive(Debug, PartialEq, Deserialize)]
struct TestOptionU8 {
    #[serde(default, deserialize_with = "option_u8_or_string")]
    v: Option<u8>,
}

#[derive(Debug, PartialEq, Deserialize)]
struct TestRequiredU8 {
    #[serde(deserialize_with = "u8_or_string")]
    v: u8,
}

#[derive(Debug, PartialEq, Deserialize)]
struct TestOptionU16 {
    #[serde(default, deserialize_with = "option_u16_or_string")]
    v: Option<u16>,
}

#[derive(Debug, PartialEq, Deserialize)]
struct TestRequiredU16 {
    #[serde(deserialize_with = "u16_or_string")]
    v: u16,
}

#[derive(Debug, PartialEq, Deserialize)]
struct TestOptionU32 {
    #[serde(default, deserialize_with = "option_u32_or_string")]
    v: Option<u32>,
}

#[derive(Debug, PartialEq, Deserialize)]
struct TestRequiredU32 {
    #[serde(deserialize_with = "u32_or_string")]
    v: u32,
}

#[derive(Debug, PartialEq, Deserialize)]
struct TestOptionU64 {
    #[serde(default, deserialize_with = "option_u64_or_string")]
    v: Option<u64>,
}

#[derive(Debug, PartialEq, Deserialize)]
struct TestOptionU64Hex {
    #[serde(default, deserialize_with = "option_u64_hex_or_string")]
    v: Option<u64>,
}

#[derive(Debug, PartialEq, Deserialize)]
struct TestOptionI32 {
    #[serde(default, deserialize_with = "option_i32_or_string")]
    v: Option<i32>,
}

#[derive(Debug, PartialEq, Deserialize)]
struct TestOptionI64 {
    #[serde(default, deserialize_with = "option_i64_or_string")]
    v: Option<i64>,
}

#[derive(Debug, PartialEq, Deserialize)]
struct TestOptionNumberAsString {
    #[serde(default, deserialize_with = "option_number_as_string")]
    v: Option<String>,
}

#[derive(Debug, PartialEq, Deserialize)]
struct TestRequiredNumberAsString {
    #[serde(deserialize_with = "number_as_string")]
    v: String,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
enum TestMode {
    #[serde(alias = "0")]
    Off,
    #[serde(alias = "1")]
    On,
}

#[derive(Debug, PartialEq, Deserialize)]
struct TestOptionMode {
    #[serde(default, deserialize_with = "option_enum_string_or_integer")]
    v: Option<TestMode>,
}

#[test]
fn option_bool_or_string_accepts_native_bool_and_strings() {
    let t: TestOptionBool = rmsd_yaml::from_str("v: true").unwrap();
    assert_eq!(t.v, Some(true));
    let t: TestOptionBool = rmsd_yaml::from_str("v: false").unwrap();
    assert_eq!(t.v, Some(false));

    for s in ["1", "true", "TRUE", "yes", "Yes", "on", "ON", "y"] {
        let t: TestOptionBool =
            rmsd_yaml::from_str(&format!("v: \"{s}\"")).unwrap();
        assert_eq!(t.v, Some(true), "string {s}");
    }
    for s in ["0", "false", "FALSE", "no", "No", "off", "OFF", "n"] {
        let t: TestOptionBool =
            rmsd_yaml::from_str(&format!("v: \"{s}\"")).unwrap();
        assert_eq!(t.v, Some(false), "string {s}");
    }
}

#[test]
fn option_bool_or_string_accepts_zero_and_one() {
    let t: TestOptionBool = rmsd_yaml::from_str("v: 1").unwrap();
    assert_eq!(t.v, Some(true));
    let t: TestOptionBool = rmsd_yaml::from_str("v: 0").unwrap();
    assert_eq!(t.v, Some(false));
}

#[test]
fn option_bool_or_string_absent_and_null_are_none() {
    let t: TestOptionBool = rmsd_yaml::from_str("{}").unwrap();
    assert_eq!(t.v, None);
    let t: TestOptionBool = rmsd_yaml::from_str("v: null").unwrap();
    assert_eq!(t.v, None);
}

#[test]
fn option_bool_or_string_rejects_invalid_values() {
    assert!(rmsd_yaml::from_str::<TestOptionBool>("v: \"maybe\"").is_err());
    assert!(rmsd_yaml::from_str::<TestOptionBool>("v: 2").is_err());
    assert!(rmsd_yaml::from_str::<TestOptionBool>("v: -1").is_err());
}

#[test]
fn bool_or_string_accepts_bool_and_string_but_rejects_missing() {
    assert!(
        rmsd_yaml::from_str::<TestRequiredBool>("v: true")
            .unwrap()
            .v
    );
    assert!(
        rmsd_yaml::from_str::<TestRequiredBool>("v: \"yes\"")
            .unwrap()
            .v
    );
    assert!(rmsd_yaml::from_str::<TestRequiredBool>("{}").is_err());
    assert!(rmsd_yaml::from_str::<TestRequiredBool>("v: null").is_err());
}

#[test]
fn option_u8_or_string_accepts_native_decimal_and_hex_strings() {
    let t: TestOptionU8 = rmsd_yaml::from_str("v: 0").unwrap();
    assert_eq!(t.v, Some(0));
    let t: TestOptionU8 = rmsd_yaml::from_str("v: 255").unwrap();
    assert_eq!(t.v, Some(u8::MAX));
    let t: TestOptionU8 = rmsd_yaml::from_str("v: \"200\"").unwrap();
    assert_eq!(t.v, Some(200));
    let t: TestOptionU8 = rmsd_yaml::from_str("v: \"0xff\"").unwrap();
    assert_eq!(t.v, Some(u8::MAX));
}

#[test]
fn option_u8_or_string_rejects_overflow_and_negative_values() {
    assert!(rmsd_yaml::from_str::<TestOptionU8>("v: 256").is_err());
    assert!(rmsd_yaml::from_str::<TestOptionU8>("v: \"256\"").is_err());
    assert!(rmsd_yaml::from_str::<TestOptionU8>("v: \"0x100\"").is_err());
    assert!(rmsd_yaml::from_str::<TestOptionU8>("v: -1").is_err());
}

#[test]
fn option_u8_or_string_absent_and_null_are_none() {
    assert_eq!(rmsd_yaml::from_str::<TestOptionU8>("{}").unwrap().v, None);
    assert_eq!(
        rmsd_yaml::from_str::<TestOptionU8>("v: null").unwrap().v,
        None
    );
}

#[test]
fn u8_or_string_accepts_number_and_string_but_rejects_missing() {
    assert_eq!(
        rmsd_yaml::from_str::<TestRequiredU8>("v: 255").unwrap().v,
        255
    );
    assert_eq!(
        rmsd_yaml::from_str::<TestRequiredU8>("v: \"200\"")
            .unwrap()
            .v,
        200
    );
    assert!(rmsd_yaml::from_str::<TestRequiredU8>("{}").is_err());
    assert!(rmsd_yaml::from_str::<TestRequiredU8>("v: null").is_err());
}

#[test]
fn option_u16_or_string_accepts_native_decimal_and_hex_strings() {
    let t: TestOptionU16 = rmsd_yaml::from_str("v: 65535").unwrap();
    assert_eq!(t.v, Some(u16::MAX));
    let t: TestOptionU16 = rmsd_yaml::from_str("v: \"4096\"").unwrap();
    assert_eq!(t.v, Some(4096));
    let t: TestOptionU16 = rmsd_yaml::from_str("v: \"0xffff\"").unwrap();
    assert_eq!(t.v, Some(u16::MAX));
}

#[test]
fn option_u16_or_string_rejects_overflow() {
    assert!(rmsd_yaml::from_str::<TestOptionU16>("v: 65536").is_err());
    assert!(rmsd_yaml::from_str::<TestOptionU16>("v: \"65536\"").is_err());
    assert!(rmsd_yaml::from_str::<TestOptionU16>("v: \"0x10000\"").is_err());
}

#[test]
fn option_u16_or_string_absent_and_null_are_none() {
    assert_eq!(rmsd_yaml::from_str::<TestOptionU16>("{}").unwrap().v, None);
    assert_eq!(
        rmsd_yaml::from_str::<TestOptionU16>("v: null").unwrap().v,
        None
    );
}

#[test]
fn u16_or_string_accepts_number_and_string_but_rejects_missing() {
    assert_eq!(
        rmsd_yaml::from_str::<TestRequiredU16>("v: 65535")
            .unwrap()
            .v,
        u16::MAX
    );
    assert_eq!(
        rmsd_yaml::from_str::<TestRequiredU16>("v: \"4096\"")
            .unwrap()
            .v,
        4096
    );
    assert!(rmsd_yaml::from_str::<TestRequiredU16>("{}").is_err());
}

#[test]
fn option_u32_or_string_accepts_native_decimal_and_hex_strings() {
    let t: TestOptionU32 = rmsd_yaml::from_str("v: 4294967295").unwrap();
    assert_eq!(t.v, Some(u32::MAX));
    let t: TestOptionU32 = rmsd_yaml::from_str("v: \"4096\"").unwrap();
    assert_eq!(t.v, Some(4096));
    let t: TestOptionU32 = rmsd_yaml::from_str("v: \"0xffffffff\"").unwrap();
    assert_eq!(t.v, Some(u32::MAX));
}

#[test]
fn option_u32_or_string_rejects_overflow() {
    assert!(rmsd_yaml::from_str::<TestOptionU32>("v: 4294967296").is_err());
    assert!(rmsd_yaml::from_str::<TestOptionU32>("v: \"4294967296\"").is_err());
    assert!(
        rmsd_yaml::from_str::<TestOptionU32>("v: \"0x100000000\"").is_err()
    );
}

#[test]
fn option_u32_or_string_absent_and_null_are_none() {
    assert_eq!(rmsd_yaml::from_str::<TestOptionU32>("{}").unwrap().v, None);
    assert_eq!(
        rmsd_yaml::from_str::<TestOptionU32>("v: null").unwrap().v,
        None
    );
}

#[test]
fn u32_or_string_accepts_number_and_string_but_rejects_missing() {
    assert_eq!(
        rmsd_yaml::from_str::<TestRequiredU32>("v: 4294967295")
            .unwrap()
            .v,
        u32::MAX
    );
    assert_eq!(
        rmsd_yaml::from_str::<TestRequiredU32>("v: \"4096\"")
            .unwrap()
            .v,
        4096
    );
    assert!(rmsd_yaml::from_str::<TestRequiredU32>("{}").is_err());
}

#[test]
fn option_u64_or_string_accepts_native_decimal_and_hex_strings() {
    let t: TestOptionU64 = rmsd_yaml::from_str("v: 42").unwrap();
    assert_eq!(t.v, Some(42));
    let t: TestOptionU64 = rmsd_yaml::from_str("v: \"42\"").unwrap();
    assert_eq!(t.v, Some(42));
    let t: TestOptionU64 = rmsd_yaml::from_str("v: \"0xff\"").unwrap();
    assert_eq!(t.v, Some(255));
    let t: TestOptionU64 =
        rmsd_yaml::from_str("v: \"18446744073709551615\"").unwrap();
    assert_eq!(t.v, Some(u64::MAX));
    let t: TestOptionU64 =
        rmsd_yaml::from_str("v: \"0xffffffffffffffff\"").unwrap();
    assert_eq!(t.v, Some(u64::MAX));
}

#[test]
fn option_u64_or_string_rejects_invalid_and_overflowing_values() {
    assert!(
        rmsd_yaml::from_str::<TestOptionU64>("v: \"not-a-number\"").is_err()
    );
    assert!(rmsd_yaml::from_str::<TestOptionU64>("v: \"0xzz\"").is_err());
    assert!(rmsd_yaml::from_str::<TestOptionU64>("v: -1").is_err());
    assert!(
        rmsd_yaml::from_str::<TestOptionU64>("v: \"18446744073709551616\"")
            .is_err()
    );
}

#[test]
fn option_u64_or_string_absent_and_null_are_none() {
    assert_eq!(rmsd_yaml::from_str::<TestOptionU64>("{}").unwrap().v, None);
    assert_eq!(
        rmsd_yaml::from_str::<TestOptionU64>("v: null").unwrap().v,
        None
    );
}

#[test]
fn option_u64_hex_or_string_accepts_prefixed_and_unprefixed_hex() {
    let t: TestOptionU64Hex = rmsd_yaml::from_str("v: 42").unwrap();
    assert_eq!(t.v, Some(42));
    let t: TestOptionU64Hex = rmsd_yaml::from_str("v: \"ff\"").unwrap();
    assert_eq!(t.v, Some(255));
    let t: TestOptionU64Hex = rmsd_yaml::from_str("v: \"0xff\"").unwrap();
    assert_eq!(t.v, Some(255));
    let t: TestOptionU64Hex =
        rmsd_yaml::from_str("v: \"0xffffffffffffffff\"").unwrap();
    assert_eq!(t.v, Some(u64::MAX));
}

#[test]
fn option_u64_hex_or_string_rejects_invalid_and_absent_is_none() {
    assert!(rmsd_yaml::from_str::<TestOptionU64Hex>("v: \"0xgg\"").is_err());
    assert_eq!(
        rmsd_yaml::from_str::<TestOptionU64Hex>("{}").unwrap().v,
        None
    );
    assert_eq!(
        rmsd_yaml::from_str::<TestOptionU64Hex>("v: null")
            .unwrap()
            .v,
        None
    );
}

#[test]
fn option_i32_or_string_accepts_signed_values_and_strings() {
    let t: TestOptionI32 = rmsd_yaml::from_str("v: -42").unwrap();
    assert_eq!(t.v, Some(-42));
    let t: TestOptionI32 = rmsd_yaml::from_str("v: \"-5\"").unwrap();
    assert_eq!(t.v, Some(-5));
    let t: TestOptionI32 = rmsd_yaml::from_str("v: \"2147483647\"").unwrap();
    assert_eq!(t.v, Some(i32::MAX));
    let t: TestOptionI32 = rmsd_yaml::from_str("v: \"-2147483648\"").unwrap();
    assert_eq!(t.v, Some(i32::MIN));
}

#[test]
fn option_i32_or_string_rejects_overflow_and_invalid_strings() {
    assert!(rmsd_yaml::from_str::<TestOptionI32>("v: 2147483648").is_err());
    assert!(rmsd_yaml::from_str::<TestOptionI32>("v: -2147483649").is_err());
    assert!(rmsd_yaml::from_str::<TestOptionI32>("v: \"2147483648\"").is_err());
    assert!(
        rmsd_yaml::from_str::<TestOptionI32>("v: \"-2147483649\"").is_err()
    );
    assert!(
        rmsd_yaml::from_str::<TestOptionI32>("v: \"not-a-number\"").is_err()
    );
}

#[test]
fn option_i32_or_string_absent_and_null_are_none() {
    assert_eq!(rmsd_yaml::from_str::<TestOptionI32>("{}").unwrap().v, None);
    assert_eq!(
        rmsd_yaml::from_str::<TestOptionI32>("v: null").unwrap().v,
        None
    );
}

#[test]
fn option_i64_or_string_accepts_native_signed_and_unsigned_values() {
    let t: TestOptionI64 = rmsd_yaml::from_str("v: 42").unwrap();
    assert_eq!(t.v, Some(42));
    let t: TestOptionI64 = rmsd_yaml::from_str("v: -42").unwrap();
    assert_eq!(t.v, Some(-42));
    let t: TestOptionI64 =
        rmsd_yaml::from_str("v: 9223372036854775807").unwrap();
    assert_eq!(t.v, Some(i64::MAX));
}

#[test]
fn option_i64_or_string_accepts_strings_and_rejects_invalid_values() {
    let t: TestOptionI64 = rmsd_yaml::from_str("v: \"-5\"").unwrap();
    assert_eq!(t.v, Some(-5));
    let t: TestOptionI64 = rmsd_yaml::from_str("v: \"5\"").unwrap();
    assert_eq!(t.v, Some(5));

    // i64::MAX + 1 is parsed as u64 and cannot fit into i64.
    assert!(
        rmsd_yaml::from_str::<TestOptionI64>("v: 9223372036854775808").is_err()
    );
    assert!(
        rmsd_yaml::from_str::<TestOptionI64>("v: \"not-a-number\"").is_err()
    );
}

#[test]
fn option_i64_or_string_absent_and_null_are_none() {
    assert_eq!(rmsd_yaml::from_str::<TestOptionI64>("{}").unwrap().v, None);
    assert_eq!(
        rmsd_yaml::from_str::<TestOptionI64>("v: null").unwrap().v,
        None
    );
}

#[test]
fn option_number_as_string_accepts_strings_and_numbers() {
    let t: TestOptionNumberAsString =
        rmsd_yaml::from_str("v: \"hello\"").unwrap();
    assert_eq!(t.v.as_deref(), Some("hello"));
    let t: TestOptionNumberAsString =
        rmsd_yaml::from_str("v: \"123\"").unwrap();
    assert_eq!(t.v.as_deref(), Some("123"));
    let t: TestOptionNumberAsString = rmsd_yaml::from_str("v: 42").unwrap();
    assert_eq!(t.v.as_deref(), Some("42"));
    let t: TestOptionNumberAsString = rmsd_yaml::from_str("v: -5").unwrap();
    assert_eq!(t.v.as_deref(), Some("-5"));
    let t: TestOptionNumberAsString = rmsd_yaml::from_str("v: 1.5").unwrap();
    assert_eq!(t.v.as_deref(), Some("1.5"));
}

#[test]
fn option_number_as_string_absent_and_null_are_none() {
    assert_eq!(
        rmsd_yaml::from_str::<TestOptionNumberAsString>("{}")
            .unwrap()
            .v,
        None
    );
    assert_eq!(
        rmsd_yaml::from_str::<TestOptionNumberAsString>("v: null")
            .unwrap()
            .v,
        None
    );
    assert!(
        rmsd_yaml::from_str::<TestOptionNumberAsString>("v: true").is_err()
    );
}

#[test]
fn number_as_string_accepts_numbers_and_strings_but_rejects_missing() {
    assert_eq!(
        rmsd_yaml::from_str::<TestRequiredNumberAsString>("v: 42")
            .unwrap()
            .v,
        "42"
    );
    assert_eq!(
        rmsd_yaml::from_str::<TestRequiredNumberAsString>("v: \"abc\"")
            .unwrap()
            .v,
        "abc"
    );
    assert!(rmsd_yaml::from_str::<TestRequiredNumberAsString>("{}").is_err());
    assert!(
        rmsd_yaml::from_str::<TestRequiredNumberAsString>("v: null").is_err()
    );
}

#[test]
fn option_enum_string_or_integer_accepts_strings_integers_and_absent() {
    let t: TestOptionMode = rmsd_yaml::from_str("v: On").unwrap();
    assert_eq!(t.v, Some(TestMode::On));
    let t: TestOptionMode = rmsd_yaml::from_str("v: 1").unwrap();
    assert_eq!(t.v, Some(TestMode::On));
    let t: TestOptionMode = rmsd_yaml::from_str("v: \"0\"").unwrap();
    assert_eq!(t.v, Some(TestMode::Off));
    let t: TestOptionMode = rmsd_yaml::from_str("{}").unwrap();
    assert_eq!(t.v, None);
    let t: TestOptionMode = rmsd_yaml::from_str("v: null").unwrap();
    assert_eq!(t.v, None);
    assert!(rmsd_yaml::from_str::<TestOptionMode>("v: bogus").is_err());
}
