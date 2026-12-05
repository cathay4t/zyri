// SPDX-License-Identifier: Apache-2.0

use crate::ContractVersion;

#[test]
fn contract_version_round_trips() {
    let json = serde_json::to_string(&ContractVersion::CURRENT)
        .expect("serialize version");
    let decoded: ContractVersion =
        serde_json::from_str(&json).expect("deserialize version");

    assert_eq!(json, "1");
    assert_eq!(decoded, ContractVersion::CURRENT);
}
