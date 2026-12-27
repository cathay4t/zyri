// SPDX-License-Identifier: Apache-2.0

use ethtool::{
    EthtoolAttr, EthtoolBit, EthtoolBitset, EthtoolBitsetValue, EthtoolCmd,
    EthtoolFeatureAttr, EthtoolHeaderAttr, EthtoolHeaderFlags, EthtoolMessage,
};
use zyri::{EthtoolFeatureConfig, LinkId};

use super::{feature_set_message, parse_feature_config, reply_target};

fn feature_message() -> EthtoolMessage {
    EthtoolMessage::new(
        EthtoolCmd::FeatureGetReply,
        vec![
            EthtoolAttr::Feature(EthtoolFeatureAttr::Header(vec![
                EthtoolHeaderAttr::DevIndex(7),
                EthtoolHeaderAttr::DevName("eth0".to_owned()),
            ])),
            EthtoolAttr::Feature(EthtoolFeatureAttr::Hw(EthtoolBitset::new(
                4,
                EthtoolBitsetValue::Bits {
                    bits: vec![
                        EthtoolBit::new(1, Some("rx-gro".to_owned()), true),
                        EthtoolBit::new(2, Some("rx-lro".to_owned()), true),
                        EthtoolBit::new(
                            3,
                            Some("tx-lockless".to_owned()),
                            true,
                        ),
                    ],
                    no_mask: false,
                },
            ))),
            EthtoolAttr::Feature(EthtoolFeatureAttr::Active(
                EthtoolBitset::new(
                    4,
                    EthtoolBitsetValue::Bits {
                        bits: vec![
                            EthtoolBit::new(1, Some("rx-gro".to_owned()), true),
                            EthtoolBit::new(
                                3,
                                Some("tx-lockless".to_owned()),
                                true,
                            ),
                        ],
                        no_mask: true,
                    },
                ),
            )),
            EthtoolAttr::Feature(EthtoolFeatureAttr::NoChange(
                EthtoolBitset::new(
                    4,
                    EthtoolBitsetValue::Bits {
                        bits: vec![EthtoolBit::new(
                            3,
                            Some("tx-lockless".to_owned()),
                            true,
                        )],
                        no_mask: true,
                    },
                ),
            )),
        ],
    )
}

#[test]
fn feature_reply_reports_only_changeable_features() {
    let message = feature_message();
    assert_eq!(
        reply_target(&message),
        Some((Some(7), Some("eth0".to_owned())))
    );
    let feature = parse_feature_config(&message).expect("feature config");
    assert_eq!(feature.get("rx-gro"), Some(&true));
    assert_eq!(feature.get("rx-lro"), Some(&false));
    assert_eq!(feature.get("tx-lockless"), None);
    assert_eq!(feature.len(), 2);
}

#[test]
fn feature_set_message_targets_ifindex_and_requests_changes() {
    let features: EthtoolFeatureConfig =
        [("rx-gro".to_owned(), true), ("rx-lro".to_owned(), false)]
            .into_iter()
            .collect();
    let message =
        feature_set_message(LinkId::new(7), &features).expect("message");
    assert_eq!(message.cmd, EthtoolCmd::FeatureSet);
    assert_eq!(message.attrs.len(), 2);
    let header = match &message.attrs[0] {
        EthtoolAttr::Feature(EthtoolFeatureAttr::Header(headers)) => headers,
        other => panic!("unexpected header attr {other:?}"),
    };
    assert_eq!(header[0], EthtoolHeaderAttr::DevIndex(7));
    assert_eq!(
        header[1],
        EthtoolHeaderAttr::Flags(EthtoolHeaderFlags::OmitReply)
    );
    let wanted = match &message.attrs[1] {
        EthtoolAttr::Feature(EthtoolFeatureAttr::Wanted(bitset)) => bitset,
        other => panic!("unexpected wanted attr {other:?}"),
    };
    let EthtoolBitsetValue::Bits { bits, no_mask } = &wanted.value else {
        panic!("expected verbose masked bitset: {wanted:?}");
    };
    assert!(!*no_mask);
    assert_eq!(bits.len(), 2);
    assert_eq!(bits[0].name.as_deref(), Some("rx-gro"));
    assert!(bits[0].value);
    assert_eq!(bits[1].name.as_deref(), Some("rx-lro"));
    assert!(!bits[1].value);
}
