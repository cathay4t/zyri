// SPDX-License-Identifier: Apache-2.0

use ethtool::{
    EthtoolAttr, EthtoolBit, EthtoolBitset, EthtoolBitsetValue, EthtoolCmd,
    EthtoolCoalesceAttr, EthtoolFeatureAttr, EthtoolFecAttr, EthtoolFecMode,
    EthtoolHeaderAttr, EthtoolHeaderFlags, EthtoolMessage, EthtoolRingAttr,
};
use zyri::{
    EthtoolCoalesceConfig, EthtoolFeatureConfig, EthtoolFecConfig,
    EthtoolFecMode as ZyriFecMode, EthtoolRingConfig, LinkId,
};

use super::{
    coalesce_set_message, feature_set_message, fec_set_message,
    parse_coalesce_config, parse_feature_config, parse_fec_config,
    parse_ring_config, reply_target, ring_set_message,
};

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

#[test]
fn coalesce_reply_parses_kernel_attributes() {
    let message = EthtoolMessage::new(
        EthtoolCmd::CoalesceGetReply,
        vec![
            EthtoolAttr::Coalesce(EthtoolCoalesceAttr::Header(vec![
                EthtoolHeaderAttr::DevIndex(7),
                EthtoolHeaderAttr::DevName("eth0".to_owned()),
            ])),
            EthtoolAttr::Coalesce(EthtoolCoalesceAttr::RxUsecs(10)),
            EthtoolAttr::Coalesce(EthtoolCoalesceAttr::RxMaxFrames(20)),
            EthtoolAttr::Coalesce(EthtoolCoalesceAttr::UseAdaptiveRx(true)),
            EthtoolAttr::Coalesce(EthtoolCoalesceAttr::UseAdaptiveTx(false)),
            EthtoolAttr::Coalesce(EthtoolCoalesceAttr::PktRateHigh(100)),
            EthtoolAttr::Coalesce(EthtoolCoalesceAttr::PktRateLow(50)),
            EthtoolAttr::Coalesce(EthtoolCoalesceAttr::RateSampleInterval(5)),
            EthtoolAttr::Coalesce(EthtoolCoalesceAttr::StatsBlockUsecs(7)),
            EthtoolAttr::Coalesce(EthtoolCoalesceAttr::TxUsecs(30)),
            EthtoolAttr::Coalesce(EthtoolCoalesceAttr::TxMaxFrames(40)),
        ],
    );
    assert_eq!(
        reply_target(&message),
        Some((Some(7), Some("eth0".to_owned())))
    );
    let coalesce = parse_coalesce_config(&message).expect("coalesce config");
    assert_eq!(coalesce.rx_usecs, Some(10));
    assert_eq!(coalesce.rx_frames, Some(20));
    assert_eq!(coalesce.adaptive_rx, Some(true));
    assert_eq!(coalesce.adaptive_tx, Some(false));
    assert_eq!(coalesce.pkt_rate_high, Some(100));
    assert_eq!(coalesce.pkt_rate_low, Some(50));
    assert_eq!(coalesce.sample_interval, Some(5));
    assert_eq!(coalesce.stats_block_usecs, Some(7));
    assert_eq!(coalesce.tx_usecs, Some(30));
    assert_eq!(coalesce.tx_frames, Some(40));
}

#[test]
fn coalesce_set_message_emits_only_configured_fields() {
    let config = EthtoolCoalesceConfig {
        rx_usecs: Some(10),
        adaptive_rx: Some(true),
        tx_frames_irq: Some(20),
        ..Default::default()
    };
    let message = coalesce_set_message(LinkId::new(7), &config);
    assert_eq!(message.cmd, EthtoolCmd::CoalesceSet);
    assert_eq!(message.attrs.len(), 4);
    match &message.attrs[0] {
        EthtoolAttr::Coalesce(EthtoolCoalesceAttr::Header(headers)) => {
            assert_eq!(headers[0], EthtoolHeaderAttr::DevIndex(7));
            assert_eq!(
                headers[1],
                EthtoolHeaderAttr::Flags(EthtoolHeaderFlags::OmitReply)
            );
        }
        other => panic!("unexpected header attr {other:?}"),
    }
    assert!(
        message
            .attrs
            .contains(&EthtoolAttr::Coalesce(EthtoolCoalesceAttr::RxUsecs(10)))
    );
    assert!(message.attrs.contains(&EthtoolAttr::Coalesce(
        EthtoolCoalesceAttr::UseAdaptiveRx(true)
    )));
    assert!(message.attrs.contains(&EthtoolAttr::Coalesce(
        EthtoolCoalesceAttr::TxMaxFramesIrq(20)
    )));
}

#[test]
fn ring_reply_parses_kernel_attributes() {
    let message = EthtoolMessage::new(
        EthtoolCmd::RingGetReply,
        vec![
            EthtoolAttr::Ring(EthtoolRingAttr::Header(vec![
                EthtoolHeaderAttr::DevIndex(7),
                EthtoolHeaderAttr::DevName("eth0".to_owned()),
            ])),
            EthtoolAttr::Ring(EthtoolRingAttr::Rx(256)),
            EthtoolAttr::Ring(EthtoolRingAttr::RxMax(4096)),
            EthtoolAttr::Ring(EthtoolRingAttr::RxJumbo(16)),
            EthtoolAttr::Ring(EthtoolRingAttr::RxJumboMax(32)),
            EthtoolAttr::Ring(EthtoolRingAttr::RxMini(8)),
            EthtoolAttr::Ring(EthtoolRingAttr::RxMiniMax(16)),
            EthtoolAttr::Ring(EthtoolRingAttr::Tx(512)),
            EthtoolAttr::Ring(EthtoolRingAttr::TxMax(8192)),
        ],
    );
    assert_eq!(
        reply_target(&message),
        Some((Some(7), Some("eth0".to_owned())))
    );
    let ring = parse_ring_config(&message).expect("ring config");
    assert_eq!(ring.rx, Some(256));
    assert_eq!(ring.rx_max, Some(4096));
    assert_eq!(ring.rx_jumbo, Some(16));
    assert_eq!(ring.rx_jumbo_max, Some(32));
    assert_eq!(ring.rx_mini, Some(8));
    assert_eq!(ring.rx_mini_max, Some(16));
    assert_eq!(ring.tx, Some(512));
    assert_eq!(ring.tx_max, Some(8192));
}

#[test]
fn ring_set_message_emits_only_settable_fields() {
    let config = EthtoolRingConfig {
        rx: Some(256),
        rx_max: Some(4096),
        rx_jumbo: Some(16),
        rx_mini: Some(8),
        tx: Some(512),
        ..Default::default()
    };
    let message = ring_set_message(LinkId::new(7), &config);
    assert_eq!(message.cmd, EthtoolCmd::RingSet);
    assert_eq!(message.attrs.len(), 5);
    assert!(message.attrs.contains(&EthtoolAttr::Ring(
        EthtoolRingAttr::Header(vec![
            EthtoolHeaderAttr::DevIndex(7),
            EthtoolHeaderAttr::Flags(EthtoolHeaderFlags::OmitReply),
        ])
    )));
    assert!(
        message
            .attrs
            .contains(&EthtoolAttr::Ring(EthtoolRingAttr::Rx(256)))
    );
    assert!(
        message
            .attrs
            .contains(&EthtoolAttr::Ring(EthtoolRingAttr::RxJumbo(16)))
    );
    assert!(
        message
            .attrs
            .contains(&EthtoolAttr::Ring(EthtoolRingAttr::RxMini(8)))
    );
    assert!(
        message
            .attrs
            .contains(&EthtoolAttr::Ring(EthtoolRingAttr::Tx(512)))
    );
}

#[test]
fn fec_reply_parses_auto_and_active_mode() {
    let message = EthtoolMessage::new(
        EthtoolCmd::FecGetReply,
        vec![
            EthtoolAttr::Fec(EthtoolFecAttr::Header(vec![
                EthtoolHeaderAttr::DevIndex(7),
                EthtoolHeaderAttr::DevName("eth0".to_owned()),
            ])),
            EthtoolAttr::Fec(EthtoolFecAttr::Auto(true)),
            EthtoolAttr::Fec(EthtoolFecAttr::Active(EthtoolFecMode::Baser)),
        ],
    );
    assert_eq!(
        reply_target(&message),
        Some((Some(7), Some("eth0".to_owned())))
    );
    let fec = parse_fec_config(&message).expect("FEC config");
    assert_eq!(fec.auto, Some(true));
    assert_eq!(fec.mode, Some(ZyriFecMode::Baser));

    for (kernel, zyri) in [
        (EthtoolFecMode::None, ZyriFecMode::Off),
        (EthtoolFecMode::Rs, ZyriFecMode::Rs),
        (EthtoolFecMode::Baser, ZyriFecMode::Baser),
        (EthtoolFecMode::Llrs, ZyriFecMode::Llrs),
    ] {
        let message = EthtoolMessage::new(
            EthtoolCmd::FecGetReply,
            vec![
                EthtoolAttr::Fec(EthtoolFecAttr::Header(vec![
                    EthtoolHeaderAttr::DevIndex(7),
                ])),
                EthtoolAttr::Fec(EthtoolFecAttr::Active(kernel)),
            ],
        );
        let fec = parse_fec_config(&message).expect("FEC config");
        assert_eq!(fec.mode, Some(zyri));
    }
}

#[test]
fn fec_set_message_encodes_mode_and_auto() {
    let config = EthtoolFecConfig {
        auto: Some(false),
        mode: Some(ZyriFecMode::Rs),
    };
    let message = fec_set_message(LinkId::new(7), &config);
    assert_eq!(message.cmd, EthtoolCmd::FecSet);
    assert_eq!(message.attrs.len(), 3);
    assert!(
        message
            .attrs
            .contains(&EthtoolAttr::Fec(EthtoolFecAttr::Header(vec![
                EthtoolHeaderAttr::DevIndex(7),
                EthtoolHeaderAttr::Flags(EthtoolHeaderFlags::OmitReply),
            ])))
    );
    assert!(
        message
            .attrs
            .contains(&EthtoolAttr::Fec(EthtoolFecAttr::Auto(false)))
    );
    let modes = message
        .attrs
        .iter()
        .find_map(|attr| match attr {
            EthtoolAttr::Fec(EthtoolFecAttr::Modes(bitset)) => Some(bitset),
            _ => None,
        })
        .expect("modes bitset");
    let EthtoolBitsetValue::Bits { bits, no_mask } = &modes.value else {
        panic!("expected verbose bitset: {modes:?}");
    };
    assert!(*no_mask);
    assert_eq!(bits.len(), 1);
    assert_eq!(bits[0].index, Some(u32::from(EthtoolFecMode::Rs)));
    assert!(bits[0].value);

    let auto_message = fec_set_message(
        LinkId::new(7),
        &EthtoolFecConfig {
            auto: Some(true),
            mode: Some(ZyriFecMode::Llrs),
        },
    );
    assert_eq!(auto_message.attrs.len(), 2);
    assert!(
        auto_message
            .attrs
            .contains(&EthtoolAttr::Fec(EthtoolFecAttr::Auto(true)))
    );
}
