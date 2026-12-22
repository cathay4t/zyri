// SPDX-License-Identifier: Apache-2.0

use wl_nl80211::{Nl80211Attr, Nl80211Command, Nl80211Message, Nl80211StaInfo};

use super::signal_dbm_from_message;

#[test]
fn station_signal_is_extracted_from_station_info() {
    let message = Nl80211Message::new(
        Nl80211Command::NewStation,
        vec![Nl80211Attr::StaInfo(vec![Nl80211StaInfo::Signal(-63)])],
    );
    assert_eq!(signal_dbm_from_message(&message), Some(-63));

    let message = Nl80211Message::new(Nl80211Command::NewStation, Vec::new());
    assert_eq!(signal_dbm_from_message(&message), None);
}
