// SPDX-License-Identifier: Apache-2.0

//! On-demand live station signal query.
//!
//! Shuli's published interface snapshot carries the signal measured when the
//! BSS was selected. Polling the station continuously for status would waste
//! power, so query the kernel only for the one status request that needs it.

use std::collections::BTreeMap;

use futures_util::TryStreamExt;
use wl_nl80211::{Nl80211Attr, Nl80211Handle, Nl80211Message, Nl80211StaInfo};

/// One connected interface whose live signal should be queried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SignalQuery {
    pub interface: String,
    pub if_index: u32,
    pub bssid: [u8; 6],
}

/// Lazily creates one request-only nl80211 connection for status queries.
#[derive(Default)]
pub(crate) struct SignalQuerier {
    handle: Option<Nl80211Handle>,
}

impl SignalQuerier {
    /// Returns the live signal (dBm) for every station that answered.
    pub(crate) async fn query(
        &mut self,
        requests: &[SignalQuery],
    ) -> BTreeMap<String, i32> {
        let mut signals = BTreeMap::new();
        if requests.is_empty() {
            return signals;
        }
        let handle = self.ensure_handle().await.cloned();
        let Some(handle) = handle else {
            return signals;
        };
        for request in requests {
            if let Some(signal_dbm) =
                station_signal_dbm(&handle, request.if_index, request.bssid)
                    .await
            {
                signals.insert(request.interface.clone(), signal_dbm);
            }
        }
        signals
    }

    async fn ensure_handle(&mut self) -> Option<&Nl80211Handle> {
        if self.handle.is_none() {
            match wl_nl80211::new_connection() {
                Ok((connection, handle, _)) => {
                    tokio::spawn(connection);
                    self.handle = Some(handle);
                }
                Err(error) => {
                    log::debug!(
                        "cannot create nl80211 connection for station signal \
                         query: {error}"
                    );
                    return None;
                }
            }
        }
        self.handle.as_ref()
    }
}

async fn station_signal_dbm(
    handle: &Nl80211Handle,
    if_index: u32,
    bssid: [u8; 6],
) -> Option<i32> {
    let mut stream = handle.station().get(if_index, bssid).execute().await;
    loop {
        match stream.try_next().await {
            Ok(Some(message)) => {
                if let Some(signal_dbm) =
                    signal_dbm_from_message(&message.payload)
                {
                    return Some(signal_dbm);
                }
            }
            Ok(None) => return None,
            Err(error) => {
                log::debug!(
                    "failed to query station signal on if_index {if_index}: \
                     {error}"
                );
                return None;
            }
        }
    }
}

pub(crate) fn signal_dbm_from_message(message: &Nl80211Message) -> Option<i32> {
    message.attributes.iter().find_map(|attr| {
        let Nl80211Attr::StaInfo(infos) = attr else {
            return None;
        };
        infos.iter().find_map(|info| {
            let Nl80211StaInfo::Signal(dbm) = info else {
                return None;
            };
            Some(i32::from(*dbm))
        })
    })
}

#[cfg(test)]
#[path = "../unit_tests/wifi/signal.rs"]
mod tests;
