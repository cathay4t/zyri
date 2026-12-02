// SPDX-License-Identifier: Apache-2.0

//! Minimal systemd readiness and shutdown notification support.
//!
//! The daemon avoids a libsystemd dependency by writing the documented
//! `sd_notify(3)` datagram directly to `$NOTIFY_SOCKET`.

use std::{
    env, io,
    os::{
        linux::net::SocketAddrExt,
        unix::{ffi::OsStrExt, net::UnixDatagram},
    },
    path::Path,
};

use zyri::Error;

/// Sends `READY=1` to the invoking service manager.
pub fn notify_ready() -> Result<(), Error> {
    notify("READY=1").map_err(|error| {
        Error::from_io("notify service manager readiness", &error)
    })
}

/// Sends `STOPPING=1` before graceful shutdown. Failures are best effort
/// because shutdown must continue even when the service manager is gone.
pub fn notify_stopping() {
    let _ = notify("STOPPING=1");
}

fn notify(message: &str) -> io::Result<()> {
    let Some(socket_path) = env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    let bytes = socket_path.as_bytes();
    let datagram = UnixDatagram::unbound()?;
    if let Some(abstract_name) = bytes.strip_prefix(b"@") {
        let address =
            std::os::unix::net::SocketAddr::from_abstract_name(abstract_name)?;
        datagram.send_to_addr(message.as_bytes(), &address)?;
    } else {
        datagram.send_to(message.as_bytes(), Path::new(&socket_path))?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "unit_tests/notify.rs"]
mod tests;
