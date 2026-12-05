// SPDX-License-Identifier: Apache-2.0

use std::sync::atomic::{AtomicBool, Ordering};

static SIGNAL_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Installs SIGINT and SIGTERM handlers for graceful foreground shutdown.
pub fn install_signal_handlers() -> std::io::Result<()> {
    SIGNAL_REQUESTED.store(false, Ordering::Release);
    install_signal(libc::SIGINT)?;
    install_signal(libc::SIGTERM)?;
    Ok(())
}

/// Returns whether SIGINT or SIGTERM requested daemon shutdown.
#[must_use]
pub fn signal_requested() -> bool {
    SIGNAL_REQUESTED.load(Ordering::Acquire)
}

fn install_signal(signal: libc::c_int) -> std::io::Result<()> {
    // SAFETY: the handler only performs a lock-free atomic store, which is
    // valid in an asynchronous signal context.
    let previous = unsafe {
        libc::signal(
            signal,
            handle_shutdown_signal as *const () as libc::sighandler_t,
        )
    };
    if previous == libc::SIG_ERR {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

extern "C" fn handle_shutdown_signal(_signal: libc::c_int) {
    SIGNAL_REQUESTED.store(true, Ordering::Release);
}
