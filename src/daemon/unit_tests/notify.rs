// SPDX-License-Identifier: Apache-2.0

use std::{
    os::unix::net::UnixDatagram, path::PathBuf, sync::Mutex, time::Duration,
};

use super::{notify_ready, notify_stopping};

static ENVIRONMENT: Mutex<()> = Mutex::new(());

struct NotifySocket {
    path: PathBuf,
    datagram: UnixDatagram,
}

impl NotifySocket {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir()
            .join(format!("zyri-notify-{}-{name}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let datagram = UnixDatagram::bind(&path).expect("bind notify socket");
        datagram
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set read timeout");
        Self { path, datagram }
    }

    fn receive(&self) -> String {
        let mut buffer = [0_u8; 256];
        let length = self.datagram.recv(&mut buffer).expect("receive notify");
        String::from_utf8(buffer[..length].to_vec()).expect("UTF-8 notify")
    }
}

impl Drop for NotifySocket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[test]
fn readiness_and_stopping_messages_are_sent() {
    let _guard = ENVIRONMENT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let socket = NotifySocket::new("messages");
    // SAFETY: this test serializes NOTIFY_SOCKET mutations with a mutex.
    unsafe { std::env::set_var("NOTIFY_SOCKET", &socket.path) };

    notify_ready().expect("notify ready");
    assert_eq!(socket.receive(), "READY=1");
    notify_stopping();
    assert_eq!(socket.receive(), "STOPPING=1");

    // SAFETY: this test serializes NOTIFY_SOCKET mutations with a mutex.
    unsafe { std::env::remove_var("NOTIFY_SOCKET") };
}

#[test]
fn absent_notification_socket_is_a_no_op() {
    let _guard = ENVIRONMENT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // SAFETY: this test serializes NOTIFY_SOCKET mutations with a mutex.
    unsafe { std::env::remove_var("NOTIFY_SOCKET") };
    notify_ready().expect("notify without socket");
    notify_stopping();
}
