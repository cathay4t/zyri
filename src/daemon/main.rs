// SPDX-License-Identifier: Apache-2.0

use std::{path::PathBuf, process::ExitCode};

use zyri_ipc::{DEFAULT_SOCKET_PATH, RestorePolicy};
use zyrid::{Daemon, DaemonConfig};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("zyrid: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), zyri::Error> {
    let mut socket_path = std::env::var_os("ZYRI_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH));
    let defaults = DaemonConfig::default();
    let mut state_directory = defaults.state_directory.clone();
    // SAFETY: geteuid has no preconditions and does not access memory.
    let mut config_directory = (unsafe { libc::geteuid() } == 0)
        .then(|| PathBuf::from(zyrid::DEFAULT_CONFIG_DIRECTORY));
    let mut restore_policy = defaults.restore_policy;
    let mut args = std::env::args_os().skip(1);
    while let Some(argument) = args.next() {
        match argument.to_str() {
            Some("--version") | Some("-V") => {
                println!("{}", zyrid::version_summary());
                return Ok(());
            }
            Some("--help") | Some("-h") => {
                println!(
                    "Usage: zyrid [--socket PATH] [--state-dir PATH] \
                     [--config-dir PATH] [--restore-policy \
                     degraded|fail-closed]\n\nRun the Zyri control daemon in \
                     the foreground."
                );
                return Ok(());
            }
            Some("--socket") => {
                let Some(path) = args.next() else {
                    return Err(invalid_argument("--socket requires a path"));
                };
                socket_path = PathBuf::from(path);
            }
            Some("--state-dir") => {
                let Some(path) = args.next() else {
                    return Err(invalid_argument(
                        "--state-dir requires a path",
                    ));
                };
                state_directory = PathBuf::from(path);
            }
            Some("--config-dir") => {
                let Some(path) = args.next() else {
                    return Err(invalid_argument(
                        "--config-dir requires a path",
                    ));
                };
                config_directory = Some(PathBuf::from(path));
            }
            Some("--restore-policy") => {
                let Some(value) = args.next() else {
                    return Err(invalid_argument(
                        "--restore-policy requires degraded or fail-closed",
                    ));
                };
                restore_policy = match value.to_str() {
                    Some("degraded") => RestorePolicy::Degraded,
                    Some("fail-closed") => RestorePolicy::FailClosed,
                    _ => {
                        return Err(invalid_argument(format!(
                            "invalid restore policy {value:?}"
                        )));
                    }
                };
            }
            _ => {
                return Err(invalid_argument(format!(
                    "unknown argument {argument:?}"
                )));
            }
        }
    }

    zyrid::install_signal_handlers().map_err(|error| {
        zyri::Error::from_io("install signal handlers", &error)
    })?;
    let daemon = Daemon::bind(
        DaemonConfig {
            socket_path: socket_path.clone(),
            state_directory,
            config_directory,
            restore_policy,
            ..DaemonConfig::default()
        },
        zyrid::enabled_features(),
    )?;
    println!(
        "{} listening on {}",
        zyrid::version_summary(),
        socket_path.display()
    );
    zyrid::notify_ready()?;
    let result = daemon.run();
    zyrid::notify_stopping();
    result
}

fn invalid_argument(message: impl Into<String>) -> zyri::Error {
    zyri::Error::new(
        zyri::ErrorCode::InvalidRequest,
        message,
        zyri::Retryability::Never,
    )
}
