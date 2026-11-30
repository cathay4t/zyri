use std::{path::PathBuf, process::ExitCode};

use zyri_proto::DEFAULT_SOCKET_PATH;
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

fn run() -> Result<(), zyri_model::Error> {
    let mut socket_path = std::env::var_os("ZYRI_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH));
    let mut args = std::env::args_os().skip(1);
    while let Some(argument) = args.next() {
        match argument.to_str() {
            Some("--version") | Some("-V") => {
                println!("{}", zyrid::version_summary());
                return Ok(());
            }
            Some("--help") | Some("-h") => {
                println!(
                    "Usage: zyrid [--socket PATH]\n\n\
                     Run the Zyri control daemon in the foreground."
                );
                return Ok(());
            }
            Some("--socket") => {
                let Some(path) = args.next() else {
                    return Err(invalid_argument("--socket requires a path"));
                };
                socket_path = PathBuf::from(path);
            }
            _ => {
                return Err(invalid_argument(format!(
                    "unknown argument {argument:?}"
                )));
            }
        }
    }

    zyrid::install_signal_handlers().map_err(|error| {
        zyri_model::Error::from_io("install signal handlers", &error)
    })?;
    let daemon = Daemon::bind(
        DaemonConfig {
            socket_path: socket_path.clone(),
            ..DaemonConfig::default()
        },
        zyrid::enabled_features(),
    )?;
    println!(
        "{} listening on {}",
        zyrid::version_summary(),
        socket_path.display()
    );
    daemon.run()
}

fn invalid_argument(message: impl Into<String>) -> zyri_model::Error {
    zyri_model::Error::new(
        zyri_model::ErrorCode::InvalidRequest,
        message,
        zyri_model::Retryability::Never,
    )
}
