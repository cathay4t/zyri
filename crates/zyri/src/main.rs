#![forbid(unsafe_code)]

use std::{path::PathBuf, process::ExitCode};

use zyri_client::Client;
use zyri_model::{Error, ErrorCode, Retryability};
use zyri_proto::{Command, DEFAULT_REQUEST_DEADLINE_MS, JobId};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("zyri: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Error> {
    let Some(options) = parse_args(std::env::args_os().skip(1))? else {
        return Ok(());
    };
    let mut client = Client::connect(&options.socket)?;
    let payload = client.execute(options.command, options.deadline_ms)?;
    let json = zyri_proto::to_json_pretty(&payload).map_err(|error| {
        invalid_argument(format!("serialize reply: {error}"))
    })?;
    println!("{json}");
    Ok(())
}

#[derive(Debug)]
struct Options {
    socket: PathBuf,
    deadline_ms: u64,
    command: Command,
}

fn parse_args(
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<Option<Options>, Error> {
    let mut socket = Client::default_socket_path();
    let mut deadline_ms = DEFAULT_REQUEST_DEADLINE_MS;

    let command = loop {
        let Some(argument) = args.next() else {
            print_help();
            return Err(invalid_argument("a command is required"));
        };
        let Some(argument) = argument.to_str() else {
            return Err(invalid_argument("arguments must be valid UTF-8"));
        };
        match argument {
            "--socket" => {
                socket = PathBuf::from(args.next().ok_or_else(|| {
                    invalid_argument("--socket requires a path")
                })?);
            }
            "--timeout-ms" => {
                let value = args.next().ok_or_else(|| {
                    invalid_argument("--timeout-ms requires a value")
                })?;
                deadline_ms = value
                    .to_str()
                    .ok_or_else(|| invalid_argument("timeout must be UTF-8"))?
                    .parse()
                    .map_err(|_| {
                        invalid_argument("timeout must be an integer")
                    })?;
            }
            "--version" | "-V" => {
                println!(
                    "zyri {} (protocol {}, model {})",
                    env!("CARGO_PKG_VERSION"),
                    zyri_client::protocol_version(),
                    zyri_client::model_contract_version()
                );
                return Ok(None);
            }
            "--help" | "-h" => {
                print_help();
                return Ok(None);
            }
            command => break command.to_owned(),
        }
    };

    let command = match command.as_str() {
        "ping" => Command::Ping,
        "status" => {
            let mut include_secrets = false;
            let mut fresh = false;
            for argument in args {
                match argument.to_str() {
                    Some("--secrets") => include_secrets = true,
                    Some("--fresh") => fresh = true,
                    _ => {
                        return Err(invalid_argument(format!(
                            "unknown status argument {argument:?}"
                        )));
                    }
                }
            }
            Command::Status {
                include_secrets,
                fresh,
            }
        }
        "capabilities" => {
            require_no_arguments(args)?;
            Command::Capabilities
        }
        "jobs" => {
            require_no_arguments(args)?;
            Command::Jobs
        }
        "job" => parse_job_command(args)?,
        "cancel" => {
            let id = parse_job_id(&mut args, "cancel")?;
            require_no_arguments(args)?;
            Command::Cancel { job_id: id }
        }
        _ => {
            return Err(invalid_argument(format!(
                "unknown command {command:?}; run `zyri --help`"
            )));
        }
    };
    Ok(Some(Options {
        socket,
        deadline_ms,
        command,
    }))
}

fn parse_job_command(
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<Command, Error> {
    match args
        .next()
        .and_then(|value| value.to_str().map(str::to_owned))
    {
        Some(action) if action == "status" => {
            let mut wait = false;
            let mut id = None;
            for argument in args {
                match argument.to_str() {
                    Some("--wait") => wait = true,
                    Some(value) => {
                        if id.is_some() {
                            return Err(invalid_argument(
                                "job status accepts one job ID",
                            ));
                        }
                        id = Some(value.parse::<JobId>().map_err(|_| {
                            invalid_argument(format!(
                                "invalid job ID {value:?}"
                            ))
                        })?);
                    }
                    None => {
                        return Err(invalid_argument("job ID must be UTF-8"));
                    }
                }
            }
            let job_id = id
                .ok_or_else(|| invalid_argument("job status requires an ID"))?;
            if wait {
                Ok(Command::WaitForJob { job_id })
            } else {
                Ok(Command::JobStatus { job_id })
            }
        }
        Some(action) => {
            Err(invalid_argument(format!("unknown job command {action:?}")))
        }
        None => Err(invalid_argument("job requires a subcommand")),
    }
}

fn parse_job_id(
    args: &mut impl Iterator<Item = std::ffi::OsString>,
    command: &str,
) -> Result<JobId, Error> {
    let value = args.next().ok_or_else(|| {
        invalid_argument(format!("{command} requires a job ID"))
    })?;
    let value = value
        .to_str()
        .ok_or_else(|| invalid_argument("job ID must be UTF-8"))?;
    value
        .parse()
        .map_err(|_| invalid_argument(format!("invalid job ID {value:?}")))
}

fn require_no_arguments(
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<(), Error> {
    if let Some(argument) = args.next() {
        Err(invalid_argument(format!(
            "unexpected argument {argument:?}"
        )))
    } else {
        Ok(())
    }
}

fn print_help() {
    println!(
        "Usage: zyri [--socket PATH] [--timeout-ms N] COMMAND\n\n\
         Commands:\n\
           ping                       Check daemon connectivity\n\
           status [--secrets] [--fresh]\n\
                                      Show cached or freshly queried state\n\
           capabilities               Show compiled and API capabilities\n\
           jobs                       List jobs\n\
           job status [--wait] ID     Show job status or wait for completion\n\
           cancel ID                  Cancel a queued or running job (root)"
    );
}

fn invalid_argument(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}
