#![forbid(unsafe_code)]

use std::{
    fs,
    path::PathBuf,
    process::ExitCode,
    time::{Duration, Instant},
};

use zyri_client::Client;
use zyri_model::{DesiredState, Error, ErrorCode, Retryability};
use zyri_proto::{
    Command, DEFAULT_REQUEST_DEADLINE_MS, JobId, MAX_FRAME_BYTES,
    MAX_REQUEST_DEADLINE_MS, ReplyPayload,
};

const DEFAULT_JOB_DEADLINE_MS: u64 = 30_000;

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
    if matches!(&options.command, Command::WaitForJob { .. })
        && (options.deadline_ms == 0
            || options.deadline_ms > MAX_REQUEST_DEADLINE_MS)
    {
        return Err(invalid_argument(format!(
            "wait deadline must be between 1 and {MAX_REQUEST_DEADLINE_MS} ms"
        )));
    }
    let mut client = Client::connect(&options.socket)?;
    let mut payload = match options.command {
        Command::WaitForJob { job_id } => {
            wait_for_job(&mut client, job_id, options.deadline_ms)?
        }
        command => client.execute(command, options.deadline_ms)?,
    };
    if let Some(wait_deadline_ms) = options.wait_after_start {
        let job_id = match &payload {
            ReplyPayload::Job { job } if !job.state.is_terminal() => job.id,
            _ => {
                return Err(invalid_argument(
                    "apply did not create a running job",
                ));
            }
        };
        payload = wait_for_job(&mut client, job_id, wait_deadline_ms)?;
    }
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
    wait_after_start: Option<u64>,
}

fn parse_args(
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<Option<Options>, Error> {
    let mut socket = Client::default_socket_path();
    let mut deadline_ms = DEFAULT_REQUEST_DEADLINE_MS;
    let mut wait_after_start = None;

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
        "apply" => {
            let (command, wait) = parse_apply_command(args)?;
            wait_after_start = wait;
            command
        }
        "show" => parse_show_command(args)?,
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
        wait_after_start,
    }))
}

fn parse_apply_command(
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<(Command, Option<u64>), Error> {
    let mut file = None;
    let mut wait = false;
    let mut job_deadline_ms = DEFAULT_JOB_DEADLINE_MS;
    while let Some(argument) = args.next() {
        match argument.to_str() {
            Some("--file") => {
                if file.is_some() {
                    return Err(invalid_argument(
                        "apply accepts one configuration file",
                    ));
                }
                file = Some(PathBuf::from(args.next().ok_or_else(|| {
                    invalid_argument("--file requires a path")
                })?));
            }
            Some("--wait") => wait = true,
            Some("--job-timeout-ms") => {
                let value = args.next().ok_or_else(|| {
                    invalid_argument("--job-timeout-ms requires a value")
                })?;
                job_deadline_ms = value
                    .to_str()
                    .ok_or_else(|| {
                        invalid_argument("job timeout must be UTF-8")
                    })?
                    .parse()
                    .map_err(|_| {
                        invalid_argument("job timeout must be an integer")
                    })?;
            }
            Some(value) => {
                return Err(invalid_argument(format!(
                    "unknown apply argument {value:?}"
                )));
            }
            None => return Err(invalid_argument("arguments must be UTF-8")),
        }
    }
    let file =
        file.ok_or_else(|| invalid_argument("apply requires --file PATH"))?;
    let metadata = fs::metadata(&file).map_err(|error| {
        Error::from_io(
            format!("inspect configuration {}", file.display()),
            &error,
        )
    })?;
    if metadata.len() > MAX_FRAME_BYTES as u64 {
        return Err(invalid_argument(format!(
            "configuration {} exceeds the {MAX_FRAME_BYTES}-byte limit",
            file.display()
        )));
    }
    let bytes = fs::read(&file).map_err(|error| {
        Error::from_io(format!("read configuration {}", file.display()), &error)
    })?;
    let configuration: DesiredState =
        zyri_proto::from_json(&bytes).map_err(|error| {
            invalid_argument(format!(
                "invalid configuration {}: {error}",
                file.display()
            ))
        })?;
    Ok((
        Command::Apply {
            configuration: Box::new(configuration),
            job_deadline_ms,
        },
        wait.then_some(job_deadline_ms),
    ))
}

fn wait_for_job(
    client: &mut Client,
    job_id: JobId,
    wait_deadline_ms: u64,
) -> Result<ReplyPayload, Error> {
    let deadline =
        Instant::now() + Duration::from_millis(wait_deadline_ms.max(1));
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::new(
                ErrorCode::Timeout,
                format!("waiting for job {job_id} exceeded its deadline"),
                Retryability::AfterDelay,
            ));
        }
        let request_ms = u64::try_from(remaining.as_millis())
            .unwrap_or(u64::MAX)
            .clamp(1, MAX_REQUEST_DEADLINE_MS);
        match client.execute(Command::WaitForJob { job_id }, request_ms) {
            Ok(payload) => {
                if matches!(
                    &payload,
                    ReplyPayload::Job { job } if job.state.is_terminal()
                ) {
                    return Ok(payload);
                }
            }
            Err(error)
                if error.code() == ErrorCode::Timeout
                    && remaining > Duration::from_millis(request_ms) => {}
            Err(error) => return Err(error),
        }
    }
}

fn parse_show_command(
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<Command, Error> {
    match args
        .next()
        .and_then(|value| value.to_str().map(str::to_owned))
    {
        Some(value) if value == "--config" => {
            require_no_arguments(args)?;
            Ok(Command::ShowConfig)
        }
        Some(value) => {
            Err(invalid_argument(format!("unknown show argument {value:?}")))
        }
        None => Err(invalid_argument("show requires --config")),
    }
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
        "Usage: zyri [--socket PATH] [--timeout-ms N] \
         COMMAND\n\nCommands:\nping                       Check daemon \
         connectivity\nstatus [--secrets] [--fresh]\nShow cached or freshly \
         queried state\ncapabilities               Show compiled and API \
         capabilities\njobs                       List jobs\njob status \
         [--wait] ID     Show job status or wait for completion\napply --file \
         PATH [--wait] [--job-timeout-ms N]\nApply a JSON desired \
         configuration (root)\nshow --config              Show the current \
         durable configuration\ncancel ID                  Cancel a queued or \
         running job (root)"
    );
}

fn invalid_argument(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}
