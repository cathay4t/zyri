// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

use std::{
    fs,
    io::{self, IsTerminal, Write},
    path::PathBuf,
    process::ExitCode,
    time::{Duration, Instant},
};

use zyri_client::Client;
use zyri_model::{Error, ErrorCode, Retryability};
use zyri_proto::{
    Command, DEFAULT_REQUEST_DEADLINE_MS, JobId, JobState, MAX_FRAME_BYTES,
    MAX_REQUEST_DEADLINE_MS, ReplyPayload,
};

const DEFAULT_JOB_DEADLINE_MS: u64 = 30_000;
const DEFAULT_WIFI_CONNECT_DEADLINE_MS: u64 = 120_000;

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
    let Options {
        socket,
        deadline_ms,
        command,
        wait_after_start,
        output_mode,
    } = options;
    let mut client = Client::connect(&socket)?;
    let mut payload = match command {
        Command::WaitForJob { job_id } => {
            wait_for_job(&mut client, job_id, deadline_ms)?
        }
        command => client.execute(command, deadline_ms)?,
    };
    if let Some(wait_deadline_ms) = wait_after_start {
        match &payload {
            ReplyPayload::Job { job } if !job.state.is_terminal() => {
                payload = wait_for_job(&mut client, job.id, wait_deadline_ms)?;
            }
            ReplyPayload::Job { .. } => {}
            _ => {
                return Err(invalid_argument(
                    "command did not create a running job",
                ));
            }
        }
    }
    match output_mode {
        OutputMode::Json => {
            let json =
                zyri_proto::to_json_pretty(&payload).map_err(|error| {
                    invalid_argument(format!("serialize reply: {error}"))
                })?;
            println!("{json}");
            Ok(())
        }
        OutputMode::ShowRunning => {
            let ReplyPayload::RunningState { state } = payload else {
                return Err(invalid_argument(
                    "daemon returned an unexpected show reply",
                ));
            };
            print!("{}", zyri_proto::network_state_to_yaml(&state)?);
            Ok(())
        }
        OutputMode::ShowConfig => {
            let ReplyPayload::DesiredConfiguration { configuration, .. } =
                payload
            else {
                return Err(invalid_argument(
                    "daemon returned an unexpected configuration reply",
                ));
            };
            let state = configuration.map_or_else(
                zyri_proto::NetworkState::empty,
                |configuration| *configuration,
            );
            print!("{}", zyri_proto::network_state_to_yaml(&state)?);
            Ok(())
        }
        OutputMode::WifiScan { yaml } => {
            let ReplyPayload::WifiScan {
                results,
                active_ssids,
            } = payload
            else {
                return Err(invalid_argument(
                    "daemon returned an unexpected Wi-Fi scan reply",
                ));
            };
            if yaml {
                print!("{}", zyri_proto::wifi_scan_results_to_yaml(&results)?);
            } else {
                print!(
                    "{}",
                    zyri_proto::format_wifi_scan_table(&results, &active_ssids,)
                );
            }
            Ok(())
        }
        OutputMode::WifiControl => {
            let ReplyPayload::WifiControl { enabled } = payload else {
                return Err(invalid_argument(
                    "daemon returned an unexpected Wi-Fi control reply",
                ));
            };
            println!("WIFI is {}", if enabled { "on" } else { "off" });
            Ok(())
        }
        OutputMode::WifiConnect => {
            let ReplyPayload::Job { job } = payload else {
                return Err(invalid_argument(
                    "daemon returned an unexpected Wi-Fi connect reply",
                ));
            };
            if job.state == JobState::Succeeded {
                Ok(())
            } else {
                let state = job.state;
                Err(job.error.unwrap_or_else(|| {
                    Error::new(
                        ErrorCode::AuthenticationFailed,
                        format!(
                            "Wi-Fi connection job ended in state {state:?}"
                        ),
                        Retryability::AfterExternalChange,
                    )
                }))
            }
        }
    }
}

#[derive(Debug)]
struct Options {
    socket: PathBuf,
    deadline_ms: u64,
    command: Command,
    wait_after_start: Option<u64>,
    output_mode: OutputMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputMode {
    Json,
    ShowRunning,
    ShowConfig,
    WifiScan { yaml: bool },
    WifiControl,
    WifiConnect,
}

fn parse_args(
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<Option<Options>, Error> {
    let mut socket = Client::default_socket_path();
    let mut deadline_ms = DEFAULT_REQUEST_DEADLINE_MS;
    let mut deadline_explicit = false;
    let mut wait_after_start = None;
    let mut output_mode = OutputMode::Json;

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
                deadline_explicit = true;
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
        "show" => {
            let (command, mode) = parse_show_command(args)?;
            output_mode = mode;
            command
        }
        "wifi" => {
            let (command, wait, mode) = parse_wifi_command(args)?;
            wait_after_start = wait;
            output_mode = mode;
            command
        }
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
    if !deadline_explicit
        && matches!(&command, Command::WifiScan { dump: false, .. })
    {
        deadline_ms = MAX_REQUEST_DEADLINE_MS;
    }
    Ok(Some(Options {
        socket,
        deadline_ms,
        command,
        wait_after_start,
        output_mode,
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
                job_deadline_ms = parse_u64(value.to_str(), "job timeout")?;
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
    let configuration = String::from_utf8(bytes).map_err(|error| {
        invalid_argument(format!(
            "configuration {} is not UTF-8 YAML: {error}",
            file.display()
        ))
    })?;
    Ok((
        Command::Apply {
            configuration,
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
) -> Result<(Command, OutputMode), Error> {
    match args
        .next()
        .and_then(|value| value.to_str().map(str::to_owned))
    {
        Some(value) if value == "--config" => {
            require_no_arguments(args)?;
            Ok((Command::ShowConfig, OutputMode::ShowConfig))
        }
        Some(value) if value == "--running" => {
            require_no_arguments(args)?;
            Ok((Command::ShowRunning, OutputMode::ShowRunning))
        }
        Some(value) => {
            Err(invalid_argument(format!("unknown show argument {value:?}")))
        }
        None => Ok((Command::ShowRunning, OutputMode::ShowRunning)),
    }
}

fn parse_wifi_command(
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<(Command, Option<u64>, OutputMode), Error> {
    let Some(subcommand) = args.next() else {
        return Ok((
            Command::WifiScan {
                interface: None,
                hidden_ssids: Vec::new(),
                dump: true,
            },
            None,
            OutputMode::WifiScan { yaml: false },
        ));
    };
    let Some(subcommand) = subcommand.to_str() else {
        return Err(invalid_argument("Wi-Fi arguments must be UTF-8"));
    };
    match subcommand {
        "scan" | "s" => {
            let mut interface = None;
            let mut yaml = false;
            let mut hidden_ssids = Vec::new();
            while let Some(argument) = args.next() {
                match argument.to_str() {
                    Some("-y" | "--yaml") => yaml = true,
                    Some("--with-hidden") => {
                        let value = args.next().ok_or_else(|| {
                            invalid_argument("--with-hidden requires an SSID")
                        })?;
                        hidden_ssids.push(
                            value
                                .to_str()
                                .ok_or_else(|| {
                                    invalid_argument("SSID must be UTF-8")
                                })?
                                .to_owned(),
                        );
                    }
                    Some(value) if !value.starts_with('-') => {
                        if interface.is_some() {
                            return Err(invalid_argument(
                                "wifi scan accepts one interface",
                            ));
                        }
                        interface = Some(value.to_owned());
                    }
                    Some(value) => {
                        return Err(invalid_argument(format!(
                            "unknown wifi scan argument {value:?}"
                        )));
                    }
                    None => {
                        return Err(invalid_argument(
                            "Wi-Fi arguments must be UTF-8",
                        ));
                    }
                }
            }
            Ok((
                Command::WifiScan {
                    interface,
                    hidden_ssids,
                    dump: false,
                },
                None,
                OutputMode::WifiScan { yaml },
            ))
        }
        "connect" | "c" => {
            let ssid = args.next().ok_or_else(|| {
                invalid_argument("wifi connect requires an SSID")
            })?;
            let ssid = ssid
                .to_str()
                .ok_or_else(|| invalid_argument("SSID must be UTF-8"))?
                .to_owned();
            let mut no_pass = false;
            let mut hidden = false;
            let mut job_deadline_ms = DEFAULT_WIFI_CONNECT_DEADLINE_MS;
            while let Some(argument) = args.next() {
                match argument.to_str() {
                    Some("--no-pass") => no_pass = true,
                    Some("--hidden") => hidden = true,
                    Some("--job-timeout-ms") => {
                        let value = args.next().ok_or_else(|| {
                            invalid_argument(
                                "--job-timeout-ms requires a value",
                            )
                        })?;
                        job_deadline_ms =
                            parse_u64(value.to_str(), "job timeout")?;
                    }
                    Some(value) => {
                        return Err(invalid_argument(format!(
                            "unknown wifi connect argument {value:?}"
                        )));
                    }
                    None => {
                        return Err(invalid_argument(
                            "Wi-Fi arguments must be UTF-8",
                        ));
                    }
                }
            }
            let password = if no_pass { None } else { Some(getpass()?) };
            Ok((
                Command::WifiConnect {
                    ssid,
                    password,
                    hidden,
                    job_deadline_ms,
                },
                Some(job_deadline_ms),
                OutputMode::WifiConnect,
            ))
        }
        "off" | "down" => {
            require_no_arguments(args)?;
            Ok((
                Command::WifiControl { enabled: false },
                None,
                OutputMode::WifiControl,
            ))
        }
        "on" | "up" => {
            require_no_arguments(args)?;
            Ok((
                Command::WifiControl { enabled: true },
                None,
                OutputMode::WifiControl,
            ))
        }
        subcommand => Err(invalid_argument(format!(
            "unknown wifi subcommand {subcommand:?}"
        ))),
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

fn parse_u64(value: Option<&str>, name: &str) -> Result<u64, Error> {
    value
        .ok_or_else(|| invalid_argument(format!("{name} must be UTF-8")))?
        .parse()
        .map_err(|_| invalid_argument(format!("{name} must be an integer")))
}

fn getpass() -> Result<String, Error> {
    let terminal = io::stdin().is_terminal();
    if terminal {
        let _ = std::process::Command::new("stty")
            .args(["-echo", "echonl"])
            .status();
    }
    let result = (|| {
        print!("Please input password: ");
        io::stdout()
            .flush()
            .map_err(|error| Error::from_io("write password prompt", &error))?;
        let mut password = String::new();
        io::stdin()
            .read_line(&mut password)
            .map_err(|error| Error::from_io("read password", &error))?;
        if password.ends_with('\n') {
            password.pop();
        }
        if password.ends_with('\r') {
            password.pop();
        }
        Ok(password)
    })();
    if terminal {
        let _ = std::process::Command::new("stty").arg("echo").status();
    }
    result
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
         queried status\ncapabilities               Show compiled and API \
         capabilities\njobs                       List jobs\njob status \
         [--wait] ID     Show job status or wait for completion\napply --file \
         PATH [--wait] [--job-timeout-ms N]\nApply a YAML network \
         configuration (root)\nshow [--running]           Show running \
         network state as YAML\nshow --config              Show durable \
         configuration as YAML\nwifi                       Dump cached Wi-Fi \
         scan results\nwifi scan [IFACE] [-y] [--with-hidden SSID]\nActively \
         scan Wi-Fi networks (root)\nwifi connect SSID [--no-pass] \
         [--hidden]\nConnect Wi-Fi (root)\nwifi off|on                Disable \
         or enable Wi-Fi (root)\ncancel ID                  Cancel a queued \
         or running job (root)"
    );
}

fn invalid_argument(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use zyri_proto::{Command, MAX_REQUEST_DEADLINE_MS};

    use super::{OutputMode, parse_args};

    fn options(arguments: &[&str]) -> super::Options {
        parse_args(arguments.iter().map(OsString::from))
            .expect("parse arguments")
            .expect("command options")
    }

    #[test]
    fn show_defaults_to_running_yaml() {
        let options = options(&["show"]);
        assert_eq!(options.command, Command::ShowRunning);
        assert_eq!(options.output_mode, OutputMode::ShowRunning);
    }

    #[test]
    fn show_config_uses_yaml_output() {
        let options = options(&["show", "--config"]);
        assert_eq!(options.command, Command::ShowConfig);
        assert_eq!(options.output_mode, OutputMode::ShowConfig);
    }

    #[test]
    fn wifi_without_subcommand_dumps_kernel_scan_results() {
        let options = options(&["wifi"]);
        assert_eq!(
            options.command,
            Command::WifiScan {
                interface: None,
                hidden_ssids: Vec::new(),
                dump: true,
            }
        );
        assert_eq!(options.output_mode, OutputMode::WifiScan { yaml: false });
    }

    #[test]
    fn wifi_scan_accepts_yaml_and_interface() {
        let options = options(&["wifi", "scan", "wlan0", "-y"]);
        assert_eq!(
            options.command,
            Command::WifiScan {
                interface: Some("wlan0".to_owned()),
                hidden_ssids: Vec::new(),
                dump: false,
            }
        );
        assert_eq!(options.output_mode, OutputMode::WifiScan { yaml: true });
        assert_eq!(options.deadline_ms, MAX_REQUEST_DEADLINE_MS);
    }

    #[test]
    fn wifi_on_and_off_map_to_control() {
        let off = options(&["wifi", "down"]);
        assert_eq!(off.command, Command::WifiControl { enabled: false });
        assert_eq!(off.output_mode, OutputMode::WifiControl);

        let on = options(&["wifi", "up"]);
        assert_eq!(on.command, Command::WifiControl { enabled: true });
    }
}
