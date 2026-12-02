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
    args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<Option<Options>, Error> {
    let mut arguments = Vec::new();
    arguments.push(std::ffi::OsString::from("zyri"));
    arguments.extend(args);
    let matches = match cli().try_get_matches_from(arguments) {
        Ok(matches) => matches,
        Err(error)
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp
                    | clap::error::ErrorKind::DisplayVersion
                    | clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
            ) =>
        {
            let _ = error.print();
            return Ok(None);
        }
        Err(error) => return Err(invalid_argument(error.to_string())),
    };
    let socket = matches
        .get_one::<PathBuf>("socket")
        .cloned()
        .unwrap_or_else(Client::default_socket_path);
    let deadline_explicit = matches.value_source("timeout-ms")
        == Some(clap::parser::ValueSource::CommandLine);
    let mut deadline_ms = matches
        .get_one::<u64>("timeout-ms")
        .copied()
        .unwrap_or(DEFAULT_REQUEST_DEADLINE_MS);
    let mut wait_after_start = None;
    let mut output_mode = OutputMode::Json;

    let (name, matches) =
        matches.subcommand().expect("clap requires a subcommand");
    let command = match name {
        "ping" => Command::Ping,
        "status" => Command::Status {
            include_secrets: matches.get_flag("secrets"),
            fresh: matches.get_flag("fresh"),
        },
        "capabilities" => Command::Capabilities,
        "jobs" => Command::Jobs,
        "job" => {
            let (name, matches) =
                matches.subcommand().expect("clap requires job subcommand");
            debug_assert_eq!(name, "status");
            let job_id = *matches
                .get_one::<JobId>("job-id")
                .expect("clap requires job ID");
            if matches.get_flag("wait") {
                Command::WaitForJob { job_id }
            } else {
                Command::JobStatus { job_id }
            }
        }
        "apply" => {
            let (configuration, job_deadline_ms) = load_apply_configuration(
                matches
                    .get_one::<PathBuf>("file")
                    .expect("clap requires apply file"),
                matches
                    .get_one::<u64>("job-timeout-ms")
                    .copied()
                    .unwrap_or(DEFAULT_JOB_DEADLINE_MS),
            )?;
            if matches.get_flag("wait") {
                wait_after_start = Some(job_deadline_ms);
            }
            Command::Apply {
                configuration,
                job_deadline_ms,
            }
        }
        "show" => {
            if matches.get_flag("config") {
                output_mode = OutputMode::ShowConfig;
                Command::ShowConfig
            } else {
                output_mode = OutputMode::ShowRunning;
                Command::ShowRunning
            }
        }
        "wifi" => match matches.subcommand() {
            None => {
                output_mode = OutputMode::WifiScan { yaml: false };
                Command::WifiScan {
                    interface: None,
                    hidden_ssids: Vec::new(),
                    dump: true,
                }
            }
            Some(("scan", matches)) => {
                output_mode = OutputMode::WifiScan {
                    yaml: matches.get_flag("yaml"),
                };
                Command::WifiScan {
                    interface: matches.get_one::<String>("interface").cloned(),
                    hidden_ssids: matches
                        .get_many::<String>("with-hidden")
                        .map(|values| values.cloned().collect())
                        .unwrap_or_default(),
                    dump: false,
                }
            }
            Some(("connect", matches)) => {
                let job_deadline_ms = matches
                    .get_one::<u64>("job-timeout-ms")
                    .copied()
                    .unwrap_or(DEFAULT_WIFI_CONNECT_DEADLINE_MS);
                let ssid = matches
                    .get_one::<String>("ssid")
                    .expect("clap requires SSID")
                    .clone();
                let password = if matches.get_flag("no-pass") {
                    None
                } else {
                    Some(getpass()?)
                };
                output_mode = OutputMode::WifiConnect;
                wait_after_start = Some(job_deadline_ms);
                Command::WifiConnect {
                    ssid,
                    password,
                    hidden: matches.get_flag("hidden"),
                    job_deadline_ms,
                }
            }
            Some(("off", _)) => {
                output_mode = OutputMode::WifiControl;
                Command::WifiControl { enabled: false }
            }
            Some(("on", _)) => {
                output_mode = OutputMode::WifiControl;
                Command::WifiControl { enabled: true }
            }
            Some((name, _)) => {
                return Err(invalid_argument(format!(
                    "unknown wifi subcommand {name:?}"
                )));
            }
        },
        "cancel" => Command::Cancel {
            job_id: *matches.get_one::<JobId>("job-id").expect("job ID"),
        },
        name => {
            return Err(invalid_argument(format!(
                "unknown command {name:?}; run `zyri --help`"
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

fn cli() -> clap::Command {
    clap::Command::new("zyri")
        .about("Zyri network management CLI")
        .version(cli_version())
        .subcommand_required(true)
        .arg_required_else_help(true)
        .arg(
            clap::Arg::new("socket")
                .long("socket")
                .value_name("PATH")
                .value_parser(clap::value_parser!(PathBuf))
                .global(true)
                .help("Control socket path"),
        )
        .arg(
            clap::Arg::new("timeout-ms")
                .long("timeout-ms")
                .value_name("N")
                .value_parser(clap::value_parser!(u64))
                .global(true)
                .help("Request deadline in milliseconds"),
        )
        .subcommand(clap::Command::new("ping").about("Check daemon connection"))
        .subcommand(
            clap::Command::new("status")
                .about("Show daemon status")
                .arg(
                    clap::Arg::new("secrets")
                        .long("secrets")
                        .action(clap::ArgAction::SetTrue)
                        .help("Include authorized secret material"),
                )
                .arg(
                    clap::Arg::new("fresh")
                        .long("fresh")
                        .action(clap::ArgAction::SetTrue)
                        .help("Query the kernel instead of using cached state"),
                ),
        )
        .subcommand(
            clap::Command::new("capabilities")
                .about("Show compiled and API capabilities"),
        )
        .subcommand(clap::Command::new("jobs").about("List jobs"))
        .subcommand(
            clap::Command::new("job")
                .about("Inspect one job")
                .subcommand_required(true)
                .subcommand(
                    clap::Command::new("status")
                        .about("Show job status or wait for completion")
                        .arg(
                            clap::Arg::new("job-id")
                                .required(true)
                                .value_parser(parse_job_id_value)
                                .help("Job identifier"),
                        )
                        .arg(
                            clap::Arg::new("wait")
                                .long("wait")
                                .action(clap::ArgAction::SetTrue)
                                .help("Wait for the job to finish"),
                        ),
                ),
        )
        .subcommand(
            clap::Command::new("apply")
                .visible_alias("a")
                .about("Apply a YAML network configuration")
                .arg(
                    clap::Arg::new("file")
                        .long("file")
                        .value_name("PATH")
                        .required(true)
                        .value_parser(clap::value_parser!(PathBuf))
                        .help("Network state YAML file"),
                )
                .arg(
                    clap::Arg::new("wait")
                        .long("wait")
                        .action(clap::ArgAction::SetTrue)
                        .help("Wait for the apply job to finish"),
                )
                .arg(
                    clap::Arg::new("job-timeout-ms")
                        .long("job-timeout-ms")
                        .value_name("N")
                        .value_parser(clap::value_parser!(u64))
                        .help("Apply job deadline in milliseconds"),
                ),
        )
        .subcommand(
            clap::Command::new("show")
                .visible_alias("s")
                .about("Show network state")
                .arg(
                    clap::Arg::new("running")
                        .long("running")
                        .action(clap::ArgAction::SetTrue)
                        .conflicts_with("config")
                        .help("Show running state (default)"),
                )
                .arg(
                    clap::Arg::new("config")
                        .long("config")
                        .action(clap::ArgAction::SetTrue)
                        .help("Show durable configuration"),
                ),
        )
        .subcommand(wifi_command())
        .subcommand(
            clap::Command::new("cancel")
                .about("Cancel a queued or running job")
                .arg(
                    clap::Arg::new("job-id")
                        .required(true)
                        .value_parser(parse_job_id_value)
                        .help("Job identifier"),
                ),
        )
}

fn wifi_command() -> clap::Command {
    clap::Command::new("wifi")
        .about("Query or control Wi-Fi")
        .subcommand(
            clap::Command::new("scan")
                .visible_alias("s")
                .about("Actively scan Wi-Fi networks")
                .arg(
                    clap::Arg::new("interface")
                        .value_name("IFACE")
                        .help("Wi-Fi interface to scan"),
                )
                .arg(
                    clap::Arg::new("yaml")
                        .short('y')
                        .long("yaml")
                        .action(clap::ArgAction::SetTrue)
                        .help("Emit YAML instead of a table"),
                )
                .arg(
                    clap::Arg::new("with-hidden")
                        .long("with-hidden")
                        .value_name("SSID")
                        .action(clap::ArgAction::Append)
                        .help("Also probe a hidden SSID"),
                ),
        )
        .subcommand(
            clap::Command::new("connect")
                .visible_alias("c")
                .about("Connect to a Wi-Fi network")
                .arg(clap::Arg::new("ssid").required(true).help("Wi-Fi SSID"))
                .arg(
                    clap::Arg::new("no-pass")
                        .long("no-pass")
                        .action(clap::ArgAction::SetTrue)
                        .help("Do not prompt for a password"),
                )
                .arg(
                    clap::Arg::new("hidden")
                        .long("hidden")
                        .action(clap::ArgAction::SetTrue)
                        .help("Mark the SSID as hidden"),
                )
                .arg(
                    clap::Arg::new("job-timeout-ms")
                        .long("job-timeout-ms")
                        .value_name("N")
                        .value_parser(clap::value_parser!(u64))
                        .help("Connection job deadline in milliseconds"),
                ),
        )
        .subcommand(
            clap::Command::new("off")
                .visible_alias("down")
                .about("Disable Wi-Fi"),
        )
        .subcommand(
            clap::Command::new("on")
                .visible_alias("up")
                .about("Enable Wi-Fi"),
        )
}

fn cli_version() -> &'static str {
    static VERSION: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    VERSION.get_or_init(|| {
        format!(
            "{} (protocol {}, model {})",
            env!("CARGO_PKG_VERSION"),
            zyri_client::protocol_version(),
            zyri_client::model_contract_version()
        )
    })
}

fn parse_job_id_value(value: &str) -> Result<JobId, String> {
    value
        .parse()
        .map_err(|_| format!("invalid job ID {value:?}"))
}

fn load_apply_configuration(
    file: &PathBuf,
    job_deadline_ms: u64,
) -> Result<(String, u64), Error> {
    let metadata = fs::metadata(file).map_err(|error| {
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
    let bytes = fs::read(file).map_err(|error| {
        Error::from_io(format!("read configuration {}", file.display()), &error)
    })?;
    let configuration = String::from_utf8(bytes).map_err(|error| {
        invalid_argument(format!(
            "configuration {} is not UTF-8 YAML: {error}",
            file.display()
        ))
    })?;
    Ok((configuration, job_deadline_ms))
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

fn invalid_argument(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

#[cfg(test)]
#[path = "unit_tests/main.rs"]
mod tests;
