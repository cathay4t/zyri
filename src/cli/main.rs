// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

use std::{
    ffi::OsString,
    fs,
    io::{self, IsTerminal, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use zyri::{Error, ErrorCode, ErrorContext, Retryability};
use zyri_ipc::{
    ApplyOptions, Client, Command, DEFAULT_REQUEST_DEADLINE_MS, JobId,
    JobState, MAX_FRAME_BYTES, MAX_REQUEST_DEADLINE_MS, ReplyPayload,
};
use zyri_schema::{
    NetworkInterface, NetworkRoute, NetworkRouteRule, NetworkRouteRules,
    NetworkState, NetworkStateSection, WaitOnline, from_yaml,
    merge_network_states, network_state_section_to_yaml, network_state_to_yaml,
};

const DEFAULT_JOB_DEADLINE_MS: u64 = 30_000;
// Activation may wait for Wi-Fi association, so allow the same budget as an
// interactive Wi-Fi connect job.
const DEFAULT_IFACE_ACTION_DEADLINE_MS: u64 = 120_000;
const DEFAULT_WIFI_CONNECT_DEADLINE_MS: u64 = 120_000;
const WAIT_ONLINE_POLL_INTERVAL: Duration = Duration::from_secs(1);

static EDIT_TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn main() -> ExitCode {
    init_logging();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            log::error!(target: "zyri", "zyri: {error}");
            if error.code() == ErrorCode::Timeout
                && error.context().operation() == Some("wait_online")
            {
                ExitCode::from(124)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

fn init_logging() {
    let filters = std::env::var("RUST_LOG")
        .ok()
        .filter(|filters| !filters.trim().is_empty())
        .unwrap_or_else(|| "info".to_owned());
    let mut builder = env_logger::Builder::new();
    builder.parse_filters(&filters);
    // The YAML parser traces raw input before zyri can redact it.
    builder.filter_module("rmsd_yaml", log::LevelFilter::Off);
    builder.target(env_logger::Target::Stderr).init();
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
    let apply_state_saved = match &output_mode {
        OutputMode::Apply {
            wait: true,
            memory_only,
        } => Some(!memory_only),
        _ => None,
    };
    let pre_apply_state = match apply_state_saved {
        Some(saved) => Some(query_state(&mut client, deadline_ms, saved)?),
        None => None,
    };
    let pre_action_state = match &output_mode {
        OutputMode::Up { .. } | OutputMode::Down { .. } => {
            Some(query_state(&mut client, deadline_ms, false)?)
        }
        _ => None,
    };
    let payload_result = match command {
        Command::WaitForJob { job_id } => {
            wait_for_job(&mut client, job_id, deadline_ms)
        }
        command => client.execute(command, deadline_ms),
    };
    let mut payload = payload_result?;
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
            let json = zyri_ipc::to_json_pretty(&payload).map_err(|error| {
                invalid_argument(format!("serialize reply: {error}"))
            })?;
            println!("{json}");
            Ok(())
        }
        OutputMode::Show(query) => {
            render_show(&query, &mut client, payload, deadline_ms)
        }
        OutputMode::Apply { wait, memory_only } => {
            let ReplyPayload::Job { job } = &payload else {
                return Err(invalid_argument(
                    "daemon returned an unexpected apply reply",
                ));
            };
            if !wait {
                let json =
                    zyri_ipc::to_json_pretty(&payload).map_err(|error| {
                        invalid_argument(format!("serialize reply: {error}"))
                    })?;
                println!("{json}");
                return Ok(());
            }
            if job.state != JobState::Succeeded {
                return Err(job.error.clone().unwrap_or_else(|| {
                    Error::new(
                        ErrorCode::Internal,
                        format!("apply job ended in state {:?}", job.state),
                        Retryability::AfterExternalChange,
                    )
                }));
            }
            let post = query_state(&mut client, deadline_ms, !memory_only)?;
            render_diff(
                post.diff(
                    pre_apply_state
                        .as_ref()
                        .expect("apply pre-state was captured"),
                ),
            )
        }
        OutputMode::Up { name } => render_iface_action(
            "up",
            &name,
            &mut client,
            payload,
            deadline_ms,
            pre_action_state.as_ref(),
        ),
        OutputMode::Down { name } => render_iface_action(
            "down",
            &name,
            &mut client,
            payload,
            deadline_ms,
            pre_action_state.as_ref(),
        ),
        OutputMode::Edit {
            name,
            job_deadline_ms,
        } => render_edit(
            &name,
            &mut client,
            &socket,
            payload,
            deadline_ms,
            job_deadline_ms,
        ),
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
                print!("{}", zyri_ipc::wifi_scan_results_to_yaml(&results)?);
            } else {
                print!(
                    "{}",
                    zyri_ipc::format_wifi_scan_table(&results, &active_ssids,)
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
        OutputMode::WaitOnline => {
            wait_online(&mut client, payload, deadline_ms)
        }
    }
}

fn wait_online(
    client: &mut Client,
    payload: ReplyPayload,
    request_deadline_ms: u64,
) -> Result<(), Error> {
    let ReplyPayload::DesiredConfiguration {
        configuration_yaml, ..
    } = payload
    else {
        return Err(invalid_argument(
            "daemon returned an unexpected saved configuration reply",
        ));
    };
    let config = match configuration_yaml {
        Some(configuration_yaml) => {
            let state: NetworkState = from_yaml(configuration_yaml.as_bytes())
                .map_err(|error| {
                    invalid_argument(format!(
                        "parse saved configuration for wait-online: {error}"
                    ))
                })?;
            state.wait_online.unwrap_or_default()
        }
        None => WaitOnline::default(),
    };

    let started = Instant::now();
    let budget = Duration::from_secs(u64::from(config.timeout_sec));
    let mut first_check = true;
    loop {
        let remaining = budget.saturating_sub(started.elapsed());
        if !first_check && remaining.is_zero() {
            return Err(wait_online_timeout(config.timeout_sec));
        }
        let request_deadline = if first_check && remaining.is_zero() {
            request_deadline_ms
        } else {
            wait_online_request_deadline(remaining, request_deadline_ms)
        };
        let reply = client.execute(Command::ShowRunning, request_deadline)?;
        let ReplyPayload::RunningState { state_yaml } = reply else {
            return Err(invalid_argument(
                "daemon returned an unexpected running state reply",
            ));
        };
        let state: NetworkState =
            from_yaml(state_yaml.as_bytes()).map_err(|error| {
                invalid_argument(format!(
                    "parse running state for wait-online: {error}"
                ))
            })?;
        if config.is_met(&state) {
            println!("Network is online");
            return Ok(());
        }
        first_check = false;

        let remaining = budget.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(wait_online_timeout(config.timeout_sec));
        }
        std::thread::sleep(WAIT_ONLINE_POLL_INTERVAL.min(remaining));
    }
}

fn wait_online_request_deadline(
    remaining: Duration,
    request_deadline_ms: u64,
) -> u64 {
    let remaining_ms = u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX);
    remaining_ms.clamp(1, request_deadline_ms.max(1))
}

fn wait_online_timeout(timeout_sec: u32) -> Error {
    Error::new(
        ErrorCode::Timeout,
        format!("network did not become online within {timeout_sec} seconds"),
        Retryability::AfterExternalChange,
    )
    .with_context(ErrorContext::default().with_operation("wait_online"))
}

#[derive(Debug)]
struct Options {
    socket: PathBuf,
    deadline_ms: u64,
    command: Command,
    wait_after_start: Option<u64>,
    output_mode: OutputMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OutputMode {
    Json,
    Show(ShowQuery),
    Apply { wait: bool, memory_only: bool },
    Up { name: String },
    Down { name: String },
    Edit { name: String, job_deadline_ms: u64 },
    WifiScan { yaml: bool },
    WifiControl,
    WifiConnect,
    WaitOnline,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ShowQuery {
    saved: bool,
    all: bool,
    selection: ShowSelection,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ShowSelection {
    All,
    Iface(String),
    Section(ShowSection),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShowSection {
    Dns,
    Route,
    RouteRules,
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
        "wait-online" => {
            output_mode = OutputMode::WaitOnline;
            Command::ShowConfig {
                include_secrets: false,
            }
        }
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
            let mut files = matches
                .get_many::<PathBuf>("file")
                .map(|values| values.cloned().collect::<Vec<_>>())
                .unwrap_or_default();
            if let Some(legacy) = matches.get_many::<PathBuf>("file-opt") {
                files.extend(legacy.cloned());
            }
            let job_deadline_ms = matches
                .get_one::<u64>("timeout")
                .copied()
                .or_else(|| matches.get_one::<u64>("job-timeout-ms").copied())
                .unwrap_or(DEFAULT_JOB_DEADLINE_MS);
            let (configuration, job_deadline_ms) =
                load_apply_configuration(&files, job_deadline_ms)?;
            let wait = !matches.get_flag("no-wait");
            if wait {
                wait_after_start = Some(job_deadline_ms);
            }
            let memory_only = matches.get_flag("memory-only");
            output_mode = OutputMode::Apply { wait, memory_only };
            Command::Apply {
                configuration_yaml: configuration,
                job_deadline_ms,
                options: ApplyOptions {
                    no_verify: matches.get_flag("no-verify"),
                    memory_only,
                },
            }
        }
        "up" => {
            let name = matches
                .get_one::<String>("ifname-or-profile")
                .expect("clap requires interface or profile name")
                .clone();
            let job_deadline_ms = matches
                .get_one::<u64>("timeout")
                .copied()
                .unwrap_or(DEFAULT_IFACE_ACTION_DEADLINE_MS);
            output_mode = OutputMode::Up { name: name.clone() };
            wait_after_start = Some(job_deadline_ms);
            Command::Up {
                name,
                job_deadline_ms,
            }
        }
        "down" => {
            let name = matches
                .get_one::<String>("ifname-or-profile")
                .expect("clap requires interface or profile name")
                .clone();
            let job_deadline_ms = matches
                .get_one::<u64>("timeout")
                .copied()
                .unwrap_or(DEFAULT_IFACE_ACTION_DEADLINE_MS);
            output_mode = OutputMode::Down { name: name.clone() };
            wait_after_start = Some(job_deadline_ms);
            Command::Down {
                name,
                job_deadline_ms,
            }
        }
        "show" => {
            let selection = if let Some(iface) =
                matches.get_one::<String>("iface")
            {
                ShowSelection::Iface(iface.clone())
            } else {
                match matches.get_one::<String>("name").map(String::as_str) {
                    Some("dns") => ShowSelection::Section(ShowSection::Dns),
                    Some("route") => ShowSelection::Section(ShowSection::Route),
                    Some("route-rule" | "route-rules") => {
                        ShowSelection::Section(ShowSection::RouteRules)
                    }
                    Some(name) => ShowSelection::Iface(name.to_owned()),
                    None => ShowSelection::All,
                }
            };
            let show_secrets = matches.get_flag("show-secrets");
            let saved = matches.get_flag("saved") || show_secrets;
            let include_secrets = matches.get_flag("secrets") || show_secrets;
            output_mode = OutputMode::Show(ShowQuery {
                saved,
                all: matches.get_flag("all"),
                selection,
            });
            if saved {
                Command::ShowConfig { include_secrets }
            } else {
                Command::ShowRunning
            }
        }
        "edit" => {
            let name = matches
                .get_one::<String>("ifname-or-profile")
                .expect("clap requires interface or profile name")
                .clone();
            output_mode = OutputMode::Edit {
                name,
                job_deadline_ms: DEFAULT_JOB_DEADLINE_MS,
            };
            Command::ShowConfig {
                include_secrets: false,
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
            clap::Command::new("wait-online")
                .visible_alias("w")
                .about("Wait for the network to reach online state"),
        )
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
                        .value_name("FILE")
                        .num_args(1..)
                        .action(clap::ArgAction::Append)
                        .value_parser(clap::value_parser!(PathBuf))
                        .help(
                            "Network state YAML files combined into one apply",
                        )
                        .required_unless_present("file-opt"),
                )
                .arg(
                    clap::Arg::new("file-opt")
                        .long("file")
                        .value_name("PATH")
                        .action(clap::ArgAction::Append)
                        .value_parser(clap::value_parser!(PathBuf))
                        .hide(true)
                        .help("Network state YAML file"),
                )
                .arg(
                    clap::Arg::new("no-verify")
                        .long("no-verify")
                        .action(clap::ArgAction::SetTrue)
                        .help("Skip post-apply verification"),
                )
                .arg(
                    clap::Arg::new("memory-only")
                        .long("memory-only")
                        .action(clap::ArgAction::SetTrue)
                        .help("Apply without persisting the desired state"),
                )
                .arg(
                    clap::Arg::new("timeout")
                        .long("timeout")
                        .value_name("DURATION")
                        .value_parser(parse_duration_value)
                        .help("Bound the apply job, for example 60s or 2m"),
                )
                .arg(
                    clap::Arg::new("wait")
                        .long("wait")
                        .action(clap::ArgAction::SetTrue)
                        .hide(true)
                        .help("Wait for the apply job to finish (default)"),
                )
                .arg(
                    clap::Arg::new("no-wait")
                        .long("no-wait")
                        .action(clap::ArgAction::SetTrue)
                        .conflicts_with("wait")
                        .help("Return after the apply job is queued"),
                )
                .arg(
                    clap::Arg::new("job-timeout-ms")
                        .long("job-timeout-ms")
                        .value_name("N")
                        .value_parser(clap::value_parser!(u64))
                        .hide(true)
                        .help("Apply job deadline in milliseconds"),
                ),
        )
        .subcommand(
            clap::Command::new("up")
                .about("Activate a saved interface or profile")
                .arg(
                    clap::Arg::new("ifname-or-profile")
                        .value_name("IFNAME_OR_PROFILE")
                        .index(1)
                        .required(true)
                        .help("Saved interface or profile name"),
                )
                .arg(
                    clap::Arg::new("timeout")
                        .long("timeout")
                        .value_name("DURATION")
                        .value_parser(parse_duration_value)
                        .help(
                            "Bound the activation job, for example 60s or 2m",
                        ),
                ),
        )
        .subcommand(
            clap::Command::new("down")
                .about("Deactivate a saved interface or profile")
                .arg(
                    clap::Arg::new("ifname-or-profile")
                        .value_name("IFNAME_OR_PROFILE")
                        .index(1)
                        .required(true)
                        .help("Saved interface or profile name"),
                )
                .arg(
                    clap::Arg::new("timeout")
                        .long("timeout")
                        .value_name("DURATION")
                        .value_parser(parse_duration_value)
                        .help(
                            "Bound the deactivation job, for example 60s or 2m",
                        ),
                ),
        )
        .subcommand(
            clap::Command::new("edit")
                .about("Edit a saved interface or profile and apply it")
                .arg(
                    clap::Arg::new("ifname-or-profile")
                        .value_name("IFNAME_OR_PROFILE")
                        .index(1)
                        .required(true)
                        .help("Saved interface or profile name"),
                ),
        )
        .subcommand(
            clap::Command::new("show")
                .visible_alias("s")
                .about("Show network state")
                .arg(
                    clap::Arg::new("name")
                        .value_name("IFNAME_OR_SECTION")
                        .index(1)
                        .help(
                            "Show one interface/profile, or the `dns`, \
                             `route`, or `route-rules` section",
                        ),
                )
                .arg(
                    clap::Arg::new("iface")
                        .long("iface")
                        .value_name("IFNAME")
                        .conflicts_with("name")
                        .help(
                            "Show one interface/profile even when its name is \
                             a section keyword",
                        ),
                )
                .arg(
                    clap::Arg::new("all")
                        .long("all")
                        .action(clap::ArgAction::SetTrue)
                        .conflicts_with("saved")
                        .conflicts_with("name")
                        .conflicts_with("iface")
                        .help("Show the complete running state"),
                )
                .arg(
                    clap::Arg::new("running")
                        .long("running")
                        .action(clap::ArgAction::SetTrue)
                        .conflicts_with("saved")
                        .hide(true)
                        .help("Show running state (default)"),
                )
                .arg(
                    clap::Arg::new("saved")
                        .short('s')
                        .long("saved")
                        .visible_alias("config")
                        .action(clap::ArgAction::SetTrue)
                        .help("Show the durable saved configuration"),
                )
                .arg(
                    clap::Arg::new("secrets")
                        .long("secrets")
                        .action(clap::ArgAction::SetTrue)
                        .requires("saved")
                        .hide(true)
                        .help(
                            "Include authorized secret material with --saved",
                        ),
                )
                .arg(
                    clap::Arg::new("show-secrets")
                        .long("show-secrets")
                        .action(clap::ArgAction::SetTrue)
                        .conflicts_with("all")
                        .conflicts_with("running")
                        .help(
                            "Show saved configuration with authorized secret \
                             material",
                        ),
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

fn render_edit(
    name: &str,
    client: &mut Client,
    socket: &Path,
    payload: ReplyPayload,
    deadline_ms: u64,
    job_deadline_ms: u64,
) -> Result<(), Error> {
    let saved_state = desired_state(payload)?;
    let status = client.execute(
        Command::Status {
            include_secrets: false,
            fresh: false,
        },
        deadline_ms,
    )?;
    let ReplyPayload::Status { status } = status else {
        return Err(invalid_argument(
            "daemon returned an unexpected status reply",
        ));
    };
    if !status.access.privileged {
        return Err(invalid_argument("zyri edit requires root permission"));
    }

    let edit_state = filter_edit_state(&saved_state, name)?.redacted();
    let original_yaml = network_state_to_yaml(&edit_state)?;
    let edit_path = create_edit_file(&original_yaml)?;
    let editor = select_editor();
    let editor_name = editor.to_string_lossy();

    let status = std::process::Command::new(&editor)
        .arg(&edit_path)
        .status()
        .map_err(|error| {
            preserve_edit_file(
                &edit_path,
                &format!("Failed to launch editor '{editor_name}'"),
                &error,
            );
            Error::from_io(format!("launch editor '{editor_name}'"), &error)
        })?;
    if !status.success() {
        std::fs::remove_file(&edit_path).ok();
        return Err(invalid_argument(format!(
            "Editor '{editor_name}' exited with error"
        )));
    }

    let edited_content = fs::read_to_string(&edit_path).map_err(|error| {
        preserve_edit_file(
            &edit_path,
            "Failed to read edited configuration",
            &error,
        );
        Error::from_io("read edited configuration", &error)
    })?;
    if edited_content.trim().is_empty() {
        std::fs::remove_file(&edit_path).ok();
        println!("Nothing changed");
        return Ok(());
    }

    let edited_state =
        match from_yaml::<NetworkState>(edited_content.as_bytes()) {
            Ok(state) => state,
            Err(error) => {
                log::error!(target: "zyri", "Failed to parse YAML: {error}");
                log::info!(
                    target: "zyri",
                    "Your edited configuration is preserved at: {}",
                    edit_path.display()
                );
                return Err(invalid_argument(format!(
                    "invalid edited YAML: {error}"
                )));
            }
        };
    if edited_state == edit_state || edited_state.is_empty() {
        std::fs::remove_file(&edit_path).ok();
        println!("Nothing changed");
        return Ok(());
    }

    let configuration_yaml = match network_state_to_yaml(&edited_state) {
        Ok(yaml) => yaml,
        Err(error) => {
            preserve_edit_file(
                &edit_path,
                "Failed to serialize edited state",
                &error,
            );
            return Err(error);
        }
    };
    // The daemon closes idle control connections. Editing can take longer
    // than that timeout, so reconnect before submitting the apply request.
    let mut apply_client = Client::connect(socket).inspect_err(|error| {
        preserve_edit_file(&edit_path, "Failed to reconnect to zyri", error);
    })?;
    let reply = apply_client
        .execute(
            Command::Apply {
                configuration_yaml,
                job_deadline_ms,
                options: ApplyOptions::default(),
            },
            deadline_ms,
        )
        .inspect_err(|error| {
            preserve_edit_file(
                &edit_path,
                "Failed to apply network state",
                error,
            );
        })?;
    let ReplyPayload::Job { job } = reply else {
        std::fs::remove_file(&edit_path).ok();
        return Err(invalid_argument(
            "daemon returned an unexpected apply reply",
        ));
    };
    let job = if job.state.is_terminal() {
        job
    } else {
        let reply =
            match wait_for_job(&mut apply_client, job.id, job_deadline_ms) {
                Ok(reply) => reply,
                Err(error) => {
                    preserve_edit_file(
                        &edit_path,
                        "Failed to wait for apply job",
                        &error,
                    );
                    return Err(error);
                }
            };
        let ReplyPayload::Job { job } = reply else {
            std::fs::remove_file(&edit_path).ok();
            return Err(invalid_argument(
                "daemon returned an unexpected wait reply",
            ));
        };
        job
    };
    if job.state != JobState::Succeeded {
        let error = job.error.unwrap_or_else(|| {
            Error::new(
                ErrorCode::Internal,
                format!("apply job ended in state {:?}", job.state),
                Retryability::AfterExternalChange,
            )
        });
        preserve_edit_file(&edit_path, "Failed to apply network state", &error);
        return Err(error);
    }

    let post_state = query_state(&mut apply_client, deadline_ms, true)?;
    render_diff(post_state.diff(&saved_state))?;
    std::fs::remove_file(&edit_path).ok();
    Ok(())
}

fn query_state(
    client: &mut Client,
    deadline_ms: u64,
    saved: bool,
) -> Result<NetworkState, Error> {
    let payload = if saved {
        client.execute(
            Command::ShowConfig {
                include_secrets: false,
            },
            deadline_ms,
        )?
    } else {
        client.execute(Command::ShowRunning, deadline_ms)?
    };
    if saved {
        desired_state(payload)
    } else {
        running_state(payload)
    }
}

fn render_diff(mut diff: NetworkState) -> Result<(), Error> {
    diff.hide_secrets();
    if diff.is_diff_empty() {
        println!("Nothing changed");
    } else {
        println!("Changed state:\n---\n{}", network_state_to_yaml(&diff)?);
    }
    Ok(())
}

fn render_iface_action(
    action: &str,
    name: &str,
    client: &mut Client,
    payload: ReplyPayload,
    deadline_ms: u64,
    pre_state: Option<&NetworkState>,
) -> Result<(), Error> {
    let ReplyPayload::Job { job } = payload else {
        return Err(invalid_argument(format!(
            "daemon returned an unexpected {action} reply"
        )));
    };
    if job.state != JobState::Succeeded {
        return Err(job.error.unwrap_or_else(|| {
            Error::new(
                ErrorCode::Internal,
                format!("{action} job ended in state {:?}", job.state),
                Retryability::AfterExternalChange,
            )
        }));
    }
    let post = query_state(client, deadline_ms, false)?;
    let mut diff =
        post.diff(pre_state.expect("interface-action pre-state was captured"));
    diff.hide_secrets();
    if diff.is_diff_empty() {
        println!("Interface {name} is {action}");
    } else {
        println!(
            "Interface {name} is {action}:\n---\n{}",
            network_state_to_yaml(&diff)?
        );
    }
    Ok(())
}

fn filter_edit_state(
    state: &NetworkState,
    name: &str,
) -> Result<NetworkState, Error> {
    let mut interfaces = state
        .interfaces
        .iter()
        .filter(|interface| interface_matches(interface, name))
        .cloned()
        .collect::<Vec<_>>();
    if interfaces.is_empty() {
        interfaces = state
            .interfaces
            .iter()
            .filter(|interface| wifi_cfg_base_iface(interface) == Some(name))
            .cloned()
            .collect::<Vec<_>>();
        if interfaces.is_empty() {
            return Err(invalid_argument(format!(
                "No interface or profile '{name}' found in saved state"
            )));
        }
        return Ok(filter_state_with_interfaces(state, interfaces, &[name]));
    }

    let wifi_phys = interfaces
        .iter()
        .filter(|interface| matches!(interface, NetworkInterface::WifiPhy(_)))
        .cloned()
        .collect::<Vec<_>>();
    if !wifi_phys.is_empty() {
        for wifi_cfg in state.interfaces.iter().filter(|interface| {
            matches!(interface, NetworkInterface::WifiCfg(_))
        }) {
            if wifi_phys
                .iter()
                .any(|phy| wifi_cfg_applies_to_iface(wifi_cfg, phy))
                && !interfaces.contains(wifi_cfg)
            {
                interfaces.push(wifi_cfg.clone());
            }
        }
    }

    Ok(filter_state_with_interfaces(state, interfaces, &[name]))
}

fn wifi_cfg_base_iface(interface: &NetworkInterface) -> Option<&str> {
    let NetworkInterface::WifiCfg(wifi_cfg) = interface else {
        return None;
    };
    wifi_cfg
        .wifi
        .as_ref()
        .and_then(|wifi| wifi.base_iface.as_deref())
        .filter(|base_iface| !base_iface.is_empty())
}

fn wifi_cfg_applies_to_iface(
    wifi_cfg: &NetworkInterface,
    phy_iface: &NetworkInterface,
) -> bool {
    let Some(base_iface) = wifi_cfg_base_iface(wifi_cfg) else {
        return matches!(wifi_cfg, NetworkInterface::WifiCfg(_));
    };
    base_iface == phy_iface.name()
        || base_iface == phy_iface.base().kernel_iface_name
        || phy_iface.base().profile_name.as_deref() == Some(base_iface)
        || phy_iface.profile_id() == base_iface
}

fn create_edit_file(content: &str) -> Result<PathBuf, Error> {
    for _ in 0..128 {
        let counter = EDIT_TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "zyri-edit-{}-{timestamp}-{counter}.yml",
            std::process::id()
        ));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(mut file) => {
                if let Err(error) = file.write_all(content.as_bytes()) {
                    std::fs::remove_file(&path).ok();
                    return Err(Error::from_io(
                        "write temporary edit configuration",
                        &error,
                    ));
                }
                return Ok(path);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(Error::from_io(
                    "create temporary edit configuration",
                    &error,
                ));
            }
        }
    }
    Err(invalid_argument(
        "failed to create a unique temporary edit configuration",
    ))
}

fn select_editor() -> OsString {
    ["VISUAL", "EDITOR"]
        .into_iter()
        .find_map(|name| {
            std::env::var_os(name).filter(|value| !value.is_empty())
        })
        .unwrap_or_else(|| OsString::from("vim"))
}

fn preserve_edit_file(
    path: &std::path::Path,
    message: &str,
    error: &dyn std::fmt::Display,
) {
    log::error!(target: "zyri", "{message}: {error}");
    log::info!(
        target: "zyri",
        "Your edited configuration is preserved at: {}",
        path.display()
    );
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
            zyri_ipc::PROTOCOL_VERSION,
            zyri_ipc::model_contract_version()
        )
    })
}

fn parse_job_id_value(value: &str) -> Result<JobId, String> {
    value
        .parse()
        .map_err(|_| format!("invalid job ID {value:?}"))
}

fn render_show(
    query: &ShowQuery,
    client: &mut Client,
    payload: ReplyPayload,
    deadline_ms: u64,
) -> Result<(), Error> {
    let state = if query.saved {
        desired_state(payload)?
    } else {
        let running = running_state(payload)?;
        if query.all || !matches!(query.selection, ShowSelection::All) {
            running
        } else {
            let saved = desired_state(client.execute(
                Command::ShowConfig {
                    include_secrets: false,
                },
                deadline_ms,
            )?)?;
            brief_state(&saved, &running)
        }
    };
    match &query.selection {
        ShowSelection::All => print_state_yaml(&state),
        ShowSelection::Iface(name) => {
            print_state_yaml(&filter_state(&state, name))
        }
        ShowSelection::Section(section) => print_section(&state, *section),
    }
}

fn running_state(payload: ReplyPayload) -> Result<NetworkState, Error> {
    let ReplyPayload::RunningState { state_yaml } = payload else {
        return Err(invalid_argument(
            "daemon returned an unexpected running-state reply",
        ));
    };
    parse_state_yaml(&state_yaml, "running state")
}

fn desired_state(payload: ReplyPayload) -> Result<NetworkState, Error> {
    let ReplyPayload::DesiredConfiguration {
        configuration_yaml, ..
    } = payload
    else {
        return Err(invalid_argument(
            "daemon returned an unexpected configuration reply",
        ));
    };
    match configuration_yaml {
        Some(yaml) => parse_state_yaml(&yaml, "desired configuration"),
        None => Ok(NetworkState::empty()),
    }
}

fn parse_state_yaml(yaml: &str, what: &str) -> Result<NetworkState, Error> {
    from_yaml(yaml.as_bytes()).map_err(|error| {
        invalid_argument(format!("parse daemon {what} YAML: {error}"))
    })
}

fn print_state_yaml(state: &NetworkState) -> Result<(), Error> {
    print!("{}", network_state_to_yaml(state)?);
    Ok(())
}

fn print_section(
    state: &NetworkState,
    section: ShowSection,
) -> Result<(), Error> {
    let section = match section {
        ShowSection::Dns => NetworkStateSection::Dns,
        ShowSection::Route => NetworkStateSection::Route,
        ShowSection::RouteRules => NetworkStateSection::RouteRules,
    };
    print!("{}", network_state_section_to_yaml(state, section)?);
    Ok(())
}

fn filter_state(state: &NetworkState, name: &str) -> NetworkState {
    let interfaces = state
        .interfaces
        .iter()
        .filter(|interface| interface_matches(interface, name))
        .cloned()
        .collect::<Vec<_>>();
    filter_state_with_interfaces(state, interfaces, &[name])
}

fn filter_state_with_interfaces(
    state: &NetworkState,
    interfaces: Vec<NetworkInterface>,
    extra_names: &[&str],
) -> NetworkState {
    let names = interfaces
        .iter()
        .flat_map(|interface| {
            [
                Some(interface.name().to_owned()),
                (!interface.base().kernel_iface_name.is_empty())
                    .then(|| interface.base().kernel_iface_name.clone()),
                interface.base().profile_name.clone(),
            ]
        })
        .flatten()
        .chain(extra_names.iter().map(|name| (*name).to_owned()))
        .collect::<std::collections::BTreeSet<_>>();
    let route_matches = |route: &NetworkRoute| {
        route
            .next_hop_interface
            .as_deref()
            .is_some_and(|next_hop| names.contains(next_hop))
    };
    let mut routes = state.routes.clone();
    routes.running = filter_routes(routes.running, &route_matches);
    routes.config = filter_routes(routes.config, &route_matches);

    let route_rules = state.route_rules.as_ref().and_then(|rules| {
        filter_rules(rules.config.as_deref(), &names).map(|config| {
            NetworkRouteRules {
                running: None,
                config: Some(config),
            }
        })
    });

    NetworkState {
        version: state.version,
        description: state.description.clone(),
        wait_online: None,
        routes,
        route_rules,
        dns_resolver: None,
        interfaces: zyri_schema::Interfaces::from_vec(interfaces),
    }
}

fn filter_routes(
    routes: Option<Vec<NetworkRoute>>,
    matches: &impl Fn(&NetworkRoute) -> bool,
) -> Option<Vec<NetworkRoute>> {
    let routes = routes?
        .into_iter()
        .filter(|route| matches(route))
        .collect::<Vec<_>>();
    (!routes.is_empty()).then_some(routes)
}

fn filter_rules(
    rules: Option<&[NetworkRouteRule]>,
    names: &std::collections::BTreeSet<String>,
) -> Option<Vec<NetworkRouteRule>> {
    let rules = rules?
        .iter()
        .filter(|rule| {
            rule.iif.as_deref().is_some_and(|iif| names.contains(iif))
        })
        .cloned()
        .collect::<Vec<_>>();
    (!rules.is_empty()).then_some(rules)
}

fn interface_matches(interface: &NetworkInterface, name: &str) -> bool {
    interface.name() == name
        || interface.base().kernel_iface_name == name
        || interface.base().profile_name.as_deref() == Some(name)
}

fn brief_state(saved: &NetworkState, running: &NetworkState) -> NetworkState {
    let mut state = saved.clone();
    for running_interface in &running.interfaces {
        if let Some(interface) = state
            .interfaces
            .iter_mut()
            .find(|interface| same_interface(interface, running_interface))
        {
            merge_running_interface(interface, running_interface);
        } else {
            state.interfaces.push(running_interface.clone());
        }
    }
    state.routes.running = None;
    state
}

fn same_interface(left: &NetworkInterface, right: &NetworkInterface) -> bool {
    left.name() == right.name()
        || (!left.base().kernel_iface_name.is_empty()
            && left.base().kernel_iface_name == right.name())
        || (!right.base().kernel_iface_name.is_empty()
            && left.name() == right.base().kernel_iface_name)
        || left
            .base()
            .profile_name
            .as_deref()
            .is_some_and(|profile| profile == right.name())
        || right
            .base()
            .profile_name
            .as_deref()
            .is_some_and(|profile| profile == left.name())
}

fn merge_running_interface(
    interface: &mut NetworkInterface,
    running: &NetworkInterface,
) {
    interface.base_mut().state = running.base().state;
    if running.base().link_state.is_some() {
        interface.base_mut().link_state = running.base().link_state;
    }
    if running.base().mtu.is_some() {
        interface.base_mut().mtu = running.base().mtu;
    }
    if running.base().mac_address.is_some() {
        interface.base_mut().mac_address = running.base().mac_address.clone();
    }
    if running.base().permanent_mac_address.is_some() {
        interface.base_mut().permanent_mac_address =
            running.base().permanent_mac_address.clone();
    }
    if running.base().ipv4.is_some() {
        interface.base_mut().ipv4 = running.base().ipv4.clone();
    }
    if running.base().ipv6.is_some() {
        interface.base_mut().ipv6 = running.base().ipv6.clone();
    }
    match (interface, running) {
        (
            NetworkInterface::WifiPhy(target),
            NetworkInterface::WifiPhy(source),
        ) if source.wifi.is_some() => {
            target.wifi = source.wifi.clone();
        }
        (
            NetworkInterface::WifiCfg(target),
            NetworkInterface::WifiCfg(source),
        ) => {
            if source.wifi.is_some() {
                target.wifi = source.wifi.clone();
            }
        }
        (
            NetworkInterface::WifiPhy(target),
            NetworkInterface::WifiCfg(source),
        ) if source.wifi.is_some() => {
            target.wifi = source.wifi.clone();
        }
        (
            NetworkInterface::WifiCfg(target),
            NetworkInterface::WifiPhy(source),
        ) if source.wifi.is_some() => {
            target.wifi = source.wifi.clone();
        }
        _ => {}
    }
}

fn parse_duration_value(value: &str) -> Result<u64, String> {
    let value = value.trim();
    if value.is_empty() {
        return Err("duration cannot be empty".to_owned());
    }
    let (number, multiplier) = if let Some(number) = value.strip_suffix("ms") {
        (number, 1_u64)
    } else if let Some(number) = value.strip_suffix('s') {
        (number, 1_000)
    } else if let Some(number) = value.strip_suffix('m') {
        (number, 60_000)
    } else if let Some(number) = value.strip_suffix('h') {
        (number, 3_600_000)
    } else {
        (value, 1_000)
    };
    let amount = number
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("invalid duration {value:?}"))?;
    if amount == 0 {
        return Err("duration must be greater than zero".to_owned());
    }
    amount
        .checked_mul(multiplier)
        .ok_or_else(|| format!("duration {value:?} is too large"))
}

fn load_apply_configuration(
    files: &[PathBuf],
    job_deadline_ms: u64,
) -> Result<(String, u64), Error> {
    if files.is_empty() {
        return Err(invalid_argument("apply requires a YAML file"));
    }
    let mut total_bytes = 0_u64;
    let mut configurations = Vec::with_capacity(files.len());
    for file in files {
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
        total_bytes = total_bytes.saturating_add(metadata.len());
        if total_bytes > MAX_FRAME_BYTES as u64 {
            return Err(invalid_argument(format!(
                "combined configuration exceeds the {MAX_FRAME_BYTES}-byte \
                 limit"
            )));
        }
        let bytes = fs::read(file).map_err(|error| {
            Error::from_io(
                format!("read configuration {}", file.display()),
                &error,
            )
        })?;
        let configuration = String::from_utf8(bytes).map_err(|error| {
            invalid_argument(format!(
                "configuration {} is not UTF-8 YAML: {error}",
                file.display()
            ))
        })?;
        configurations.push((file.clone(), configuration));
    }
    if configurations.len() == 1 {
        return Ok((
            configurations.pop().expect("one configuration").1,
            job_deadline_ms,
        ));
    }
    let mut merged = None;
    for (file, configuration) in configurations {
        let state = from_yaml::<NetworkState>(configuration.as_bytes())
            .map_err(|error| {
                invalid_argument(format!(
                    "parse configuration {}: {error}",
                    file.display()
                ))
            })?;
        merged = Some(match merged {
            Some(base) => merge_network_states(base, state)?,
            None => state,
        });
    }
    let merged = merged.expect("at least one configuration");
    Ok((network_state_to_yaml(&merged)?, job_deadline_ms))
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
