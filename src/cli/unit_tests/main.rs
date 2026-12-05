// SPDX-License-Identifier: Apache-2.0

use std::ffi::OsString;

use zyri_ipc::{Command, MAX_REQUEST_DEADLINE_MS};

use super::{
    OutputMode, ShowQuery, ShowSection, ShowSelection, parse_args,
    parse_duration_value,
};

fn options(arguments: &[&str]) -> super::Options {
    parse_args(arguments.iter().map(OsString::from))
        .expect("parse arguments")
        .expect("command options")
}

#[test]
fn show_defaults_to_brief_running_yaml() {
    let options = options(&["show"]);
    assert_eq!(options.command, Command::ShowRunning);
    assert_eq!(
        options.output_mode,
        OutputMode::Show(ShowQuery {
            saved: false,
            all: false,
            selection: ShowSelection::All,
        })
    );
}

#[test]
fn show_all_selects_full_running_state() {
    let options = options(&["show", "--all"]);
    assert_eq!(options.command, Command::ShowRunning);
    assert_eq!(
        options.output_mode,
        OutputMode::Show(ShowQuery {
            saved: false,
            all: true,
            selection: ShowSelection::All,
        })
    );
}

#[test]
fn show_saved_accepts_short_and_legacy_flags() {
    for arguments in [
        &["show", "-s"][..],
        &["show", "--saved"],
        &["show", "--config"],
    ] {
        let options = options(arguments);
        assert_eq!(
            options.command,
            Command::ShowConfig {
                include_secrets: false,
            }
        );
        assert_eq!(
            options.output_mode,
            OutputMode::Show(ShowQuery {
                saved: true,
                all: false,
                selection: ShowSelection::All,
            })
        );
    }
}

#[test]
fn show_saved_can_request_secret_material() {
    let options = options(&["show", "--saved", "--secrets"]);
    assert_eq!(
        options.command,
        Command::ShowConfig {
            include_secrets: true,
        }
    );
}

#[test]
fn show_parses_interface_and_section_selection() {
    let iface = options(&["show", "eth1"]);
    assert_eq!(
        iface.output_mode,
        OutputMode::Show(ShowQuery {
            saved: false,
            all: false,
            selection: ShowSelection::Iface("eth1".to_owned()),
        })
    );

    let dns = options(&["show", "dns"]);
    assert_eq!(
        dns.output_mode,
        OutputMode::Show(ShowQuery {
            saved: false,
            all: false,
            selection: ShowSelection::Section(ShowSection::Dns),
        })
    );

    let route = options(&["show", "--iface", "route"]);
    assert_eq!(
        route.output_mode,
        OutputMode::Show(ShowQuery {
            saved: false,
            all: false,
            selection: ShowSelection::Iface("route".to_owned()),
        })
    );

    let saved = options(&["show", "eth1", "-s"]);
    assert_eq!(
        saved.command,
        Command::ShowConfig {
            include_secrets: false,
        }
    );
    assert_eq!(
        saved.output_mode,
        OutputMode::Show(ShowQuery {
            saved: true,
            all: false,
            selection: ShowSelection::Iface("eth1".to_owned()),
        })
    );
}

#[test]
fn apply_options_and_timeout_are_parsed() {
    let path = std::env::temp_dir()
        .join(format!("zyri-cli-unit-{}-apply.yml", std::process::id()));
    std::fs::write(&path, "version: 1\ninterfaces: []\n")
        .expect("write configuration");
    let options = options(&[
        "apply",
        path.to_str().expect("UTF-8 path"),
        "--timeout",
        "60s",
        "--no-verify",
        "--memory-only",
    ]);
    std::fs::remove_file(&path).expect("remove configuration");
    assert_eq!(options.output_mode, OutputMode::Apply { wait: true });
    assert_eq!(options.wait_after_start, Some(60_000));
    let Command::Apply {
        job_deadline_ms,
        options,
        ..
    } = options.command
    else {
        panic!("apply did not map to Apply command");
    };
    assert_eq!(job_deadline_ms, 60_000);
    assert!(options.no_verify);
    assert!(options.memory_only);
}

#[test]
fn duration_values_accept_documented_units() {
    assert_eq!(parse_duration_value("60s").expect("seconds"), 60_000);
    assert_eq!(parse_duration_value("2m").expect("minutes"), 120_000);
    assert_eq!(parse_duration_value("500ms").expect("milliseconds"), 500);
    assert_eq!(parse_duration_value("60").expect("plain seconds"), 60_000);
    assert!(parse_duration_value("0s").is_err());
    assert!(parse_duration_value("nope").is_err());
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
