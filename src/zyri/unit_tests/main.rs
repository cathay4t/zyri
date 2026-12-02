// SPDX-License-Identifier: Apache-2.0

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
