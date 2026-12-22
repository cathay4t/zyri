// SPDX-License-Identifier: Apache-2.0

//! Secret-safe trace rendering for control-plane YAML payloads.

use zyri::{HIDE_SECRET_STR, NetworkState};

use crate::{
    Command, REDACTED_SECRET, Reply, ReplyPayload, ReplyResult, Request,
    SecretValue,
};

const OMITTED_YAML: &str =
    "<omitted: YAML could not be parsed for secret-safe logging>";

/// Emits the complete request as trace YAML after removing secret material.
pub fn trace_request(request: &Request) {
    if !log::log_enabled!(target: "zyri.ipc", log::Level::Trace) {
        return;
    }
    log::trace!(
        target: "zyri.ipc",
        "request YAML:\n{}",
        request_yaml(request)
    );
}

/// Emits the complete reply as trace YAML after removing secret material.
pub fn trace_reply(reply: &Reply) {
    if !log::log_enabled!(target: "zyri.ipc", log::Level::Trace) {
        return;
    }
    log::trace!(
        target: "zyri.ipc",
        "reply YAML:\n{}",
        reply_yaml(reply)
    );
}

pub(crate) fn request_yaml(request: &Request) -> String {
    let mut request = request.clone();
    redact_command(&mut request.command);
    rmsd_yaml::to_string(&request).unwrap_or_else(|_| OMITTED_YAML.to_owned())
}

pub(crate) fn reply_yaml(reply: &Reply) -> String {
    let mut reply = reply.clone();
    if let ReplyResult::Success { payload } = &mut reply.result {
        redact_payload(payload);
    }
    rmsd_yaml::to_string(&reply).unwrap_or_else(|_| OMITTED_YAML.to_owned())
}

fn redact_command(command: &mut Command) {
    match command {
        Command::Apply {
            configuration_yaml, ..
        } => *configuration_yaml = redact_yaml(configuration_yaml),
        Command::WifiConnect {
            password: Some(password),
            ..
        } => *password = HIDE_SECRET_STR.to_owned(),
        _ => {}
    }
}

fn redact_payload(payload: &mut ReplyPayload) {
    match payload {
        ReplyPayload::Status { status } => {
            status.secret_material =
                SecretValue::redacted(REDACTED_SECRET.to_owned());
        }
        ReplyPayload::DesiredConfiguration {
            configuration_yaml: Some(configuration_yaml),
            ..
        } => *configuration_yaml = redact_yaml(configuration_yaml),
        ReplyPayload::RunningState { state_yaml, .. } => {
            *state_yaml = redact_yaml(state_yaml);
        }
        _ => {}
    }
}

fn redact_yaml(yaml: &str) -> String {
    match rmsd_yaml::from_str::<NetworkState>(yaml) {
        Ok(state) => rmsd_yaml::to_string(&state.redacted())
            .unwrap_or_else(|_| OMITTED_YAML.to_owned()),
        Err(_) => OMITTED_YAML.to_owned(),
    }
}
