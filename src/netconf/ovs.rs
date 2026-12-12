// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! Native OVSDB JSON-RPC integration.

use std::{
    collections::BTreeMap,
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::Path,
    time::Duration,
};

use serde::Deserialize;
use serde_json::{Value, json};
use zyri::{
    Error, ErrorCode, Interface, ManagedVirtualLink, OvsBridgePortConfig,
    Retryability,
};

/// Default OVSDB server socket.
pub const DEFAULT_OVSDB_SOCKET: &str = "/run/openvswitch/db.sock";

const OVS_DATABASE: &str = "Open_vSwitch";
const MAX_REPLY_BYTES: usize = 8 * 1024 * 1024;

/// Non-secret OVS bridge status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OvsBridgeStatus {
    pub name: String,
    pub ports: Vec<OvsPortStatus>,
    pub external_ids: BTreeMap<String, String>,
}

/// Non-secret OVS port status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OvsPortStatus {
    pub name: String,
    pub interfaces: Vec<String>,
    pub external_ids: BTreeMap<String, String>,
}

/// One synchronous OVSDB JSON-RPC connection.
#[derive(Debug)]
pub struct OvsClient {
    socket: UnixStream,
    next_id: u64,
}

#[derive(Debug, Deserialize)]
struct RpcReply {
    #[serde(default)]
    result: Value,
    #[serde(default)]
    error: Option<RpcError>,
    id: u64,
}

#[derive(Debug, Deserialize)]
struct RpcError {
    error: String,
    #[serde(default)]
    details: Option<String>,
}

impl OvsClient {
    /// Connects to one OVSDB server socket with a bounded reply timeout.
    pub fn connect(path: &Path) -> Result<Self, Error> {
        let socket = UnixStream::connect(path).map_err(|error| {
            Error::new(
                ErrorCode::DependencyUnavailable,
                format!(
                    "OVSDB server is unavailable at {}: {error}",
                    path.display()
                ),
                Retryability::AfterDelay,
            )
        })?;
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .map_err(|error| {
                Error::from_io("configure OVSDB timeout", &error)
            })?;
        socket
            .set_write_timeout(Some(Duration::from_secs(3)))
            .map_err(|error| {
                Error::from_io("configure OVSDB timeout", &error)
            })?;
        Ok(Self { socket, next_id: 0 })
    }

    /// Creates an OVS bridge and all of its ports in one transaction.
    pub fn create_bridge(
        &mut self,
        link: &ManagedVirtualLink,
    ) -> Result<(), Error> {
        let Interface::OvsBridge(iface) = &link.interface else {
            return Err(invalid("OVS create received a non-OVS configuration"));
        };
        let bridge = iface.bridge.as_ref();
        let ports = bridge
            .and_then(|bridge| bridge.ports.as_deref())
            .unwrap_or_default();
        let external_ids =
            bridge.and_then(|bridge| bridge.external_ids.as_ref());
        let fail_mode = bridge.and_then(|bridge| bridge.fail_mode.as_deref());
        let datapath_type =
            bridge.and_then(|bridge| bridge.datapath_type.as_deref());
        let bridge_name = &link.name;
        let mut operations = Vec::new();
        let mut port_names = Vec::new();
        let mut port_rows = Vec::new();
        // OVS bridges own an internal port and interface with the bridge name.
        port_names.push(json!(["named-uuid", "bridge_port"]));
        port_rows.push(json!({
            "op": "insert",
            "table": "Port",
            "uuid-name": "bridge_port",
            "row": {
                "name": bridge_name,
                "interfaces": ["set", [[
                    "named-uuid", "bridge_iface"
                ]]],
            },
        }));
        port_rows.push(json!({
            "op": "insert",
            "table": "Interface",
            "uuid-name": "bridge_iface",
            "row": {
                "name": bridge_name,
                "type": "internal",
            },
        }));
        for (index, port) in ports.iter().enumerate() {
            let members = port
                .link_aggregation
                .as_ref()
                .map(|bond| bond.ports.as_slice())
                .filter(|members| !members.is_empty())
                .unwrap_or_else(|| std::slice::from_ref(port));
            let interface_refs = members
                .iter()
                .enumerate()
                .map(|(member_index, _)| {
                    json!([
                        "named-uuid",
                        format!("iface{index}_{member_index}")
                    ])
                })
                .collect::<Vec<_>>();
            port_names.push(json!(["named-uuid", format!("port{index}")]));
            let mut port_row = json!({
                "name": port.name,
                "interfaces": ["set", interface_refs],
            });
            if let Some(ids) = port.external_ids.as_ref() {
                add_string_map(&mut port_row, "external_ids", ids);
            }
            add_vlan(&mut port_row, port);
            add_bond(&mut port_row, port);
            port_rows.push(json!({
                "op": "insert",
                "table": "Port",
                "uuid-name": format!("port{index}"),
                "row": port_row,
            }));
            for (member_index, member) in members.iter().enumerate() {
                port_rows.push(json!({
                    "op": "insert",
                    "table": "Interface",
                    "uuid-name": format!("iface{index}_{member_index}"),
                    "row": {
                        "name": member.name,
                        "type": if member.name == *bridge_name { "internal" } else { "system" },
                    },
                }));
            }
        }
        let mut bridge_row = json!({
            "name": bridge_name,
            "ports": ["set", port_names],
        });
        if let Some(external_ids) = external_ids {
            add_string_map(&mut bridge_row, "external_ids", external_ids);
        }
        if let Some(mode) = fail_mode {
            bridge_row["fail_mode"] = Value::String(mode.to_owned());
        }
        if let Some(datapath_type) = datapath_type {
            bridge_row["datapath_type"] =
                Value::String(datapath_type.to_owned());
        }
        operations.push(json!({
            "op": "insert",
            "table": "Bridge",
            "uuid-name": "bridge",
            "row": bridge_row,
        }));
        operations.extend(port_rows);
        operations.push(json!({
            "op": "mutate",
            "table": "Open_vSwitch",
            "where": [],
            "mutations": [[
                "bridges",
                "insert",
                ["set", [["named-uuid", "bridge"]]],
            ]],
        }));
        self.transact(operations).map(|_| ())
    }

    /// Deletes one OVS bridge and its owned rows.
    pub fn delete_bridge(&mut self, name: &str) -> Result<(), Error> {
        let bridges = self.select(
            "Bridge",
            &["_uuid", "name", "ports"],
            &[condition("name", "==", json!(name))],
        )?;
        let Some(bridge) = bridges.first() else {
            return Ok(());
        };
        let bridge_uuid = uuid_value(bridge, "_uuid")?;
        let ports = uuid_array(bridge, "ports");
        let mut operations = vec![json!({
            "op": "delete",
            "table": "Bridge",
            "where": [condition("_uuid", "==", json!(["uuid", bridge_uuid]))],
        })];
        for port_uuid in ports {
            let port = self.select(
                "Port",
                &["_uuid", "interfaces"],
                &[condition("_uuid", "==", json!(["uuid", port_uuid]))],
            )?;
            for row in port {
                operations.push(json!({
                    "op": "delete",
                    "table": "Port",
                    "where": [condition("_uuid", "==", json!(["uuid", uuid_value(&row, "_uuid")?]))],
                }));
                for interface_uuid in uuid_array(&row, "interfaces") {
                    operations.push(json!({
                        "op": "delete",
                        "table": "Interface",
                        "where": [condition("_uuid", "==", json!(["uuid", interface_uuid]))],
                    }));
                }
            }
        }
        operations.push(json!({
            "op": "mutate",
            "table": "Open_vSwitch",
            "where": [],
            "mutations": [[
                "bridges",
                "delete",
                ["set", [["uuid", bridge_uuid]]],
            ]],
        }));
        self.transact(operations).map(|_| ())
    }

    /// Queries OVS bridge and port configuration.
    pub fn bridges(&mut self) -> Result<Vec<OvsBridgeStatus>, Error> {
        let bridges =
            self.select("Bridge", &["name", "ports", "external_ids"], &[])?;
        let ports = self.select(
            "Port",
            &["_uuid", "name", "interfaces", "external_ids"],
            &[],
        )?;
        let interfaces = self.select("Interface", &["_uuid", "name"], &[])?;
        let mut result = Vec::new();
        for bridge in bridges {
            let name = string_value(&bridge, "name").unwrap_or_default();
            let mut port_statuses = Vec::new();
            for port_uuid in uuid_array(&bridge, "ports") {
                let Some(port) = ports.iter().find(|port| {
                    uuid_value(port, "_uuid").ok().as_deref()
                        == Some(port_uuid.as_str())
                }) else {
                    continue;
                };
                port_statuses.push(OvsPortStatus {
                    name: string_value(port, "name").unwrap_or_default(),
                    interfaces: uuid_array(port, "interfaces")
                        .into_iter()
                        .filter_map(|uuid| {
                            interfaces
                                .iter()
                                .find(|interface| {
                                    uuid_value(interface, "_uuid")
                                        .ok()
                                        .as_deref()
                                        == Some(uuid.as_str())
                                })
                                .and_then(|interface| {
                                    string_value(interface, "name")
                                })
                        })
                        .collect(),
                    external_ids: string_map(port, "external_ids"),
                });
            }
            result.push(OvsBridgeStatus {
                name,
                ports: port_statuses,
                external_ids: string_map(&bridge, "external_ids"),
            });
        }
        result.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(result)
    }

    fn select(
        &mut self,
        table: &str,
        columns: &[&str],
        conditions: &[Value],
    ) -> Result<Vec<Value>, Error> {
        let reply = self.transact(vec![json!({
            "op": "select",
            "table": table,
            "where": conditions,
            "columns": columns,
        })])?;
        reply
            .first()
            .and_then(|value| value.get("rows"))
            .and_then(Value::as_array)
            .cloned()
            .ok_or_else(|| {
                invalid(format!("invalid OVSDB {table} select reply"))
            })
    }

    fn transact(
        &mut self,
        operations: Vec<Value>,
    ) -> Result<Vec<Value>, Error> {
        self.next_id = self.next_id.wrapping_add(1);
        let id = self.next_id;
        let mut params = vec![Value::String(OVS_DATABASE.to_owned())];
        params.extend(operations);
        let request = json!({
            "method": "transact",
            "params": params,
            "id": id,
        });
        let bytes = serde_json::to_vec(&request).map_err(|error| {
            invalid(format!("serialize OVSDB request: {error}"))
        })?;
        self.socket
            .write_all(&bytes)
            .and_then(|()| self.socket.write_all(b"\n"))
            .and_then(|()| self.socket.flush())
            .map_err(|error| Error::from_io("write OVSDB request", &error))?;
        let mut buffer = Vec::new();
        loop {
            let mut chunk = [0_u8; 4096];
            let count = self
                .socket
                .read(&mut chunk)
                .map_err(|error| Error::from_io("read OVSDB reply", &error))?;
            if count == 0 {
                return Err(invalid("OVSDB closed the connection"));
            }
            buffer.extend_from_slice(&chunk[..count]);
            if buffer.len() > MAX_REPLY_BYTES {
                return Err(invalid("OVSDB reply exceeds the size limit"));
            }
            if let Ok(reply) = serde_json::from_slice::<RpcReply>(&buffer) {
                if reply.id != id {
                    return Err(invalid("OVSDB reply ID mismatch"));
                }
                if let Some(error) = reply.error {
                    return Err(Error::new(
                        ErrorCode::Io,
                        format!(
                            "OVSDB transaction failed: {}{}",
                            error.error,
                            error
                                .details
                                .map(|details| format!(" ({details})"))
                                .unwrap_or_default()
                        ),
                        Retryability::AfterExternalChange,
                    ));
                }
                let result =
                    reply.result.as_array().cloned().ok_or_else(|| {
                        invalid("OVSDB reply is not an array")
                    })?;
                for operation in &result {
                    if let Some(error) = operation.get("error") {
                        let details = operation
                            .get("details")
                            .and_then(Value::as_str)
                            .map(|details| format!(" ({details})"))
                            .unwrap_or_default();
                        return Err(Error::new(
                            ErrorCode::Io,
                            format!(
                                "OVSDB operation failed: {}{details}",
                                error.as_str().unwrap_or("unknown error")
                            ),
                            Retryability::AfterExternalChange,
                        ));
                    }
                }
                return Ok(result);
            }
        }
    }
}

fn condition(column: &str, function: &str, value: Value) -> Value {
    json!([column, function, value])
}

fn add_string_map(
    row: &mut Value,
    column: &str,
    values: &BTreeMap<String, String>,
) {
    if values.is_empty() {
        return;
    }
    row[column] = json!([
        "map",
        values
            .iter()
            .map(|(key, value)| json!([key, value]))
            .collect::<Vec<_>>()
    ]);
}

fn add_vlan(row: &mut Value, port: &OvsBridgePortConfig) {
    let Some(vlan) = &port.vlan else {
        return;
    };
    if let Some(tag) = vlan.tag {
        row["tag"] = json!(tag);
    }
    if let Some(mode) = vlan.mode.as_deref() {
        row["vlan_mode"] = json!(mode);
    }
    if !vlan.trunks.is_empty() {
        row["trunks"] = json!(["set", vlan.trunks]);
    }
}

fn add_bond(row: &mut Value, port: &OvsBridgePortConfig) {
    let Some(bond) = port.link_aggregation.as_ref() else {
        return;
    };
    row["bond_mode"] = json!(bond.mode.as_deref().unwrap_or("balance-slb"));
    if let Some(updelay) = bond.updelay {
        row["bond_updelay"] = json!(updelay);
    }
    if let Some(downdelay) = bond.downdelay {
        row["bond_downdelay"] = json!(downdelay);
    }
}

fn uuid_value(row: &Value, column: &str) -> Result<String, Error> {
    row.get(column)
        .and_then(|value| value.get(1))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .ok_or_else(|| invalid(format!("OVSDB row has no {column} UUID")))
}

fn uuid_array(row: &Value, column: &str) -> Vec<String> {
    row.get(column)
        .and_then(Value::as_array)
        .and_then(|value| value.get(1))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|item| {
            item.get(1).and_then(Value::as_str).map(ToOwned::to_owned)
        })
        .collect()
}

fn string_value(row: &Value, column: &str) -> Option<String> {
    row.get(column)?.as_str().map(ToOwned::to_owned)
}

fn string_map(row: &Value, column: &str) -> BTreeMap<String, String> {
    let mut result = BTreeMap::new();
    let Some(values) = row
        .get(column)
        .and_then(Value::as_array)
        .and_then(|value| value.get(1))
        .and_then(Value::as_array)
    else {
        return result;
    };
    for value in values {
        if let (Some(key), Some(value)) = (
            value.get(0).and_then(Value::as_str),
            value.get(1).and_then(Value::as_str),
        ) {
            result.insert(key.to_owned(), value.to_owned());
        }
    }
    result
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

#[cfg(test)]
#[path = "unit_tests/ovs.rs"]
mod tests;
