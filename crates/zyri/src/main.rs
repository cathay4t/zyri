#![forbid(unsafe_code)]

fn main() {
    let protocol = zyri_proto::PROTOCOL_VERSION;
    let model = zyri_model::ContractVersion::CURRENT;
    assert_eq!(protocol, zyri_client::protocol_version());
    assert_eq!(model, zyri_client::model_contract_version());
    println!(
        "zyri {} (protocol {protocol}, model {model})",
        env!("CARGO_PKG_VERSION")
    );
}
