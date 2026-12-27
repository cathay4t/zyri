// SPDX-License-Identifier: Apache-2.0

use zyri::NetworkState;

const IPSEC_DOC: &str = include_str!("../../docs/features/ipsec.md");

fn yaml_examples() -> Vec<&'static str> {
    let mut examples = Vec::new();
    let mut remainder = IPSEC_DOC;
    while let Some(start) = remainder.find("```yaml\n") {
        let block = &remainder[start + "```yaml\n".len()..];
        let Some(end) = block.find("\n```") else {
            break;
        };
        examples.push(&block[..end]);
        remainder = &block[end + "\n```".len()..];
    }
    examples
}

#[test]
fn documented_ipsec_examples_parse_and_validate() {
    let examples = yaml_examples();
    assert_eq!(examples.len(), 2, "unexpected IPsec documentation");
    for (index, example) in examples.iter().enumerate() {
        let state = NetworkState::from_yaml(example.as_bytes()).unwrap_or_else(
            |error| panic!("IPsec example {index} does not parse: {error}"),
        );
        state.validate().unwrap_or_else(|error| {
            panic!("IPsec example {index} is invalid: {error}")
        });
    }
}
