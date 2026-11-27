use std::io::Cursor;

use mantle::codec::Decode;
use mantle::primitives::{BlockHeader, BlockHeight};
use mantle_consensus::error::ValidationError;
use mantle_consensus::header_chain::HeaderChain;
use mantle_consensus::rules::ConsensusRules;
use mantle_consensus::test_helpers::decode_hex;
use mantle_consensus::validation::FixedClock;
use serde_json::Value;

/// One path through the vector tree: mainnet headers from genesis, and
/// whether BIP54 accepts the whole chain.
struct TimestampCase {
    headers: Vec<BlockHeader>,
    valid: bool,
    comment: String,
}

impl TimestampCase {
    const CLOCK: FixedClock = FixedClock(u64::MAX / 2);

    /// Every leaf under `node`, each holding `prefix` followed by the
    /// headers along its path.
    fn collect(node: &Value, mut prefix: Vec<BlockHeader>, cases: &mut Vec<Self>) {
        prefix.extend(node["block_headers"].as_array().expect("block_headers").iter().map(|hex| {
            let bytes = decode_hex(hex.as_str().expect("header hex"));
            BlockHeader::decode(&mut Cursor::new(&bytes)).expect("header")
        }));
        match node["extensions"].as_array() {
            Some(children) => {
                for child in children {
                    Self::collect(child, prefix.clone(), cases);
                }
            }
            None => cases.push(Self {
                headers: prefix,
                valid: node["valid"].as_bool().expect("valid"),
                comment: node["comment"].as_str().expect("comment").to_owned(),
            }),
        }
    }

    fn sync(&self, rules: ConsensusRules) -> Result<(), ValidationError> {
        let (genesis, rest) = self.headers.split_first().expect("genesis");
        let mut chain = HeaderChain::from_genesis(*genesis, rules);
        rest.iter()
            .try_for_each(|header| chain.extend(*header, &Self::CLOCK).map(|_| ()))
    }
}

#[test]
fn header_chains_follow_the_bip54_timestamp_vectors() {
    let tree: Value =
        serde_json::from_str(include_str!("../../data/bip54/timestamps.json")).expect("JSON");
    let mut cases = Vec::new();
    TimestampCase::collect(&tree, Vec::new(), &mut cases);
    assert_eq!(cases.len(), 9);

    let bip54 = ConsensusRules::MAINNET.with_bip54_from(BlockHeight::ZERO);
    let failures: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let without = case.sync(ConsensusRules::MAINNET);
            let with = case.sync(bip54);
            let agrees = without.is_ok()
                && match &with {
                    Ok(()) => case.valid,
                    Err(
                        ValidationError::TimewarpAttack | ValidationError::NegativeRetargetInterval,
                    ) => !case.valid,
                    Err(_) => false,
                };
            (!agrees).then(|| format!("{}: without {without:?}, with {with:?}", case.comment))
        })
        .collect();
    assert!(failures.is_empty(), "{failures:#?}");
}
