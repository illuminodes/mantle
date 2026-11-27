use std::io::Cursor;

use mantle::codec::Decode;
use mantle::primitives::{Block, BlockHeight};
use mantle_consensus::chain_view::MemoryChainView;
use mantle_consensus::error::ValidationError;
use mantle_consensus::rules::ConsensusRules;
use mantle_consensus::test_helpers::decode_hex;
use mantle_consensus::validation::{
    FixedClock, HeaderValidationExt, validate_block_context_with_clock, validate_block_structure,
};
use serde_json::Value;

/// Mainnet blocks from genesis, and whether BIP54 accepts every one.
struct CoinbaseCase {
    blocks: Vec<Block>,
    valid: bool,
    comment: String,
}

impl CoinbaseCase {
    const CLOCK: FixedClock = FixedClock(u64::MAX / 2);

    fn parse(value: &Value) -> Self {
        let blocks = value["block_chain"]
            .as_array()
            .expect("block_chain")
            .iter()
            .map(|hex| {
                let bytes = decode_hex(hex.as_str().expect("block hex"));
                Block::decode(&mut Cursor::new(&bytes)).expect("block")
            })
            .collect();
        Self {
            blocks,
            valid: value["valid"].as_bool().expect("valid"),
            comment: value["comment"].as_str().expect("comment").to_owned(),
        }
    }

    /// Run the header, structure and contextual checks on each block after
    /// genesis, in order.
    fn accept(&self) -> Result<(), ValidationError> {
        let rules = ConsensusRules::MAINNET.with_bip54_from(BlockHeight::ZERO);
        let (genesis, rest) = self.blocks.split_first().expect("genesis");
        let mut view = MemoryChainView::new().with_rules(rules);
        view.push_header(genesis.header);
        for block in rest {
            block.header.check_pow()?;
            validate_block_structure(block)?;
            validate_block_context_with_clock(block, &view, &Self::CLOCK)?;
            view.push_header(block.header);
        }
        Ok(())
    }
}

#[test]
fn coinbases_follow_the_bip54_coinbase_vectors() {
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("../../data/bip54/coinbases.json")).expect("JSON");
    assert_eq!(cases.len(), 7);

    let failures: Vec<String> = cases
        .iter()
        .map(CoinbaseCase::parse)
        .filter_map(|case| {
            let outcome = case.accept();
            let agrees = match &outcome {
                Ok(()) => case.valid,
                Err(
                    ValidationError::Bip54CoinbaseLocktime
                    | ValidationError::Bip54CoinbaseSequence
                    | ValidationError::NonFinalTransaction { .. },
                ) => !case.valid,
                Err(_) => false,
            };
            (!agrees).then(|| format!("{}: {outcome:?}", case.comment))
        })
        .collect();
    assert!(failures.is_empty(), "{failures:#?}");
}
