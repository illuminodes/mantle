use std::io::Cursor;

use mantle::codec::Decode;
use mantle::primitives::{
    Block, BlockHeader, BlockHeight, BlockTime, BlockVersion, CompactBits, Hash256, Locktime,
    Nonce, OutPoint, Satoshi, Sequence, Transaction, TxIn, TxOut, TxVersion, Witness,
};
use mantle_consensus::error::ValidationError;
use mantle_consensus::test_helpers::decode_hex;
use mantle_consensus::validation::Bip54Block;
use serde_json::Value;

/// A transaction and whether BIP54 allows it in a block.
struct TxSizeCase {
    tx: Transaction,
    valid: bool,
    comment: String,
}

impl TxSizeCase {
    const HEIGHT: BlockHeight = BlockHeight::new(1);

    fn parse(value: &Value) -> Self {
        let bytes = decode_hex(value["tx"].as_str().expect("tx hex"));
        Self {
            tx: Transaction::decode(&mut Cursor::new(&bytes)).expect("tx"),
            valid: value["valid"].as_bool().expect("valid"),
            comment: value["comment"].as_str().expect("comment").to_owned(),
        }
    }

    /// A coinbase meeting the BIP54 coinbase rules at `HEIGHT`.
    fn coinbase() -> Transaction {
        Transaction {
            version: TxVersion::new(1),
            inputs: vec![TxIn {
                previous_output: OutPoint {
                    txid: Hash256::ZERO,
                    vout: u32::MAX,
                },
                script_sig: [Transaction::bip34_height_script(Self::HEIGHT), b"mantle".to_vec()]
                    .concat()
                    .into(),
                sequence: Sequence::new(0),
                witness: Witness::empty(),
            }],
            outputs: vec![TxOut {
                value: Satoshi::new(50_0000_0000),
                script_pubkey: vec![0x51].into(),
            }],
            locktime: Locktime::new(Self::HEIGHT.to_u32() - 1),
        }
    }

    /// The BIP54 block rules on a block holding the coinbase and this
    /// transaction.
    fn check(&self) -> Result<(), ValidationError> {
        let block = Block {
            header: BlockHeader::new(
                BlockVersion::new(4),
                Hash256::ZERO,
                Hash256::ZERO,
                BlockTime::new(0),
                CompactBits::new(0x207f_ffff),
                Nonce::new(0),
            ),
            transactions: vec![Self::coinbase(), self.tx.clone()],
        };
        Bip54Block::new(&block, Self::HEIGHT).check()
    }
}

#[test]
fn blocks_follow_the_bip54_txsize_vectors() {
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("../../data/bip54/txsize.json")).expect("JSON");
    assert_eq!(cases.len(), 13);

    let failures: Vec<String> = cases
        .iter()
        .map(TxSizeCase::parse)
        .filter_map(|case| {
            let outcome = case.check();
            let expected = if case.valid {
                Ok(())
            } else {
                Err(ValidationError::Bip54TransactionSize64 { tx_index: 1 })
            };
            (outcome != expected).then(|| format!("{}: {outcome:?}", case.comment))
        })
        .collect();
    assert!(failures.is_empty(), "{failures:#?}");
}
