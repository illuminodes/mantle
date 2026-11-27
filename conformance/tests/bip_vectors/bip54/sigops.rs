use std::io::Cursor;

use mantle::codec::Decode;
use mantle::primitives::{Transaction, TxOut};
use mantle_consensus::test_helpers::decode_hex;
use mantle_consensus::validation::SigopCost;
use serde_json::Value;

/// A transaction, the outputs its inputs spend, and whether it stays within
/// the BIP54 limit of 2,500 legacy sigops.
struct SigopsCase {
    tx: Transaction,
    spent: Vec<TxOut>,
    valid: bool,
    comment: String,
}

impl SigopsCase {
    fn parse(value: &Value) -> Self {
        let decode = |v: &Value| decode_hex(v.as_str().expect("hex"));
        let spent = value["spent_outputs"]
            .as_array()
            .expect("spent_outputs")
            .iter()
            .map(|hex| TxOut::decode(&mut Cursor::new(&decode(hex))).expect("output"))
            .collect();
        Self {
            tx: Transaction::decode(&mut Cursor::new(&decode(&value["tx"]))).expect("tx"),
            spent,
            valid: value["valid"].as_bool().expect("valid"),
            comment: value["comment"].as_str().expect("comment").to_owned(),
        }
    }

    fn sigops(&self) -> u64 {
        SigopCost::bip54_tx(&self.tx, self.spent.iter().map(|o| o.script_pubkey.as_slice()))
    }
}

#[test]
fn transactions_follow_the_bip54_sigops_vectors() {
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("../../data/bip54/sigops.json")).expect("JSON");
    assert_eq!(cases.len(), 39);

    let failures: Vec<String> = cases
        .iter()
        .map(SigopsCase::parse)
        .filter(|case| (case.sigops() <= SigopCost::MAX_TX_BIP54) != case.valid)
        .map(|case| format!("{}: {} sigops", case.comment, case.sigops()))
        .collect();
    assert!(failures.is_empty(), "{failures:#?}");
}
