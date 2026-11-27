use mantle::primitives::{Block, BlockHeight, Sequence};

use crate::error::ValidationError;

/// The BIP54 rules that need only the block and its height: no transaction
/// may be exactly 64 bytes without its witness, and the coinbase must be
/// timelocked to the previous height with a non-final input sequence.
pub struct Bip54Block<'b> {
    block: &'b Block,
    height: BlockHeight,
}

impl<'b> Bip54Block<'b> {
    const INVALID_TX_NONWITNESS_SIZE: usize = 64;

    #[must_use]
    pub fn new(block: &'b Block, height: BlockHeight) -> Self {
        Self { block, height }
    }

    /// # Errors
    /// `Bip54TransactionSize64`, `Bip54CoinbaseLocktime` or
    /// `Bip54CoinbaseSequence`.
    pub fn check(&self) -> Result<(), ValidationError> {
        if let Some(tx_index) = self
            .block
            .transactions
            .iter()
            .position(|tx| tx.base_encoded_len() == Self::INVALID_TX_NONWITNESS_SIZE)
        {
            return Err(ValidationError::Bip54TransactionSize64 { tx_index });
        }
        let coinbase = &self.block.transactions[0];
        if coinbase.locktime.to_u32() != self.height.to_u32().saturating_sub(1) {
            return Err(ValidationError::Bip54CoinbaseLocktime);
        }
        if coinbase.inputs[0].sequence == Sequence::MAX {
            return Err(ValidationError::Bip54CoinbaseSequence);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use mantle::primitives::{
        Hash256, Locktime, OutPoint, Satoshi, Transaction, TxIn, TxOut, TxVersion, Witness,
    };

    use super::*;

    struct Fixture;

    impl Fixture {
        const HEIGHT: BlockHeight = BlockHeight::new(4);

        fn coinbase(locktime: u32, sequence: Sequence) -> Transaction {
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
                    sequence,
                    witness: Witness::empty(),
                }],
                outputs: vec![TxOut {
                    value: Satoshi::new(1),
                    script_pubkey: vec![0x51, 0x51, 0x75].into(),
                }],
                locktime: Locktime::new(locktime),
            }
        }

        fn spend(script_pubkey_len: usize) -> Transaction {
            Transaction {
                version: TxVersion::new(2),
                inputs: vec![TxIn {
                    previous_output: OutPoint {
                        txid: Hash256::from_bytes([0x83; 32]),
                        vout: 21,
                    },
                    script_sig: Vec::new().into(),
                    sequence: Sequence::MAX,
                    witness: Witness::from_slice(&[&[0x42; 8][..]]),
                }],
                outputs: vec![TxOut {
                    value: Satoshi::new(0),
                    script_pubkey: vec![0x51; script_pubkey_len].into(),
                }],
                locktime: Locktime::new(0),
            }
        }

        fn block(txs: Vec<Transaction>) -> Block {
            Block {
                header: mantle::primitives::BlockHeader::new(
                    mantle::primitives::BlockVersion::new(4),
                    Hash256::ZERO,
                    Hash256::ZERO,
                    mantle::primitives::BlockTime::new(0),
                    mantle::primitives::CompactBits::new(0x207f_ffff),
                    mantle::primitives::Nonce::new(0),
                ),
                transactions: txs,
            }
        }

        fn check(txs: Vec<Transaction>) -> Result<(), ValidationError> {
            Bip54Block::new(&Self::block(txs), Self::HEIGHT).check()
        }
    }

    #[test]
    fn the_coinbase_must_lock_to_the_previous_height_with_a_non_final_sequence() {
        let ok = Sequence::new(0xffff_fffe);
        assert_eq!(Fixture::check(vec![Fixture::coinbase(3, ok)]), Ok(()));
        assert_eq!(Fixture::check(vec![Fixture::coinbase(3, Sequence::new(0))]), Ok(()));
        for locktime in [2, 4, 21] {
            assert_eq!(
                Fixture::check(vec![Fixture::coinbase(locktime, ok)]),
                Err(ValidationError::Bip54CoinbaseLocktime)
            );
        }
        assert_eq!(
            Fixture::check(vec![Fixture::coinbase(3, Sequence::MAX)]),
            Err(ValidationError::Bip54CoinbaseSequence)
        );
    }

    #[test]
    fn only_a_64_byte_witness_stripped_transaction_is_refused() {
        let cb = || Fixture::coinbase(3, Sequence::new(0));
        assert_eq!(Fixture::spend(4).base_encoded_len(), 64);
        assert_eq!(
            Fixture::check(vec![cb(), Fixture::spend(4)]),
            Err(ValidationError::Bip54TransactionSize64 { tx_index: 1 })
        );
        assert_eq!(Fixture::check(vec![cb(), Fixture::spend(3)]), Ok(()));
        assert_eq!(Fixture::check(vec![cb(), Fixture::spend(5)]), Ok(()));
    }
}
