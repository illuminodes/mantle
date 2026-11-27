use mantle::primitives::{
    Block, BlockHeader, BlockHeight, BlockTime, BlockVersion, CompactBits, Hash256, Locktime,
    Nonce, OutPoint, Satoshi, Sequence, Transaction, TxHash, TxIn, TxOut, TxVersion, Witness,
};

use super::connect::{block_subsidy, connect_block};
use super::header_context::HeaderContextExt;
use super::pow::{RETARGET_INTERVAL, expected_nbits};
use super::{FixedClock, SkippedScripts};
use crate::chain_view::{ChainView, Coin, ConnectScratch, MemoryChainView};
use crate::error::ValidationError;
use crate::merkle::compute_merkle_root;
use crate::rules::ConsensusRules;

/// Contextual checks do not test proof of work, so headers need no mining.
const RULES: ConsensusRules = ConsensusRules::TESTNET5;

struct Chain;

impl Chain {
    const CLOCK: FixedClock = FixedClock(u64::MAX / 2);

    fn header(prev: Hash256, time: u32, bits: CompactBits) -> BlockHeader {
        BlockHeader::new(BlockVersion::new(4), prev, Hash256::ZERO, BlockTime::new(time), bits, Nonce::new(0))
    }

    /// Headers at heights `0..len`, timed by `time_at`.
    fn view(len: u32, rules: ConsensusRules, bits: CompactBits, time_at: impl Fn(u32) -> u32) -> MemoryChainView {
        let mut view = MemoryChainView::new().with_rules(rules);
        let mut prev = Hash256::ZERO;
        for height in 0..len {
            let header = Self::header(prev, time_at(height), bits);
            prev = header.hash();
            view.push_header(header);
        }
        view
    }

    fn next(view: &MemoryChainView, time: u32) -> BlockHeader {
        let tip = view.get_header_at(view.tip().height).expect("view").expect("tip");
        Self::header(tip.hash(), time, tip.bits())
    }
}

#[test]
fn the_first_block_of_a_period_may_be_at_most_two_hours_before_its_parent() {
    let base = 1_800_000_000;
    let parent_time = base + (RETARGET_INTERVAL - 1) * 600 + 10_000;
    let view = Chain::view(RETARGET_INTERVAL, RULES, RULES.pow_limit, |h| {
        if h == RETARGET_INTERVAL - 1 { parent_time } else { base + h * 600 }
    });

    let at_grace = Chain::next(&view, parent_time - 7_200);
    assert_eq!(
        at_grace.check_context(&view, &Chain::CLOCK).map(|c| c.height),
        Ok(BlockHeight::new(RETARGET_INTERVAL))
    );
    let past_grace = Chain::next(&view, parent_time - 7_201);
    assert_eq!(
        past_grace.check_context(&view, &Chain::CLOCK),
        Err(ValidationError::TimewarpAttack)
    );
    let mainnet = ConsensusRules::MAINNET;
    let mainnet = Chain::view(RETARGET_INTERVAL, mainnet, mainnet.pow_limit, |h| {
        if h == RETARGET_INTERVAL - 1 { parent_time } else { base + h * 600 }
    });
    assert!(Chain::next(&mainnet, parent_time - 7_201).check_context(&mainnet, &Chain::CLOCK).is_ok());
}

#[test]
fn the_last_block_of_a_period_may_not_be_earlier_than_its_first() {
    let first_time = 2_000_000_000;
    let view = Chain::view(RETARGET_INTERVAL - 1, RULES, RULES.pow_limit, |h| {
        if h == 0 { first_time } else { 1_800_000_000 + h * 600 }
    });

    assert!(Chain::next(&view, first_time).check_context(&view, &Chain::CLOCK).is_ok());
    assert_eq!(
        Chain::next(&view, first_time - 1).check_context(&view, &Chain::CLOCK),
        Err(ValidationError::NegativeRetargetInterval)
    );
}

#[test]
fn testnet5_retargets_clamp_to_its_own_pow_limit() {
    let limit = ConsensusRules::TESTNET5.pow_limit;
    let slow = |rules| Chain::view(RETARGET_INTERVAL, rules, limit, |h| 1_800_000_000 + h * 2_400);
    let next_bits = |view: &MemoryChainView| {
        let parent_height = BlockHeight::new(RETARGET_INTERVAL - 1);
        let parent = view.get_header_at(parent_height).expect("view").expect("parent");
        expected_nbits(parent_height, parent, view, BlockTime::new(0)).expect("bits")
    };
    assert_eq!(next_bits(&slow(ConsensusRules::TESTNET5)), limit);
    assert!(next_bits(&slow(ConsensusRules::MAINNET)).to_target() > limit.to_target());
}

struct Spend {
    view: MemoryChainView,
    funded: OutPoint,
}

impl Spend {
    const HEIGHT: BlockHeight = BlockHeight::new(200);

    /// A coin whose bare scriptPubKey holds 125 `OP_CHECKMULTISIG`s: 2,500
    /// BIP54 sigops, exactly the limit.
    fn new(rules: ConsensusRules) -> Self {
        let mut view = MemoryChainView::new().with_rules(rules);
        let funded = OutPoint {
            txid: Hash256::from_bytes([0x88; 32]),
            vout: 0,
        };
        view.insert_coin(
            funded,
            Coin {
                value: Satoshi::new(10_000),
                script_pubkey: vec![0xae; 125].into(),
                height: BlockHeight::new(1),
                coinbase: false,
            },
        );
        Self { view, funded }
    }

    fn connect(&self, script_sig: Vec<u8>) -> Result<(), ValidationError> {
        let coinbase = Transaction {
            version: TxVersion::new(1),
            inputs: vec![TxIn {
                previous_output: OutPoint {
                    txid: Hash256::ZERO,
                    vout: u32::MAX,
                },
                script_sig: Transaction::bip34_height_script(Self::HEIGHT).into(),
                sequence: Sequence::new(0),
                witness: Witness::empty(),
            }],
            outputs: vec![TxOut {
                value: block_subsidy(Self::HEIGHT),
                script_pubkey: vec![0x51].into(),
            }],
            locktime: Locktime::new(Self::HEIGHT.to_u32() - 1),
        };
        let spend = Transaction {
            version: TxVersion::new(1),
            inputs: vec![TxIn {
                previous_output: self.funded,
                script_sig: script_sig.into(),
                sequence: Sequence::MAX,
                witness: Witness::empty(),
            }],
            outputs: vec![TxOut {
                value: Satoshi::new(10_000),
                script_pubkey: vec![0x51].into(),
            }],
            locktime: Locktime::new(0),
        };
        let txs = vec![coinbase, spend];
        let txids: Vec<Hash256> = txs.iter().map(|t| t.txid().expect("txid")).collect();
        let mut header = Chain::header(Hash256::ZERO, 0, RULES.pow_limit);
        header.set_merkle_root(compute_merkle_root(&txids).expect("non-empty"));
        let block = Block {
            header,
            transactions: txs,
        };
        connect_block(
            &block,
            Self::HEIGHT,
            &self.view,
            &mut Vec::new(),
            &mut ConnectScratch::new(),
            &mut SkippedScripts,
            None,
        )
        .map(|_| ())
    }
}

#[test]
fn a_transaction_may_carry_at_most_2500_bip54_sigops() {
    let push_key_and_checksig = vec![0x51, 0xac];
    let testnet5 = Spend::new(RULES);
    assert_eq!(testnet5.connect(vec![0x51]), Ok(()));
    assert_eq!(
        testnet5.connect(push_key_and_checksig.clone()),
        Err(ValidationError::Bip54SigopsExceeded { tx_index: 1 })
    );
    assert_eq!(Spend::new(ConsensusRules::MAINNET).connect(push_key_and_checksig), Ok(()));
}
