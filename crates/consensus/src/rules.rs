use mantle::network::Network;
use mantle::primitives::{BlockHeight, BlockVersion, CompactBits};

use crate::script::ScriptFlags;
use crate::validation::BIP34_HEIGHT;

/// The consensus parameters that differ between networks: the
/// proof-of-work limit, the testnet minimum-difficulty exception, and the
/// heights at which the buried soft forks and BIP54 take effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsensusRules {
    pub(crate) pow_limit: CompactBits,
    pub(crate) allow_min_difficulty: bool,
    pub(crate) p2sh_height: BlockHeight,
    pub(crate) bip34_height: BlockHeight,
    pub(crate) bip66_height: BlockHeight,
    pub(crate) bip65_height: BlockHeight,
    pub(crate) csv_height: BlockHeight,
    pub(crate) segwit_height: BlockHeight,
    pub(crate) taproot_height: BlockHeight,
    pub(crate) bip54_height: Option<BlockHeight>,
}

impl ConsensusRules {
    /// Core instead enables P2SH, WITNESS and TAPROOT from genesis and
    /// exempts two blocks (`…9c22` at 170,060 and `…95ad` at 692,261). Both
    /// lie below the activation heights here, so the two schemes agree on
    /// the mainnet chain; `tests_script_flag_history` checks the two exempt
    /// spends.
    pub const MAINNET: Self = Self {
        pow_limit: CompactBits::new(0x1d00_ffff),
        allow_min_difficulty: false,
        p2sh_height: BlockHeight::new(173_805),
        bip34_height: BIP34_HEIGHT,
        bip66_height: BlockHeight::new(363_725),
        bip65_height: BlockHeight::new(388_381),
        csv_height: BlockHeight::new(419_328),
        segwit_height: BlockHeight::new(481_824),
        taproot_height: BlockHeight::new(709_633),
        bip54_height: None,
    };

    /// BIP95: every mainnet soft fork and BIP54 from block 1, a minimum
    /// difficulty of about one million, and no minimum-difficulty exception.
    pub const TESTNET5: Self = Self {
        pow_limit: CompactBits::new(0x1a0f_ffff),
        allow_min_difficulty: false,
        p2sh_height: BlockHeight::new(1),
        bip34_height: BlockHeight::new(1),
        bip66_height: BlockHeight::new(1),
        bip65_height: BlockHeight::new(1),
        csv_height: BlockHeight::new(1),
        segwit_height: BlockHeight::new(1),
        taproot_height: BlockHeight::new(1),
        bip54_height: Some(BlockHeight::new(1)),
    };

    /// These rules with BIP54 enforced from `height`.
    #[must_use]
    pub const fn with_bip54_from(self, height: BlockHeight) -> Self {
        Self {
            bip54_height: Some(height),
            ..self
        }
    }

    /// The script verification flags in force at `height`.
    #[must_use]
    pub fn script_flags(&self, height: BlockHeight) -> ScriptFlags {
        [
            (self.p2sh_height, ScriptFlags::P2SH),
            (self.bip66_height, ScriptFlags::DERSIG),
            (self.bip65_height, ScriptFlags::CHECKLOCKTIMEVERIFY),
            (self.csv_height, ScriptFlags::CHECKSEQUENCEVERIFY),
            (self.segwit_height, ScriptFlags::WITNESS.union(ScriptFlags::NULLDUMMY)),
            (self.taproot_height, ScriptFlags::TAPROOT),
        ]
        .into_iter()
        .filter(|(activation, _)| height >= *activation)
        .fold(ScriptFlags::NONE, |flags, (_, bits)| flags | bits)
    }

    /// The lowest block version allowed at `height` (BIP34, BIP66, BIP65).
    pub(crate) fn min_block_version(&self, height: BlockHeight) -> BlockVersion {
        BlockVersion::new(if height >= self.bip65_height {
            4
        } else if height >= self.bip66_height {
            3
        } else if height >= self.bip34_height {
            2
        } else {
            1
        })
    }

    pub(crate) fn bip54_active(&self, height: BlockHeight) -> bool {
        self.bip54_height.is_some_and(|activation| height >= activation)
    }
}

impl Default for ConsensusRules {
    fn default() -> Self {
        Self::MAINNET
    }
}

/// The consensus rules each network follows.
pub trait NetworkRulesExt {
    /// `None` for a network whose rules are not implemented.
    fn consensus_rules(self) -> Option<ConsensusRules>;

    /// The rules a header chain follows: the full rules where they are
    /// implemented, otherwise mainnet's with the testnet3/testnet4
    /// minimum-difficulty exception where it applies.
    fn header_rules(self) -> ConsensusRules;
}

impl NetworkRulesExt for Network {
    fn consensus_rules(self) -> Option<ConsensusRules> {
        match self {
            Self::Mainnet => Some(ConsensusRules::MAINNET),
            Self::Testnet5 => Some(ConsensusRules::TESTNET5),
            _ => None,
        }
    }

    fn header_rules(self) -> ConsensusRules {
        self.consensus_rules().unwrap_or(ConsensusRules {
            allow_min_difficulty: matches!(self, Self::Testnet3 | Self::Testnet4),
            ..ConsensusRules::MAINNET
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mainnet_script_flags_accumulate_with_height() {
        let flags = |h| ConsensusRules::MAINNET.script_flags(BlockHeight::new(h));
        assert_eq!(flags(0), ScriptFlags::NONE);
        assert!(flags(200_000).contains(ScriptFlags::P2SH));
        assert!(!flags(200_000).contains(ScriptFlags::DERSIG));
        for bit in [
            ScriptFlags::P2SH,
            ScriptFlags::DERSIG,
            ScriptFlags::CHECKLOCKTIMEVERIFY,
            ScriptFlags::CHECKSEQUENCEVERIFY,
            ScriptFlags::WITNESS,
            ScriptFlags::NULLDUMMY,
            ScriptFlags::TAPROOT,
        ] {
            assert!(flags(800_000).contains(bit));
        }
    }

    #[test]
    fn testnet5_enforces_every_soft_fork_from_block_1() {
        let rules = ConsensusRules::TESTNET5;
        let one = BlockHeight::new(1);
        assert_eq!(
            rules.script_flags(one),
            ConsensusRules::MAINNET.script_flags(BlockHeight::new(800_000))
        );
        assert_eq!(rules.min_block_version(one), BlockVersion::new(4));
        assert!(rules.bip54_active(one));
        assert!(!ConsensusRules::MAINNET.bip54_active(BlockHeight::new(u32::MAX)));
    }

    #[test]
    fn only_mainnet_and_testnet5_have_rules() {
        assert_eq!(Network::Mainnet.consensus_rules(), Some(ConsensusRules::MAINNET));
        assert_eq!(Network::Testnet5.consensus_rules(), Some(ConsensusRules::TESTNET5));
        assert_eq!(Network::Testnet4.consensus_rules(), None);
    }

    #[test]
    fn only_testnet3_and_testnet4_headers_allow_minimum_difficulty() {
        assert!(Network::Testnet4.header_rules().allow_min_difficulty);
        assert!(Network::Testnet3.header_rules().allow_min_difficulty);
        assert!(!Network::Testnet5.header_rules().allow_min_difficulty);
        assert!(!Network::Signet.header_rules().allow_min_difficulty);
    }
}
