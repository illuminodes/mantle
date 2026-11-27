mod bip30;
mod bip54;
pub(crate) mod block_coins;
mod clock;
mod connect;
mod header_context;
mod pow;
mod script_checks;
mod sequence_locks;
mod sigop_cost;
mod structure;
mod tx_finality;
mod tx_script_context;
mod witness_commitment;

// ── Re-exports (preserve the public API of the old validation.rs) ─────────────

pub use bip30::Bip30;
pub use bip54::Bip54Block;
pub use clock::{Clock, FixedClock, SystemClock};
pub use connect::{BlockHeightExt, connect_block};
pub use header_context::{HeaderContext, HeaderContextExt};
pub use pow::{HeaderValidationExt, RetargetExt};
pub use script_checks::{InlineScripts, ScriptChecks, SkippedScripts};
pub use sigop_cost::SigopCost;
pub use structure::{
    BIP34_HEIGHT, MAX_BLOCK_TRANSACTIONS, MAX_BLOCK_WEIGHT, MAX_COINBASE_SCRIPTSIG_LEN, MAX_MONEY,
    MIN_COINBASE_SCRIPTSIG_LEN, WITNESS_SCALE_FACTOR, validate_block_structure,
    validate_block_structure_reusing, validate_block_wire,
};
pub use tx_script_context::{Prevout, TxScriptContext};
pub use witness_commitment::WitnessCommitment;

// ── Shared constant ───────────────────────────────────────────────────────────

/// Clock drift allowance: blocks may not be more than 2 hours in the future.
pub const MAX_FUTURE_BLOCK_TIME: u64 = 2 * 60 * 60;

// ── Stage 2 imports ───────────────────────────────────────────────────────────

use crate::chain_view::ChainView;
use crate::error::ValidationError;
use clock::SystemClock as _SystemClock;
use tx_finality::TxFinality;

// ── Stage 2: contextual validation ───────────────────────────────────────────

/// Stage 2: contextual validation, using the wall clock for the
/// "≤ now + 2h" timestamp rule.
///
/// Requires the header chain (via `ChainView`), and follows its consensus
/// rules. Does not touch the UTXO set.
///
/// # Errors
/// Returns the first `ValidationError` encountered.
pub fn validate_block_context(
    block: &mantle::primitives::Block,
    view: &impl ChainView,
) -> Result<(), ValidationError> {
    validate_block_context_with_clock(block, view, &_SystemClock)
}

/// Stage 2: contextual validation with an injected clock.
///
/// Same checks as `validate_block_context`, but the caller supplies the
/// "current time" used by the future-timestamp rule. Useful for tests
/// (deterministic clocks) and for historical replay (clock pinned to the
/// block being replayed).
///
/// # Errors
/// Returns the first `ValidationError` encountered.
pub fn validate_block_context_with_clock(
    block: &mantle::primitives::Block,
    view: &impl ChainView,
    clock: &impl Clock,
) -> Result<(), ValidationError> {
    let header = &block.header;
    let rules = view.rules();
    let context = header.check_context(view, clock)?;
    let height = context.height;

    if height >= rules.bip34_height && !block.transactions[0].validate_bip34(height) {
        return Err(ValidationError::Bip34HeightMissing);
    }

    let cutoff = if height >= rules.csv_height {
        context.median_time_past
    } else {
        header.time()
    };
    TxFinality::new(height, cutoff).check(block)?;
    WitnessCommitment::check(block, height >= rules.segwit_height)?;
    if rules.bip54_active(height) {
        Bip54Block::new(block, height).check()?;
    }

    Ok(())
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_bip30;
#[cfg(test)]
mod tests_bip54;
#[cfg(test)]
mod tests_block_rules;
#[cfg(test)]
mod tests_lax_der;
#[cfg(test)]
mod tests_script_cache;
#[cfg(test)]
mod tests_script_flag_history;
