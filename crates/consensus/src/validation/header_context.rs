use mantle::primitives::{BlockHeader, BlockHeight, BlockTime};

use crate::chain_view::ChainView;
use crate::error::ValidationError;

use super::MAX_FUTURE_BLOCK_TIME;
use super::clock::Clock;
use super::pow::{HeaderValidationExt, RETARGET_INTERVAL, expected_nbits};

/// Where a header sits once its contextual rules pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderContext {
    pub height: BlockHeight,
    pub median_time_past: BlockTime,
}

/// The contextual rules a header must satisfy against the chain it extends,
/// under the view's consensus rules: expected difficulty, BIP113 median time
/// past, the two-hour future limit, the historical version floors, and the
/// BIP54 retarget-period timestamp rules. Proof of work is checked
/// separately by [`HeaderValidationExt::check_pow`].
pub trait HeaderContextExt {
    /// # Errors
    /// `UnknownParent`, `UnexpectedDifficulty`, `TimestampTooEarly`,
    /// `TimestampTooFarFuture`, `BlockVersionTooLow`, `TimewarpAttack`,
    /// `NegativeRetargetInterval`, or a `ChainView` error.
    fn check_context(
        &self,
        view: &impl ChainView,
        clock: &impl Clock,
    ) -> Result<HeaderContext, ValidationError>;
}

impl HeaderContextExt for BlockHeader {
    fn check_context(
        &self,
        view: &impl ChainView,
        clock: &impl Clock,
    ) -> Result<HeaderContext, ValidationError> {
        let parent = view
            .get_header(&self.prev_block())?
            .ok_or(ValidationError::UnknownParent)?;
        let parent_height = view
            .height_of(&self.prev_block())?
            .ok_or(ValidationError::UnknownParent)?;
        let height = parent_height + 1;

        let expected_bits = expected_nbits(parent_height, parent, view, self.time())?;
        if self.bits() != expected_bits {
            return Err(ValidationError::UnexpectedDifficulty);
        }

        let median_time_past = view.median_time_past(self)?;
        if self.time() <= median_time_past {
            return Err(ValidationError::TimestampTooEarly);
        }
        if u64::from(self.time()) > clock.now_secs() + MAX_FUTURE_BLOCK_TIME {
            return Err(ValidationError::TimestampTooFarFuture);
        }

        self.check_version(height, view.rules())?;
        if view.rules().bip54_active(height) {
            RetargetTimestamps::new(self.time(), height, parent.time()).check(view)?;
        }
        Ok(HeaderContext {
            height,
            median_time_past,
        })
    }
}

/// BIP54 timestamp rules at retarget-period boundaries: the first block of a
/// period may be at most two hours earlier than its parent (timewarp), and
/// the last block may not be earlier than the period's first (Murch-Zawy).
struct RetargetTimestamps {
    time: BlockTime,
    height: BlockHeight,
    parent_time: BlockTime,
}

impl RetargetTimestamps {
    const TIMEWARP_GRACE: u32 = 2 * 60 * 60;

    fn new(time: BlockTime, height: BlockHeight, parent_time: BlockTime) -> Self {
        Self {
            time,
            height,
            parent_time,
        }
    }

    fn check(&self, view: &impl ChainView) -> Result<(), ValidationError> {
        let time = u64::from(self.time);
        match self.height % RETARGET_INTERVAL {
            0 => {
                let floor = u64::from(self.parent_time).saturating_sub(u64::from(Self::TIMEWARP_GRACE));
                if time < floor {
                    return Err(ValidationError::TimewarpAttack);
                }
            }
            last if last == RETARGET_INTERVAL - 1 => {
                let first = view
                    .get_header_at(self.height - (RETARGET_INTERVAL - 1))?
                    .ok_or(ValidationError::UnknownParent)?;
                if time < u64::from(first.time()) {
                    return Err(ValidationError::NegativeRetargetInterval);
                }
            }
            _ => {}
        }
        Ok(())
    }
}
