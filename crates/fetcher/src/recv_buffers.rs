/// The provided-buffer pool every peer's receives land in.
///
/// The kernel cycles through all of it, so it ends up resident in full:
/// `count * size` bytes. [`Self::REPLAY`] suits downloading the whole chain
/// from many peers at once; a client that keeps up with the tip needs far
/// less.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecvBuffers {
    count: u32,
    size: u32,
}

impl RecvBuffers {
    /// 4,096 buffers of 256 KiB: 1 GiB.
    pub const REPLAY: Self = Self {
        count: 4_096,
        size: 256 * 1024,
    };

    /// 512 buffers of 256 KiB: 128 MiB.
    pub const LIGHT: Self = Self {
        count: 512,
        size: 256 * 1024,
    };

    /// `count` is rounded up to a power of two, as the kernel requires, and
    /// both values are at least one.
    #[must_use]
    pub const fn new(count: u32, size: u32) -> Self {
        let count = if count == 0 { 1 } else { count };
        Self {
            count: match count.checked_next_power_of_two() {
                Some(rounded) => rounded,
                None => 1 << 31,
            },
            size: if size == 0 { 1 } else { size },
        }
    }

    #[must_use]
    pub const fn count(self) -> u32 {
        self.count
    }

    #[must_use]
    pub const fn size(self) -> u32 {
        self.size
    }

    /// Bytes the pool holds once the kernel has used every buffer.
    #[must_use]
    pub const fn bytes(self) -> u64 {
        self.count as u64 * self.size as u64
    }
}

impl Default for RecvBuffers {
    fn default() -> Self {
        Self::REPLAY
    }
}

#[cfg(test)]
mod tests {
    use super::RecvBuffers;

    #[test]
    fn the_presets_hold_what_they_say() {
        assert_eq!(RecvBuffers::REPLAY.bytes(), 1 << 30);
        assert_eq!(RecvBuffers::LIGHT.bytes(), 128 << 20);
    }

    #[test]
    fn a_count_is_rounded_up_to_a_power_of_two_and_zero_is_one() {
        assert_eq!(RecvBuffers::new(500, 1024).count(), 512);
        assert_eq!(RecvBuffers::new(0, 0), RecvBuffers::new(1, 1));
    }
}
