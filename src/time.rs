//! Time without a clock: adapters read their own clock and hand the core a [`Timestamp`].

use core::ops::Add;
use core::time::Duration;

/// A point on a monotonic clock, in microseconds since an origin the adapter chooses.
///
/// Only differences between timestamps of one adapter mean anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Timestamp(u64);

impl Timestamp {
    /// The timestamp `micros` microseconds after the origin.
    pub const fn from_micros(micros: u64) -> Self {
        Self(micros)
    }

    /// Microseconds since the origin.
    pub const fn as_micros(self) -> u64 {
        self.0
    }

    /// The timestamp `elapsed` after the origin, saturating at the largest one.
    pub fn from_duration(elapsed: Duration) -> Self {
        Self(u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX))
    }

    /// Time from `earlier` to `self`; zero when `earlier` is later.
    pub fn saturating_duration_since(self, earlier: Self) -> Duration {
        Duration::from_micros(self.0.saturating_sub(earlier.0))
    }
}

impl Add<Duration> for Timestamp {
    type Output = Self;

    /// Saturates at the largest timestamp instead of overflowing.
    fn add(self, rhs: Duration) -> Self {
        Self(self.0.saturating_add(Self::from_duration(rhs).0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_between_timestamps() {
        let start = Timestamp::from_micros(1_000);
        let later = start + Duration::from_millis(3);
        assert_eq!(later.as_micros(), 4_000);
        assert_eq!(
            later.saturating_duration_since(start),
            Duration::from_millis(3)
        );
        assert_eq!(start.saturating_duration_since(later), Duration::ZERO);
    }

    #[test]
    fn a_duration_from_the_origin_saturates() {
        assert_eq!(
            Timestamp::from_duration(Duration::from_millis(2)).as_micros(),
            2_000
        );
        assert_eq!(
            Timestamp::from_duration(Duration::MAX).as_micros(),
            u64::MAX
        );
    }

    #[test]
    fn adding_saturates_at_the_end_of_time() {
        let end = Timestamp::from_micros(u64::MAX - 1) + Duration::from_secs(1);
        assert_eq!(end.as_micros(), u64::MAX);
        assert_eq!((Timestamp::default() + Duration::MAX).as_micros(), u64::MAX);
    }
}
