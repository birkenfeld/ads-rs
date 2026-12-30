//! Time intervals used in ADS notification requests.

use std::convert::TryFrom;
use std::num::{TryFromIntError};
use std::time::Duration;

const NANOS_PER_TICK: u64 = 100;

/// A notification interval stored as a 32-bit count of 100 ns ticks.
///
/// Converting from [`Duration`] discards fractions of a tick. Values below
/// 100 ns become [`Self::ZERO`]. Conversion fails if the number of whole
/// ticks exceeds [`u32::MAX`].
///
/// ```
/// use ads::AdsDuration;
/// use std::convert::TryFrom;
/// use std::time::Duration;
///
/// let interval = AdsDuration::try_from(Duration::from_micros(1_500))?;
/// assert_eq!(interval.as_ticks(), 15_000);
/// # Ok::<(), std::num::TryFromIntError>(())
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct AdsDuration(u32);

impl AdsDuration {
    /// A duration of zero ticks.
    pub const ZERO: Self = Self(0);

    /// The longest representable duration, ~429.5 seconds.
    pub const MAX: Self = Self(u32::MAX);

    /// Create a duration from a count of 100 ns ticks.
    pub const fn from_ticks(ticks: u32) -> Self {
        Self(ticks)
    }

    /// Create a duration from whole microseconds.
    /// Saturates if the number of microseconds exceeds the maximum representable duration.
    pub const fn from_micros(micros: u32) -> Self {
        Self::from_ticks(micros.saturating_mul(10))
    }


    /// Create a duration from whole milliseconds.
    /// Saturates if the number of milliseconds exceeds the maximum representable duration.
    pub const fn from_millis(millis: u32) -> Self {
        Self::from_ticks(millis.saturating_mul(10_000))
    }

    /// Create a duration from whole seconds.
    /// Saturates if the number of seconds exceeds the maximum representable duration.
    pub const fn from_secs(secs: u32) -> Self {
        Self::from_ticks(secs.saturating_mul(10_000_000))
    }

    /// Return the number of 100 ns ticks.
    pub const fn as_ticks(&self) -> u32 {
        self.0
    }

    /// Return the number of whole microseconds.
    pub const fn as_micros(&self) -> u32 {
        self.0.saturating_div(10)
    }

    /// Return the total number of whole milliseconds.
    pub const fn as_millis(&self) -> u32 {
        self.0 / 10_000
    }

    /// Return the number of whole seconds.
    pub const fn as_secs(&self) -> u32 {
        self.as_millis() / 1_000
    }

    /// Return the whole milliseconds remaining after the whole seconds.
    pub const fn subsec_millis(&self) -> u32 {
        self.as_millis() % 1_000
    }

    /// Return whether the duration is zero.
    pub const fn is_zero(&self) -> bool {
        self.0 == 0
    }
}

impl TryFrom<Duration> for AdsDuration {
    type Error = TryFromIntError;

    fn try_from(duration: Duration) -> Result<Self, Self::Error> {
        let ticks = duration.as_nanos() / u128::from(NANOS_PER_TICK);
        u32::try_from(ticks).map(Self::from_ticks)
    }
}

impl From<AdsDuration> for Duration {
    fn from(duration: AdsDuration) -> Self {
        Self::from_nanos(u64::from(duration.as_ticks()) * NANOS_PER_TICK)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tick_limits() {
        let max = Duration::new(429, 496_729_500);
        let last_fraction = Duration::new(429, 496_729_599);
        let overflow = Duration::new(429, 496_729_600);

        assert_eq!(AdsDuration::try_from(max), Ok(AdsDuration::MAX));
        assert_eq!(Duration::from(AdsDuration::MAX), max);
        assert_eq!(AdsDuration::try_from(last_fraction), Ok(AdsDuration::MAX));
        assert!(AdsDuration::try_from(overflow).is_err());
    }

    #[test]
    fn truncates_only_fractional_ticks() {
        let interval = Duration::from_nanos(199);
        assert_eq!(AdsDuration::try_from(interval), Ok(AdsDuration::from_ticks(1)));
        assert_eq!(AdsDuration::try_from(Duration::from_nanos(99)), Ok(AdsDuration::ZERO));
    }

    #[test]
    fn whole_and_fractional_seconds() {
        const INTERVAL: AdsDuration = AdsDuration::from_ticks(12_349_999);

        assert_eq!(INTERVAL.as_millis(), 1_234);
        assert_eq!(INTERVAL.as_secs(), 1);
        assert_eq!(INTERVAL.subsec_millis(), 234);
    }
}
