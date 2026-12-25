//! Production wall-clock implementation of `nuka_ports::Clock`.
//! This is the ONLY module allowed to call wall-clock methods.

use nuka_ports::Clock;

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl SystemClock {
    pub const fn new() -> Self {
        Self
    }
}

impl Clock for SystemClock {
    #[allow(clippy::disallowed_methods)]
    fn now_unix_millis(&self) -> i64 {
        jiff::Timestamp::now().as_millisecond()
    }
}
