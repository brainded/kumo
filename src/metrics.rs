use std::sync::{
    Mutex,
    atomic::{AtomicU64, Ordering},
};

use time::{Month, OffsetDateTime};

#[derive(Default)]
pub struct Usage(Mutex<Option<MonthUsage>>);

struct MonthUsage {
    period: (i32, Month),
    bytes: u64,
}

impl Usage {
    pub fn record(&self, bytes: usize) {
        self.update(OffsetDateTime::now_utc(), bytes as u64);
    }

    pub fn current(&self) -> u64 {
        self.update(OffsetDateTime::now_utc(), 0)
    }

    fn update(&self, now: OffsetDateTime, added: u64) -> u64 {
        let period = (now.year(), now.month());
        let mut usage = self.0.lock().unwrap();
        let current = match usage.take() {
            Some(entry) if entry.period == period => entry,
            _ => MonthUsage { period, bytes: 0 },
        };
        let entry = usage.insert(current);
        entry.bytes = entry.bytes.saturating_add(added);
        entry.bytes
    }
}

/// Why Kumo turned a connection, publisher or visitor away.
#[derive(Clone, Copy)]
pub enum Refusal {
    Tls,
    Login,
    AddressLimit,
    ConnectionLimit,
    HttpLimit,
    SessionLimit,
    StreamLimit,
}

/// Labels in the order of `Refusal`.
const REASONS: [&str; 7] = [
    "tls",
    "login",
    "address_limit",
    "connection_limit",
    "http_limit",
    "session_limit",
    "stream_limit",
];

#[derive(Default)]
pub struct Refusals([AtomicU64; REASONS.len()]);

impl Refusals {
    pub fn record(&self, refusal: Refusal) {
        self.0[refusal as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub fn totals(&self) -> [(&'static str, u64); REASONS.len()] {
        std::array::from_fn(|i| (REASONS[i], self.0[i].load(Ordering::Relaxed)))
    }

    /// Describe what was refused since `reported`, and bring it up to date.
    pub fn since(&self, reported: &mut [u64; REASONS.len()]) -> Option<String> {
        let mut counts = Vec::new();
        for ((reason, total), reported) in self.totals().into_iter().zip(reported) {
            if total > *reported {
                counts.push(format!("{reason}={}", total - *reported));
                *reported = total;
            }
        }
        (!counts.is_empty()).then(|| counts.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_are_reported_once() {
        let refusals = Refusals::default();
        let mut reported = Default::default();
        assert_eq!(refusals.since(&mut reported), None);
        refusals.record(Refusal::Tls);
        refusals.record(Refusal::StreamLimit);
        refusals.record(Refusal::StreamLimit);
        let counts = refusals.since(&mut reported);
        assert_eq!(counts.as_deref(), Some("tls=1 stream_limit=2"));
        assert_eq!(refusals.since(&mut reported), None);
        assert_eq!(refusals.totals()[6], ("stream_limit", 2));
    }

    #[test]
    fn byte_counter_rolls_over_at_utc_month_boundary() {
        let usage = Usage::default();
        let december = OffsetDateTime::from_unix_timestamp(1798761599).unwrap();
        let january = december + time::Duration::seconds(1);
        assert_eq!(usage.update(december, 10), 10);
        assert_eq!(usage.update(december, 20), 30);
        assert_eq!(usage.update(january, 7), 7);
        assert_eq!(usage.update(january, 0), 7);
    }
}
