use std::sync::Mutex;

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

#[cfg(test)]
mod tests {
    use super::*;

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
