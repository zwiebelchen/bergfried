//! Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
//!
//! Memory and computing time for uploads that are held back. The limits are hard: something is
//! reserved before it is used. No client gets everything, so that one can not end the inspection for the others.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

#[derive(Default)]
struct Used {
    total: usize,
    clients: HashMap<IpAddr, usize>,
}

pub struct Budget {
    limit: usize,
    per_client: usize,
    used: Mutex<Used>,
    freed: Condvar,
}

/// gives back what was reserved when it goes away
pub struct Share<'a> {
    budget: &'a Budget,
    client: IpAddr,
    size: usize,
}

impl Budget {
    pub fn new(limit: usize, per_client: usize) -> Budget {
        Budget { limit, per_client: per_client.clamp(1, limit), used: Mutex::default(), freed: Condvar::new() }
    }

    pub fn share(&self, client: IpAddr) -> Share<'_> {
        Share { budget: self, client: client.to_canonical(), size: 0 }
    }

    pub fn used(&self) -> usize {
        self.used.lock().unwrap().total
    }
}

impl Share<'_> {
    /// waits until there is enough, false: it took too long or can never be
    pub fn grow(&mut self, size: usize, patience: Duration) -> bool {
        let end = Instant::now() + patience;
        let mut used = self.budget.used.lock().unwrap();
        loop {
            let own = used.clients.get(&self.client).copied().unwrap_or(0);
            if used.total + size <= self.budget.limit && own + size <= self.budget.per_client {
                used.total += size;
                *used.clients.entry(self.client).or_default() += size;
                self.size += size;
                return true;
            }
            let left = end.saturating_duration_since(Instant::now());
            // what this one holds itself does not become free by waiting
            if left.is_zero() || self.size + size > self.budget.per_client {
                return false;
            }
            used = self.budget.freed.wait_timeout(used, left).unwrap().0;
        }
    }
}

impl Drop for Share<'_> {
    fn drop(&mut self) {
        let mut used = self.budget.used.lock().unwrap();
        used.total -= self.size;
        if let Some(own) = used.clients.get_mut(&self.client) {
            *own -= self.size;
            if *own == 0 {
                used.clients.remove(&self.client);
            }
        }
        drop(used);
        self.budget.freed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    const NOW: Duration = Duration::ZERO;

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, n])
    }

    #[test]
    fn limits() {
        let budget = Budget::new(100, 60);
        let (mut a, mut b) = (budget.share(ip(1)), budget.share(ip(2)));
        assert!(a.grow(50, NOW) && !a.grow(20, Duration::from_secs(60)), "more than one client may have: no waiting");
        assert!(!budget.share(ip(1)).grow(20, NOW), "the same client with another upload");
        assert!(b.grow(50, NOW) && !b.grow(1, NOW));
        drop(a);
        assert!(b.grow(10, NOW));
        assert_eq!(budget.used(), 60);
        drop(b);
        assert!(budget.used() == 0 && budget.used.lock().unwrap().clients.is_empty());
    }

    #[test]
    fn waits() {
        let budget = Budget::new(10, 10);
        std::thread::scope(|s| {
            let mut first = budget.share(ip(1));
            assert!(first.grow(10, NOW));
            let waiting = s.spawn(|| budget.share(ip(2)).grow(5, Duration::from_secs(20)));
            std::thread::sleep(Duration::from_millis(50));
            drop(first);
            assert!(waiting.join().unwrap());
        });
    }

    #[test]
    fn never_exceeded() {
        let (budget, most) = (Budget::new(1000, 400), AtomicUsize::new(0));
        std::thread::scope(|s| {
            for i in 0..32u8 {
                let (budget, most) = (&budget, &most);
                s.spawn(move || for _ in 0..200 {
                    let mut share = budget.share(ip(i % 5));
                    while share.size < 150 && share.grow(37, Duration::from_millis(1)) {
                        most.fetch_max(budget.used(), SeqCst);
                    }
                });
            }
        });
        assert!(most.load(SeqCst) <= 1000 && most.load(SeqCst) > 500 && budget.used() == 0);
    }
}
