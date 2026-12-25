//! Delay based flow window for `Stream` / `Bulk` (LEDBAT-like, RFC 6817).
//!
//! The window grows while the round trip of flow controlled chunks stays close to the
//! lowest one seen recently and shrinks when it rises: a rising delay means a queue is
//! building somewhere on the path (socket buffers, a router, a shared radio link), and
//! that queue would delay `Normal` / `RealTime` chunks and other applications (WebRTC).

use crate::time::Timestamp;
use alloc::collections::VecDeque;
use core::time::Duration;

/// Queuing delay the window aims for.
const TARGET: Duration = Duration::from_millis(30);
/// Lower bound of the window (never below one chunk).
const MIN_WINDOW: usize = 32 * 1024;
/// The base delay is the minimum over `BASE_BUCKETS` buckets of `BASE_BUCKET` each,
/// so a route change is picked up within about a minute.
const BASE_BUCKET: Duration = Duration::from_secs(10);
const BASE_BUCKETS: usize = 6;
/// The current delay is the minimum of the last samples (filters jitter).
const CURRENT_SAMPLES: usize = 4;
/// Growth beyond the bytes actually in flight is limited (application limited senders).
const ALLOWED_INCREASE_CHUNKS: usize = 2;

pub(crate) struct DelayWindow {
    cwnd: usize,
    min: usize,
    max: usize,
    /// Growth unit in congestion avoidance: about one chunk per round trip.
    mss: usize,
    slow_start: bool,
    sent_total: u64,
    acked_total: u64,
    /// Send time of every chunk in flight, keyed by its cumulative end offset.
    in_flight: VecDeque<(u64, Timestamp)>,
    base: VecDeque<(Timestamp, Duration)>,
    current: VecDeque<Duration>,
}

impl DelayWindow {
    /// `max` is the configured flow window, `chunk_size` the growth unit (0: unchunked).
    pub(crate) fn new(max: usize, chunk_size: usize) -> Self {
        let min = MIN_WINDOW.max(chunk_size).min(max);
        Self {
            cwnd: min,
            min,
            max,
            mss: if chunk_size == 0 { min } else { chunk_size },
            slow_start: true,
            sent_total: 0,
            acked_total: 0,
            in_flight: VecDeque::new(),
            base: VecDeque::new(),
            current: VecDeque::new(),
        }
    }

    pub(crate) fn window(&self) -> usize {
        self.cwnd
    }

    pub(crate) fn on_sent(&mut self, len: usize, now: Timestamp) {
        self.sent_total = self.sent_total.saturating_add(len as u64);
        self.in_flight.push_back((self.sent_total, now));
    }

    /// The peer acknowledged `len` bytes; `in_flight` is the byte count before the ack.
    pub(crate) fn on_ack(&mut self, len: usize, in_flight: usize, now: Timestamp) {
        self.acked_total = self.acked_total.saturating_add(len as u64);
        let mut newest = None;
        while let Some(&(end, sent)) = self.in_flight.front() {
            if end > self.acked_total {
                break;
            }
            newest = Some(sent);
            self.in_flight.pop_front();
        }
        let Some(sent) = newest else {
            return;
        };
        let rtt = now.saturating_duration_since(sent);
        self.add_sample(rtt, now);
        self.adjust(len, in_flight, rtt);
    }

    /// Forget everything in flight (connection reset); the learned delays are kept.
    pub(crate) fn clear_in_flight(&mut self) {
        self.in_flight.clear();
        self.acked_total = self.sent_total;
    }

    fn add_sample(&mut self, rtt: Duration, now: Timestamp) {
        if self.current.len() == CURRENT_SAMPLES {
            self.current.pop_front();
        }
        self.current.push_back(rtt);
        match self.base.back_mut() {
            Some((start, min)) if now.saturating_duration_since(*start) < BASE_BUCKET => {
                *min = (*min).min(rtt);
            }
            _ => {
                if self.base.len() == BASE_BUCKETS {
                    self.base.pop_front();
                }
                self.base.push_back((now, rtt));
            }
        }
    }

    /// `latest` is already among the samples, so both minimums start from it.
    fn queuing_delay(&self, latest: Duration) -> Duration {
        let current = self.current.iter().copied().fold(latest, Duration::min);
        let base = self
            .base
            .iter()
            .map(|(_, d)| *d)
            .fold(latest, Duration::min);
        current.saturating_sub(base)
    }

    fn adjust(&mut self, acked: usize, in_flight: usize, latest: Duration) {
        let queuing = self.queuing_delay(latest);
        let target = TARGET.as_secs_f64();
        let ratio = queuing.as_secs_f64() / target;
        let cwnd = self.cwnd as f64;
        let next = if ratio > 1.0 {
            // Multiplicative decrease: up to half the window per round trip.
            self.slow_start = false;
            cwnd - acked as f64 * (ratio - 1.0).min(1.0) / 2.0
        } else if self.slow_start && ratio < 0.75 {
            cwnd + acked as f64
        } else {
            self.slow_start = false;
            cwnd + (1.0 - ratio) * acked as f64 * self.mss as f64 / cwnd
        };
        let mut next = next.max(0.0) as usize;
        if next > self.cwnd {
            // Do not grow a window the sender does not use.
            let cap = in_flight.saturating_add(ALLOWED_INCREASE_CHUNKS * self.mss);
            next = next.min(cap.max(self.cwnd));
        }
        self.cwnd = next.clamp(self.min, self.max);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    const CHUNK: usize = 16 * 1024;

    /// Send a full window and acknowledge it after `rtt`, one chunk per ack.
    fn round(w: &mut DelayWindow, now: &mut Timestamp, rtt: Duration) {
        let chunks = (w.window() / CHUNK).max(1);
        for _ in 0..chunks {
            w.on_sent(CHUNK, *now);
        }
        *now = *now + rtt;
        for i in 0..chunks {
            w.on_ack(CHUNK, (chunks - i) * CHUNK, *now);
        }
    }

    #[test]
    fn grows_to_max_without_queuing() {
        let mut w = DelayWindow::new(512 * 1024, CHUNK);
        let mut now = Timestamp::default();
        assert_eq!(w.window(), MIN_WINDOW);
        for _ in 0..30 {
            round(&mut w, &mut now, Duration::from_millis(20));
        }
        assert_eq!(w.window(), 512 * 1024);
    }

    #[test]
    fn shrinks_when_delay_rises() {
        let mut w = DelayWindow::new(512 * 1024, CHUNK);
        let mut now = Timestamp::default();
        for _ in 0..30 {
            round(&mut w, &mut now, Duration::from_millis(20));
        }
        for _ in 0..10 {
            round(&mut w, &mut now, Duration::from_millis(200));
        }
        assert_eq!(w.window(), MIN_WINDOW);
    }

    #[test]
    fn application_limited_sender_does_not_inflate_the_window() {
        let mut w = DelayWindow::new(512 * 1024, CHUNK);
        let mut now = Timestamp::default();
        for _ in 0..50 {
            w.on_sent(CHUNK, now);
            now = now + Duration::from_millis(20);
            w.on_ack(CHUNK, CHUNK, now);
        }
        assert!(w.window() <= CHUNK * (1 + ALLOWED_INCREASE_CHUNKS));
    }

    #[test]
    fn tiny_configured_window_is_fixed() {
        let mut w = DelayWindow::new(8, 4);
        let now = Timestamp::default();
        w.on_sent(4, now);
        w.on_ack(4, 4, now + Duration::from_millis(500));
        assert_eq!(w.window(), 8);
    }

    const MSS: usize = 1000;
    const MS: u64 = 1000;
    const ROOM: usize = 1 << 20;

    fn at(ms: u64) -> Timestamp {
        Timestamp::from_micros(ms * MS)
    }

    /// One 1000-byte chunk sent at `sent_ms` and acknowledged `rtt_ms` later.
    fn round_trip(w: &mut DelayWindow, sent_ms: u64, rtt_ms: u64) {
        w.on_sent(1000, at(sent_ms));
        w.on_ack(1000, 100_000, at(sent_ms + rtt_ms));
    }

    /// The window after one ack of `acked` bytes whose round trip is `latest_us`, with a base
    /// delay of 10 ms, starting from `cwnd`. `in_flight` is large unless the cap is under test.
    fn after_ack(
        cwnd: usize,
        slow_start: bool,
        latest_us: u64,
        acked: usize,
        in_flight: usize,
    ) -> usize {
        let mut w = DelayWindow::new(1 << 20, MSS);
        w.cwnd = cwnd;
        w.slow_start = slow_start;
        w.base
            .push_back((Timestamp::default(), Duration::from_millis(10)));
        let latest = Duration::from_micros(latest_us);
        w.current.push_back(latest);
        w.adjust(acked, in_flight, latest);
        w.cwnd
    }

    #[test]
    fn a_queue_above_target_shrinks_by_its_share_of_half_the_ack() {
        // Queuing 45 ms = 1.5 x target: 100000 - 2000 * 0.5 / 2.
        assert_eq!(after_ack(100_000, false, 55_000, 2000, ROOM), 99_500);
        // Queuing 90 ms = 3 x target: the cut is capped at half the ack.
        assert_eq!(after_ack(100_000, false, 100_000, 2000, ROOM), 99_000);
    }

    #[test]
    fn slow_start_adds_the_ack_while_the_queue_stays_short() {
        assert_eq!(after_ack(50_000, true, 10_000, 2000, ROOM), 52_000);
    }

    #[test]
    fn at_three_quarters_of_target_slow_start_ends() {
        // Queuing 22.5 ms = 0.75 x target: 50000 + 0.25 * 2000 * 1000 / 50000.
        assert_eq!(after_ack(50_000, true, 32_500, 2000, ROOM), 50_010);
    }

    #[test]
    fn after_slow_start_growth_is_about_a_chunk_per_round_trip() {
        // No queuing: 50000 + 2000 * 1000 / 50000.
        assert_eq!(after_ack(50_000, false, 10_000, 2000, ROOM), 50_040);
        // Queuing 15 ms = 0.5 x target: 50000 + 0.5 * 2000 * 1000 / 50000.
        assert_eq!(after_ack(50_000, false, 25_000, 2000, ROOM), 50_020);
    }

    #[test]
    fn growth_stops_two_chunks_above_the_bytes_in_flight() {
        // Slow start wants 52000; 49000 in flight + 2 chunks caps it at 51000.
        assert_eq!(after_ack(50_000, true, 10_000, 2000, 49_000), 51_000);
    }

    #[test]
    fn an_ack_takes_no_sample_until_it_completes_a_chunk() {
        let mut w = DelayWindow::new(1 << 20, MSS);
        let start = w.window();
        w.on_sent(10, at(0));
        w.on_sent(10, at(5));
        w.on_ack(5, 100_000, at(20));
        assert_eq!(w.window(), start);
        // The first chunk is complete: its sample is the first, so no queue; slow start
        // adds the 5 bytes.
        w.on_ack(5, 100_000, at(21));
        assert_eq!(w.window(), start + 5);
    }

    #[test]
    fn an_ack_of_several_chunks_times_the_newest() {
        let mut w = DelayWindow::new(1 << 20, MSS);
        round_trip(&mut w, 0, 20);
        // Each time two chunks 50 ms apart, both acknowledged 20 ms after the second: the
        // round trip is 20 ms. Timed from the first (70 ms), four in a row would read as a
        // 50 ms queue over the 20 ms base and the window would shrink.
        let mut window = Vec::new();
        for t in [1000, 2000, 3000, 4000] {
            w.on_sent(1000, at(t));
            w.on_sent(1000, at(t + 50));
            w.on_ack(2000, 100_000, at(t + 70));
            window.push(w.window());
        }
        assert!(window[3] > window[2], "{window:?}");
    }

    #[test]
    fn one_late_sample_among_four_is_jitter() {
        let mut w = DelayWindow::new(1 << 20, MSS);
        for t in [0, 100, 200] {
            round_trip(&mut w, t, 20);
        }
        let before = w.window();
        round_trip(&mut w, 300, 100);
        // The current delay is the lowest of the last four (20 ms): no queue, still growing.
        assert_eq!(w.window(), before + 1000);
    }

    #[test]
    fn a_slower_route_becomes_the_base_within_a_minute() {
        let mut w = DelayWindow::new(1 << 20, MSS);
        // 20 ms at 0 s, then 60 ms every 10 s, each sample in a bucket of its own.
        let mut window = Vec::new();
        for (t, rtt) in [
            (0, 20),
            (10, 60),
            (20, 60),
            (30, 60),
            (40, 60),
            (50, 60),
            (60, 60),
        ] {
            round_trip(&mut w, t * 1000, rtt);
            window.push(w.window());
        }
        // The 20 ms sample stays among the last four up to 30 s (jitter filter); from 40 s
        // the current delay is 60 ms over a 20 ms base, and at 60 s the base is 60 ms too.
        assert!(window[3] > window[2], "{window:?}");
        assert!(window[4] < window[3], "{window:?}");
        assert!(window[5] < window[4], "{window:?}");
        assert!(window[6] > window[5], "{window:?}");
    }

    #[test]
    fn forgotten_chunks_do_not_lend_their_round_trip() {
        let mut w = DelayWindow::new(1 << 20, MSS);
        for t in [0, 100, 200] {
            round_trip(&mut w, t, 20);
        }
        // A chunk lost with its connection; then a chunk a second, each acked after 20 ms.
        // Were the lost chunk remembered, every ack would be matched with the chunk sent a
        // second earlier, and four such samples in a row would read as a queue.
        w.on_sent(1000, at(300));
        w.clear_in_flight();
        let mut window = Vec::new();
        for t in [1300, 2300, 3300, 4300] {
            round_trip(&mut w, t, 20);
            window.push(w.window());
        }
        assert!(window[3] > window[2], "{window:?}");
    }
}
