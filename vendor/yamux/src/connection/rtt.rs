// Copyright (c) 2023 Protocol Labs.
//
// Licensed under the Apache License, Version 2.0 or MIT license, at your option.
//
// A copy of the Apache License, Version 2.0 is included in the software as
// LICENSE-APACHE and a copy of the MIT license is included in the software
// as LICENSE-MIT. You may also obtain a copy of the Apache License, Version 2.0
// at https://www.apache.org/licenses/LICENSE-2.0 and a copy of the MIT license
// at https://opensource.org/licenses/MIT.

//! Connection round-trip time measurement

use std::sync::{
    atomic::{AtomicU32, Ordering},
    Arc,
};

use parking_lot::Mutex;
use web_time::{Duration, Instant};

use crate::connection::Action;
use crate::frame::{header::Ping, Frame};

pub(crate) const DEFAULT_PING_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Clone, Debug)]
pub(crate) struct Rtt {
    inner: Arc<Mutex<RttInner>>,
    /// Next ping identifier, used for matching pongs.
    next_id: Arc<AtomicU32>,
    ping_interval: Duration,
}

impl Rtt {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::with_ping_interval(DEFAULT_PING_INTERVAL)
    }

    pub(crate) fn with_ping_interval(ping_interval: Duration) -> Self {
        Self::with_ping_interval_at(ping_interval, Instant::now())
    }

    fn with_ping_interval_at(ping_interval: Duration, now: Instant) -> Self {
        Self {
            inner: Arc::new(Mutex::new(RttInner {
                rtt: None,
                state: RttState::Waiting { next: Some(now) },
            })),
            next_id: Arc::new(AtomicU32::new(0)),
            ping_interval,
        }
    }

    pub(crate) fn next_ping(&mut self) -> Option<Frame<Ping>> {
        self.next_ping_at(Instant::now())
    }

    fn next_ping_at(&mut self, now: Instant) -> Option<Frame<Ping>> {
        let state = &mut self.inner.lock().state;

        let due = match state {
            RttState::AwaitingPong { .. } => return None,
            RttState::Waiting { next: Some(next) } => {
                if *next > now {
                    return None;
                }
                let grid_due = if !self.ping_interval.is_zero()
                    && now.saturating_duration_since(*next) >= self.ping_interval
                {
                    now
                } else {
                    *next
                };
                grid_due
            }
            RttState::Waiting { next: None } => return None,
        };

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        *state = RttState::AwaitingPong {
            sent_at: now,
            due,
            id,
        };
        log::debug!("sending ping {id}");
        Some(Frame::ping(id))
    }

    pub(crate) fn handle_pong(&mut self, received_id: u32) -> Action {
        self.handle_pong_at(received_id, Instant::now())
    }

    fn handle_pong_at(&mut self, received_id: u32, now: Instant) -> Action {
        let inner = &mut self.inner.lock();

        let (sent_at, due, expected_id) = match inner.state {
            RttState::Waiting { .. } => {
                log::error!("received unexpected pong {received_id}");
                return Action::Terminate(Frame::protocol_error());
            }
            RttState::AwaitingPong { sent_at, due, id } => (sent_at, due, id),
        };

        if received_id != expected_id {
            log::error!("received pong with {received_id} but expected {expected_id}");
            return Action::Terminate(Frame::protocol_error());
        }

        let rtt = now.saturating_duration_since(sent_at);
        inner.rtt = Some(rtt);
        log::debug!("received pong {received_id}, estimated round-trip-time {rtt:?}");

        inner.state = RttState::Waiting {
            next: next_ping_deadline(due, now, self.ping_interval),
        };

        Action::None
    }

    pub(crate) fn get(&self) -> Option<Duration> {
        self.inner.lock().rtt
    }
}

/// Advance `due` along the `T_conn + m * period` grid to the first grid point
/// strictly after `now`, keeping periodic keepalive `PING`s phase-locked to the
/// connection creation epoch so wakeup jitter on an external keepalive timer
/// never causes alternate ticks to see `next > now`.
fn next_ping_deadline(due: Instant, now: Instant, period: Duration) -> Option<Instant> {
    if period.is_zero() {
        return Some(now);
    }
    let elapsed_ns = now.saturating_duration_since(due).as_nanos();
    let period_ns = period.as_nanos();
    let steps = (elapsed_ns / period_ns).checked_add(1)?;
    if let Some(advance_ns) = steps.checked_mul(period_ns) {
        if let Ok(secs) = u64::try_from(advance_ns / 1_000_000_000) {
            let subsec_nanos = (advance_ns % 1_000_000_000) as u32;
            if let Some(target) = due.checked_add(Duration::new(secs, subsec_nanos)) {
                return Some(target);
            }
        }
    }
    now.checked_add(period)
}

#[cfg(test)]
impl quickcheck::Arbitrary for Rtt {
    fn arbitrary(g: &mut quickcheck::Gen) -> Self {
        use quickcheck::GenRange;

        Self {
            inner: Arc::new(Mutex::new(RttInner::arbitrary(g))),
            next_id: Arc::new(AtomicU32::new(0)),
            ping_interval: Duration::from_millis(g.gen_range(1..60_000u64)),
        }
    }
}

#[derive(Debug)]
#[cfg_attr(test, derive(Clone))]
struct RttInner {
    state: RttState,
    rtt: Option<Duration>,
}

#[cfg(test)]
impl quickcheck::Arbitrary for RttInner {
    fn arbitrary(g: &mut quickcheck::Gen) -> Self {
        Self {
            state: RttState::arbitrary(g),
            rtt: if bool::arbitrary(g) {
                Some(Duration::arbitrary(g))
            } else {
                None
            },
        }
    }
}

#[derive(Debug)]
#[cfg_attr(test, derive(Clone))]
enum RttState {
    AwaitingPong {
        sent_at: Instant,
        due: Instant,
        id: u32,
    },
    Waiting {
        next: Option<Instant>,
    },
}

#[cfg(test)]
impl quickcheck::Arbitrary for RttState {
    fn arbitrary(g: &mut quickcheck::Gen) -> Self {
        let now = Instant::now();
        if bool::arbitrary(g) {
            RttState::AwaitingPong {
                sent_at: now,
                due: now,
                id: u32::arbitrary(g),
            }
        } else {
            RttState::Waiting { next: Some(now) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_ping_interval_controls_next_ping_schedule() {
        let mut cfg = crate::Config::default();
        assert_eq!(cfg.ping_interval(), Duration::from_secs(10));
        cfg.set_ping_interval(Duration::from_millis(30));
        assert_eq!(cfg.ping_interval(), Duration::from_millis(30));

        let mut rtt = Rtt::with_ping_interval(cfg.ping_interval());
        let first = rtt.next_ping().expect("initial ping is due immediately");
        assert!(
            rtt.next_ping().is_none(),
            "must not send while awaiting pong"
        );
        let _ = rtt.handle_pong(first.id());

        assert!(
            rtt.next_ping().is_none(),
            "second ping must wait for configured 30 ms interval"
        );
        std::thread::sleep(Duration::from_millis(35));
        assert!(
            rtt.next_ping().is_some(),
            "second ping must fire once configured 30 ms interval elapses (not 10 s)"
        );
    }

    #[test]
    fn periodic_pings_stay_phase_locked_to_initial_grid_despite_late_send_jitter() {
        let mut rtt = Rtt::with_ping_interval(Duration::from_millis(60));
        // Simulate driver polling `next_ping` 25 ms after connection init
        // (e.g. `client_mux` capturing `keepalive_now` before first driver poll,
        // or wakeup jitter `+25 ms` on tick `k` followed by `+5 ms` on tick `k+1`).
        std::thread::sleep(Duration::from_millis(25));
        let first = rtt.next_ping().expect("initial ping due");
        std::thread::sleep(Duration::from_millis(8));
        let _ = rtt.handle_pong(first.id());
        let sample = rtt.get().expect("measured rtt");
        assert!(
            sample >= Duration::from_millis(8) && sample < Duration::from_millis(30),
            "RTT must still be measured from actual sent_at, not grid due: {sample:?}"
        );

        // Sleep another 32 ms so total elapsed since `Rtt` creation is ~65 ms
        // (>= 60 ms grid slot #1, even though only ~40 ms elapsed since `sent_at`!).
        std::thread::sleep(Duration::from_millis(32));
        assert!(
            rtt.next_ping().is_some(),
            "grid-anchored schedule must fire at T_conn + 60 ms without skipping tick #1"
        );
    }

    #[test]
    fn delayed_initial_poll_reanchors_grid_without_skipping_alternate_ticks() {
        let t0 = Instant::now();
        let mut rtt = Rtt::with_ping_interval_at(Duration::from_secs(1), t0);

        // Connection created at t0, but first driver poll arrives 1.96s later
        // (e.g. server_mux waiting for stream #1 before starting its 1s
        // keepalive_timer at t0 + 1.96s). With 60ms RTT, the pong lands at
        // t0 + 2.02s — without re-anchoring `due` to t0 + 1.96s, the old t0
        // grid would advance to t0 + 3.00s and step right over the t0 + 2.96s
        // keepalive tick (and every alternate tick thereafter).
        let p0 = rtt
            .next_ping_at(t0 + Duration::from_millis(1960))
            .expect("initial ping after 1.96s stream-1 delay");
        assert!(matches!(
            rtt.handle_pong_at(p0.id(), t0 + Duration::from_millis(2020)),
            Action::None
        ));
        assert_eq!(rtt.get(), Some(Duration::from_millis(60)));

        // Every subsequent 1s keepalive tick (2.96s, 3.96s, 4.96s) must emit a
        // ping without skipping alternate ticks, even when an intermediate tick
        // also experiences normal (< ping_interval) wakeup jitter.
        let p1 = rtt
            .next_ping_at(t0 + Duration::from_millis(2960))
            .expect("ping must fire on 2.96s tick without skipping");
        assert!(matches!(
            rtt.handle_pong_at(p1.id(), t0 + Duration::from_millis(3020)),
            Action::None
        ));

        // +15ms wakeup jitter on the 3.96s tick stays phase-locked to 1.96s + k*1s,
        // so the 4.96s tick (without jitter) still fires right on schedule.
        let p2 = rtt
            .next_ping_at(t0 + Duration::from_millis(3975))
            .expect("ping must fire on jittered 3.96s tick");
        assert!(matches!(
            rtt.handle_pong_at(p2.id(), t0 + Duration::from_millis(4035)),
            Action::None
        ));

        let p3 = rtt
            .next_ping_at(t0 + Duration::from_millis(4960))
            .expect("ping must stay phase-locked and fire on 4.96s tick");
        assert!(matches!(
            rtt.handle_pong_at(p3.id(), t0 + Duration::from_millis(5020)),
            Action::None
        ));
    }
}
