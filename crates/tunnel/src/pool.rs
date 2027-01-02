//! Selection is independent of route ownership and of the TUN implementation.
use crate::{Error, MAX_ENDPOINTS, PoolMode, PoolStatus};
use std::time::Duration;
use tokio::{
    sync::{oneshot, watch},
    task::JoinSet,
    time::{Instant, MissedTickBehavior, interval_at, sleep},
};
use waymesh_engine::{ChannelEndpoint, Client};

const ROTATION: Duration = Duration::from_secs(60);
const STREAK: u8 = 3;

pub(crate) type Samples = [Option<u16>; MAX_ENDPOINTS];

/// A busy TUN can consume the whole cooperative task budget in one poll.
/// Check cancellation and lease/health supervision first on every wakeup.
/// Keep the TUN borrowed by the caller so rollback precedes adapter drop.
pub(crate) async fn drive(
    shutdown: oneshot::Receiver<()>,
    control: impl Future<Output = Result<(), Error>>,
    data: impl Future<Output = std::io::Result<()>>,
) -> Result<(), Error> {
    tokio::select! {
        biased;
        _ = shutdown => Ok(()),
        result = control => result,
        _ = data => Err(Error::Stopped),
    }
}

/// Endpoint::probe authenticates fresh TCP and UDP challenges concurrently
/// under one five-second deadline. One silent server cannot serialize a round.
pub(crate) async fn measure(endpoints: &[ChannelEndpoint]) -> Samples {
    measure_with_attached(endpoints, None).await
}

/// An attached WireGuard peer has only one authenticated return path.
/// Run its two challenges on that instance, alongside the fresh probes.
pub(crate) async fn measure_with_attached(
    endpoints: &[ChannelEndpoint],
    attached: Option<(usize, &Client)>,
) -> Samples {
    let mut samples = [None; MAX_ENDPOINTS];
    let mut tasks = JoinSet::new();
    for (index, endpoint) in endpoints.iter().enumerate() {
        if attached.is_some_and(|(active, _)| active == index) {
            continue;
        }
        let endpoint = endpoint.clone();
        tasks.spawn(async move {
            let start = Instant::now();
            endpoint.probe().await.ok()?;
            Some((index, start.elapsed().as_millis().clamp(1, 5000) as u16))
        });
    }
    if let Some((index, client)) = attached {
        let start = Instant::now();
        if client.probe().await.is_ok() {
            samples[index] = Some(start.elapsed().as_millis().clamp(1, 5000) as u16);
        }
    }
    while let Some(result) = tasks.join_next().await {
        if let Ok(Some((index, ms))) = result {
            samples[index] = Some(ms);
        }
    }
    samples
}

pub(crate) struct Pool {
    mode: PoolMode,
    last: Option<usize>,
    since: Instant,
    challenger: Option<(usize, u8)>,
    switches: u32,
    outages: u8,
    // A missed direct probe can hide an exit restart even on a standby.
    // Keep this hint until the channel is actually checked through the TUN.
    retry: [bool; MAX_ENDPOINTS],
}

impl Pool {
    pub fn new(mode: PoolMode) -> Self {
        Self {
            mode,
            last: None,
            since: Instant::now(),
            challenger: None,
            switches: 0,
            outages: 0,
            retry: [false; MAX_ENDPOINTS],
        }
    }

    pub fn delay(&self) -> Duration {
        Duration::from_secs(match self.outages {
            0 => 10,
            1 => 2,
            2 => 4,
            3 => 8,
            4 => 16,
            _ => 30,
        })
    }

    /// Renew leases even during long retries. A failed relay is recoverable
    /// after readiness, a failed route or filter verification is terminal.
    pub async fn supervise<M: Future<Output = Samples>, V: Future<Output = bool>>(
        &mut self,
        mut measure_round: impl FnMut() -> M,
        initial: Samples,
        ready: oneshot::Sender<()>,
        status: watch::Sender<Option<PoolStatus>>,
        mut maintain: impl FnMut() -> Result<(), Error>,
        mut verify: impl FnMut(usize, bool) -> V,
    ) -> Result<(), Error> {
        let period = Duration::from_secs(10);
        let mut upkeep = interval_at(Instant::now() + period, period);
        upkeep.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut initial = Some(initial);
        let mut ready = Some(ready);
        loop {
            let snapshot = {
                let round = async {
                    let samples = if let Some(samples) = initial.take() {
                        samples
                    } else {
                        sleep(self.delay()).await;
                        measure_round().await
                    };
                    self.confirm(samples, &mut verify).await
                };
                tokio::pin!(round);
                loop {
                    tokio::select! {
                        biased;
                        _ = upkeep.tick() => maintain()?,
                        result = &mut round => break result,
                    }
                }
            };
            if ready.is_some() {
                if snapshot.active.is_none() {
                    return Err(Error::Relay);
                }
                maintain()?;
            }
            status.send_replace(Some(snapshot));
            if let Some(signal) = ready.take()
                && signal.send(()).is_err()
            {
                return Ok(());
            }
        }
    }

    pub fn candidates(&self, samples: &Samples) -> Vec<usize> {
        let mut order: Vec<_> = (0..MAX_ENDPOINTS)
            .filter(|&i| samples[i].is_some())
            .collect();
        match self.mode {
            PoolMode::Quality => order.sort_by_key(|&i| samples[i]),
            PoolMode::Priority => (),
            PoolMode::RoundRobin => {
                if let Some(last) = self.last {
                    order.sort_by_key(|&i| (i + MAX_ENDPOINTS - last - 1) % MAX_ENDPOINTS);
                }
            }
        }
        order
    }

    fn keep_current(&mut self, samples: &Samples, next: usize, current: usize) -> bool {
        if self.mode == PoolMode::RoundRobin {
            return current == next || self.since.elapsed() < ROTATION;
        }
        let old_ms = u32::from(samples[current].unwrap());
        let new_ms = u32::from(samples[next].unwrap());
        // Require an improvement of both 20 ms and 20% for three rounds.
        if current == next
            || (self.mode == PoolMode::Quality && (new_ms + 20 > old_ms || 5 * new_ms > 4 * old_ms))
        {
            self.challenger = None;
            return true;
        }
        let wins = match self.challenger {
            Some((candidate, wins)) if candidate == next => wins + 1,
            _ => 1,
        };
        self.challenger = Some((next, wins));
        wins < STREAK
    }

    /// The caller installs each candidate and verifies both echoes through
    /// Wintun. Only a confirmed path can be published or count as a switch.
    pub async fn confirm<V: Future<Output = bool>>(
        &mut self,
        mut samples: Samples,
        mut verify: impl FnMut(usize, bool) -> V,
    ) -> PoolStatus {
        for (retry, sample) in self.retry.iter_mut().zip(samples) {
            *retry |= sample.is_none();
        }
        let mut order = self.candidates(&samples);
        if self.outages == 0
            && let Some(current) = self.last
            && let Some(pos) = order.iter().position(|&i| i == current)
        {
            if self.keep_current(&samples, order[0], current) {
                order[..=pos].rotate_right(1);
            } else {
                // Retry the known-good path first if a proposed change fails.
                order[1..=pos].rotate_right(1);
                self.challenger = None;
            }
        } else {
            self.challenger = None;
        }

        let mut active = None;
        for index in order {
            let confirmed = verify(index, self.retry[index]).await;
            self.retry[index] = !confirmed;
            if confirmed {
                active = Some(index);
                break;
            }
            samples[index] = None;
            self.challenger = None;
        }
        if let Some(index) = active {
            if self.last != active || self.outages > 0 {
                if self.last.is_some() && self.last != active {
                    self.switches = self.switches.saturating_add(1);
                }
                // Failed candidates can consume most of a rotation period.
                // Start the hold time when the new path actually confirms.
                self.since = Instant::now();
                self.challenger = None;
            }
            self.outages = 0;
            self.last = Some(index);
        } else {
            self.outages = self.outages.saturating_add(1);
        }
        let mut healthy_mask = 0;
        for (i, sample) in samples.iter().enumerate() {
            if sample.is_some() {
                healthy_mask |= 1 << i;
            }
        }
        PoolStatus {
            active: active.map(|i| i as u8),
            healthy_mask,
            latency_ms: active.and_then(|i| samples[i]),
            switches: self.switches,
        }
    }
}

#[cfg(test)]
mod tests;
