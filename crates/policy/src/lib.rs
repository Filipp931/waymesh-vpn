//! Deterministic policy evaluation with no network, clock or persistent state.
//! Use [`Request::resolve`] for group-scoped routes. The caller authenticates the
//! group and supplies a fresh device-specific snapshot for the current revision.
use serde::{Deserialize, Serialize};

mod route;
pub use route::*;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub id: u32,
    pub tier: u32,
    pub weight: u32,
    pub enabled: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Health {
    pub id: u32,
    pub online: bool,
    pub rtt_ms: u32,
    pub mbps: u32,
    pub loss_bp: u32,
}

impl Health {
    fn valid(self) -> bool {
        self.loss_bp <= 10_000 && (!self.online || (self.rtt_ms > 0 && self.mbps > 0))
    }

    fn live(self) -> bool {
        self.online && self.loss_bp < 10_000
    }
}

impl Member {
    fn valid(self) -> bool {
        self.id != 0 && self.tier <= 2 && (1..=100).contains(&self.weight)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u32)]
pub enum Strategy {
    Priority,
    Weighted,
    RoundRobin,
    Quality,
    Latency,
    Throughput,
    Sticky,
}

#[derive(Clone, Copy)]
pub struct Segment<'a> {
    pub members: &'a [Member],
    pub health: &'a [Health],
    pub strategy: Strategy,
}

fn mix(mut x: u32) -> u32 {
    x = (x ^ (x >> 16)).wrapping_mul(0x7feb352d);
    x = (x ^ (x >> 15)).wrapping_mul(0x846ca68b);
    x ^ (x >> 16)
}

fn gcd(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

/// A coprime stride visits each weight slot once per cycle without long bursts.
fn slot(seq: u32, total: u32) -> u32 {
    let mut stride = (u64::from(total) * 618 / 1000).max(1) as u32;
    while gcd(stride, total) != 1 {
        stride += 1;
    }
    ((seq as u64 * stride as u64) % total as u64) as u32
}

/// Lower cost is preferred. This is a tunable heuristic, not a measured SLA.
fn cost(h: Health) -> u64 {
    10 * u64::from(h.rtt_ms) + 3 * u64::from(h.loss_bp) + 100_000 / (u64::from(h.mbps) + 1)
}

/// Resolve one already authorized stage. None means deny.
pub fn choose(
    members: &[Member],
    health: &[Health],
    strategy: Strategy,
    seq: u32,
    site: u32,
) -> Option<u32> {
    let mut eligible = Vec::new();
    for (i, &m) in members.iter().enumerate() {
        if !m.valid() || members[..i].iter().any(|old| old.id == m.id) {
            return None;
        }
        let mut samples = health.iter().filter(|h| h.id == m.id);
        let Some(&h) = samples.next() else { continue };
        if samples.next().is_some() || !h.valid() {
            return None;
        }
        if m.enabled && h.live() {
            eligible.push((m, h));
        }
    }
    select(eligible, strategy, seq, site).map(|(m, _)| m.id)
}

fn select(
    mut eligible: Vec<(Member, Health)>,
    strategy: Strategy,
    seq: u32,
    site: u32,
) -> Option<(Member, Health)> {
    let tier = eligible.iter().map(|(m, _)| m.tier).min()?;
    eligible.retain(|(m, _)| m.tier == tier);
    let count = u32::try_from(eligible.len()).ok()?;
    let selected = match strategy {
        Strategy::Priority => eligible.first(),
        Strategy::RoundRobin => eligible.get((seq % count) as usize),
        Strategy::Weighted => {
            let total = eligible
                .iter()
                .try_fold(0u32, |w, (m, _)| w.checked_add(m.weight))?;
            let mut off = slot(seq, total);
            eligible.iter().find(|(m, _)| {
                if off < m.weight {
                    true
                } else {
                    off -= m.weight;
                    false
                }
            })
        }
        Strategy::Quality => eligible.iter().min_by_key(|(_, h)| cost(*h)),
        Strategy::Latency => eligible.iter().min_by_key(|(_, h)| h.rtt_ms),
        Strategy::Throughput => eligible.iter().min_by_key(|(_, h)| u32::MAX - h.mbps),
        Strategy::Sticky => eligible.iter().max_by_key(|(m, _)| mix(site ^ mix(m.id))),
    }?;
    Some(*selected)
}

/// Every stage is mandatory. The caller must pass already compatible segment candidates.
/// A missing downstream stage never turns a relay into an internet exit.
pub fn path(stages: &[Segment<'_>], seq: u32, site: u32) -> Option<Vec<u32>> {
    if stages.is_empty() {
        return None;
    }
    let mut route = Vec::with_capacity(stages.len());
    for (i, stage) in stages.iter().enumerate() {
        let next = choose(
            stage.members,
            stage.health,
            stage.strategy,
            seq.wrapping_add(mix(i as u32)),
            site,
        )?;
        if route.contains(&next) {
            return None;
        }
        route.push(next);
    }
    Some(route)
}
