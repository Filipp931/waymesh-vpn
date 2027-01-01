use crate::{Health, Member, Strategy, mix, select};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// IDs and engine tags are stable and case sensitive. Display names may change.
pub fn valid_id(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Channel {
    pub id: u32,
    pub tag: String,
    /// Canonical VPS identifier shared by all transports on this server.
    pub node: String,
    pub name: String,
    pub enabled: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Edge {
    pub from: u32,
    pub to: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Stage {
    pub strategy: Strategy,
    pub members: Vec<Member>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub id: String,
    pub stages: Vec<Stage>,
    /// Only listed directed edges between adjacent stages are permitted.
    pub edges: Vec<Edge>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub revision: u32,
    pub channels: Vec<Channel>,
    pub groups: Vec<Group>,
}

/// The trusted caller keeps this with the established connection.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub revision: u32,
    pub group: String,
    pub path: Vec<u32>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub policy: Policy,
    pub group: String,
    /// Per-group sequence of new connections.
    pub seq: u32,
    /// Opaque site key used by sticky selection.
    pub site: u32,
    pub health: Vec<Health>,
    /// A failed link does not disable either endpoint on other paths.
    #[serde(default)]
    pub down_edges: Vec<Edge>,
    #[serde(default)]
    pub binding: Option<Binding>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Evidence {
    pub stage: usize,
    pub strategy: Strategy,
    pub tier: u32,
    pub weight: u32,
    pub tag: String,
    pub node: String,
    pub health: Health,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Decision {
    Routed {
        path: Vec<u32>,
        evidence: Vec<Evidence>,
        binding: Binding,
        reused: bool,
    },
    Denied {
        reason: Error,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, thiserror::Error)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum Error {
    #[error("invalid request JSON")]
    InvalidJson,
    #[error("revision must be positive")]
    InvalidRevision,
    #[error("invalid channel {id} or duplicate channel id or tag")]
    InvalidChannel { id: u32 },
    #[error("the policy must define at least one group")]
    NoGroups,
    #[error("invalid or duplicate group identifier, or missing stages")]
    InvalidGroup,
    #[error("group is absent from the policy")]
    UnknownGroup,
    #[error("stage {stage} is empty")]
    EmptyStage { stage: usize },
    #[error("unknown channel {id}")]
    UnknownChannel { id: u32 },
    #[error("invalid member {id} in stage {stage}")]
    InvalidMember { stage: usize, id: u32 },
    #[error("channel {id} appears more than once in the group")]
    RepeatedChannel { id: u32 },
    #[error("channel {id} repeats a node in another stage")]
    RepeatedNode { id: u32 },
    #[error("invalid or duplicate group edge from {from} to {to}")]
    InvalidEdge { from: u32, to: u32 },
    #[error("invalid or duplicate health sample for channel {id}")]
    InvalidHealth { id: u32 },
    #[error("no complete route through stage {stage}")]
    NoRoute { stage: usize },
    #[error("connection binding does not match the group, revision or stage count")]
    InvalidBinding,
    #[error("bound connection cannot use stage {stage}")]
    BindingUnavailable { stage: usize },
}

type Registry<'a> = BTreeMap<u32, &'a Channel>;

impl Policy {
    /// Check the entire revision before publishing it. A structurally valid
    /// policy may still deny traffic at runtime, e.g. if all exits are disabled.
    pub fn validate(&self) -> Result<(), Error> {
        self.registry().map(|_| ())
    }

    fn registry(&self) -> Result<Registry<'_>, Error> {
        if self.revision == 0 {
            return Err(Error::InvalidRevision);
        }
        let mut registry = Registry::new();
        let mut tags = BTreeSet::new();
        for channel in &self.channels {
            let id = channel.id;
            if id == 0
                || !valid_id(&channel.tag)
                || !valid_id(&channel.node)
                || channel.name.trim().is_empty()
                || channel.name.contains(char::is_control)
                || !tags.insert(&channel.tag)
                || registry.insert(id, channel).is_some()
            {
                return Err(Error::InvalidChannel { id });
            }
        }
        if self.groups.is_empty() {
            return Err(Error::NoGroups);
        }
        let mut groups = BTreeSet::new();
        for group in &self.groups {
            if !valid_id(&group.id) || !groups.insert(&group.id) || group.stages.is_empty() {
                return Err(Error::InvalidGroup);
            }
            group.validate(&registry)?;
        }
        Ok(registry)
    }
}

impl Group {
    fn validate(&self, registry: &Registry<'_>) -> Result<(), Error> {
        let mut stages = BTreeMap::new();
        let mut nodes = BTreeMap::new();
        for (stage, rule) in self.stages.iter().enumerate() {
            if rule.members.is_empty() {
                return Err(Error::EmptyStage { stage });
            }
            for member in &rule.members {
                let id = member.id;
                let channel = registry.get(&id).ok_or(Error::UnknownChannel { id })?;
                if !member.valid() {
                    return Err(Error::InvalidMember { stage, id });
                }
                if stages.insert(id, stage).is_some() {
                    return Err(Error::RepeatedChannel { id });
                }
                if nodes
                    .insert(&channel.node, stage)
                    .is_some_and(|s| s != stage)
                {
                    return Err(Error::RepeatedNode { id });
                }
            }
        }

        let mut unique = BTreeSet::new();
        for &edge @ Edge { from, to } in &self.edges {
            if !matches!((stages.get(&from), stages.get(&to)), (Some(a), Some(b)) if a + 1 == *b)
                || !unique.insert(edge)
            {
                return Err(Error::InvalidEdge { from, to });
            }
        }
        self.reachable(&unique, |_| true).map(|_| ())
    }

    /// Work backwards so a healthy but stranded relay never wins a stage.
    /// The graph is layered and a channel belongs to exactly one stage.
    fn reachable(
        &self,
        edges: &BTreeSet<Edge>,
        available: impl Fn(&Member) -> bool,
    ) -> Result<BTreeSet<u32>, Error> {
        let mut viable = BTreeSet::new();
        for (stage, rule) in self.stages.iter().enumerate().rev() {
            let before = viable.len();
            for member in &rule.members {
                let from = member.id;
                if available(member)
                    && (stage + 1 == self.stages.len()
                        || edges
                            .range(Edge { from, to: 0 }..=Edge { from, to: u32::MAX })
                            .any(|edge| viable.contains(&edge.to)))
                {
                    viable.insert(from);
                }
            }
            if viable.len() == before {
                return Err(Error::NoRoute { stage });
            }
        }
        Ok(viable)
    }
}

impl Request {
    /// Resolve a new connection or recheck an existing binding without moving it.
    pub fn resolve(&self) -> Decision {
        self.evaluate()
            .unwrap_or_else(|reason| Decision::Denied { reason })
    }

    fn evaluate(&self) -> Result<Decision, Error> {
        let registry = self.policy.registry()?;
        let group = self
            .policy
            .groups
            .iter()
            .find(|g| g.id == self.group)
            .ok_or(Error::UnknownGroup)?;
        if let Some(binding) = &self.binding
            && (binding.revision != self.policy.revision
                || binding.group != self.group
                || binding.path.len() != group.stages.len())
        {
            return Err(Error::InvalidBinding);
        }

        // Measurements are often shared across groups. They confer no access.
        let ids: BTreeSet<_> = group
            .stages
            .iter()
            .flat_map(|stage| stage.members.iter().map(|m| m.id))
            .collect();
        let mut health = BTreeMap::new();
        for &sample in &self.health {
            let id = sample.id;
            if ids.contains(&id) && (!sample.valid() || health.insert(id, sample).is_some()) {
                return Err(Error::InvalidHealth { id });
            }
        }
        let mut edges: BTreeSet<_> = group.edges.iter().copied().collect();
        for edge in &self.down_edges {
            edges.remove(edge);
        }
        let viable = group.reachable(&edges, |m| {
            m.enabled && registry[&m.id].enabled && health.get(&m.id).is_some_and(|h| h.live())
        })?;

        let mut path = Vec::new();
        let mut evidence = Vec::new();
        for (stage, rule) in group.stages.iter().enumerate() {
            let eligible = rule
                .members
                .iter()
                .filter(|m| {
                    viable.contains(&m.id)
                        && path
                            .last()
                            .is_none_or(|&from| edges.contains(&Edge { from, to: m.id }))
                        && self.binding.as_ref().is_none_or(|b| b.path[stage] == m.id)
                })
                .map(|&m| (m, health[&m.id]))
                .collect();
            let seq = self.seq.wrapping_add(mix(stage as u32));
            let (member, sample) = select(eligible, rule.strategy, seq, self.site).ok_or(
                if self.binding.is_some() {
                    Error::BindingUnavailable { stage }
                } else {
                    Error::NoRoute { stage }
                },
            )?;
            let channel = registry[&member.id];
            path.push(member.id);
            evidence.push(Evidence {
                stage,
                strategy: rule.strategy,
                tier: member.tier,
                weight: member.weight,
                tag: channel.tag.clone(),
                node: channel.node.clone(),
                health: sample,
            });
        }
        let binding = Binding {
            revision: self.policy.revision,
            group: self.group.clone(),
            path: path.clone(),
        };
        Ok(Decision::Routed {
            path,
            evidence,
            binding,
            reused: self.binding.is_some(),
        })
    }
}

/// JSON boundary for UI callers. Invalid input always produces a denial.
pub fn resolve_json(input: &str) -> String {
    let decision = match serde_json::from_str::<Request>(input) {
        Ok(request) => request.resolve(),
        Err(_) => Decision::Denied {
            reason: Error::InvalidJson,
        },
    };
    serde_json::to_string(&decision).expect("decisions contain only JSON-compatible values")
}
