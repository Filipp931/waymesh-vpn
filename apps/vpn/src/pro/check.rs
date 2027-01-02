//! Structural limits for drafts and semantic checks for deployment.
use std::collections::{BTreeMap, BTreeSet};

use super::*;

#[derive(Serialize)]
pub(super) struct Issue {
    pub path: String,
    pub code: &'static str,
    message: &'static str,
}

#[derive(Default)]
pub(super) struct Issues(pub Vec<Issue>);

impl Issues {
    pub fn add(&mut self, path: impl Into<String>, code: &'static str, message: &'static str) {
        self.0.push(Issue {
            path: path.into(),
            code,
            message,
        });
    }

    pub fn affects(&self, path: &str) -> bool {
        self.0.iter().any(|issue| issue.path.starts_with(path))
    }
}

fn label(value: &str) -> bool {
    value.chars().count() <= 64 && !value.contains(char::is_control)
}

fn id(value: &str) -> bool {
    value.len() <= 64 && !value.contains('.') && waymesh_policy::valid_id(value)
}

fn domain(value: &str) -> bool {
    value.len() <= 253
        && value.contains('.')
        && !value.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && value.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

impl Channel {
    pub(super) fn method(&self) -> Option<Method> {
        serde_json::from_value(serde_json::Value::String(self.method.clone())).ok()
    }
}

impl Group {
    pub(super) fn mode(&self) -> Option<worker::Mode> {
        serde_json::from_value(serde_json::Value::String(self.mode.clone())).ok()
    }
}

impl Plan {
    fn declarations(&self) -> impl Iterator<Item = (String, &str, Option<&str>)> {
        self.hosts
            .iter()
            .enumerate()
            .map(|(i, h)| (format!("hosts[{i}]"), h.id.as_str(), Some(h.name.as_str())))
            .chain(self.channels.iter().enumerate().map(|(i, c)| {
                (
                    format!("channels[{i}]"),
                    c.id.as_str(),
                    Some(c.name.as_str()),
                )
            }))
            .chain(
                self.groups
                    .iter()
                    .enumerate()
                    .map(|(i, g)| (format!("groups[{i}]"), g.id.as_str(), Some(g.name.as_str()))),
            )
            .chain(
                self.rules
                    .iter()
                    .enumerate()
                    .map(|(i, r)| (format!("rules[{i}]"), r.id.as_str(), None)),
            )
    }

    pub(super) fn bounded(&self) -> Result<()> {
        if self.schema != FORMAT
            || self.hosts.len() > 64
            || self.channels.len() > 128
            || self.groups.len() > 64
            || self.rules.len() > 128
            || self.groups.iter().any(|g| g.channels.len() > 128)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    // Reject malformed data at the storage boundary. Empty fields, missing
    // references and other unfinished edits are safe to save, never to deploy.
    pub(super) fn storable(&self) -> Result<()> {
        self.bounded()?;
        let mut ids = BTreeSet::new();
        let reference = |s: &str| s.is_empty() || id(s);
        if self
            .declarations()
            .any(|(_, key, name)| !id(key) || !ids.insert(key) || name.is_some_and(|s| !label(s)))
            || self.hosts.iter().any(|h| {
                !label(&h.zone)
                    || !matches!(
                        h.zone_source.as_str(),
                        "" | "manual" | "lookup" | "registry"
                    )
                    || h.server.len() > 15
                    || !h.server.bytes().all(|b| b == b'.' || b.is_ascii_digit())
                    || (!h.fingerprint.is_empty()
                        && super::super::check_host(
                            h.server.parse().unwrap_or(Ipv4Addr::UNSPECIFIED),
                            h.ssh_port.try_into().unwrap_or_default(),
                            &h.fingerprint,
                        )
                        .is_err())
            })
            || self.channels.iter().any(|c| {
                !reference(&c.host_id)
                    || c.exit_id.as_deref().is_some_and(|s| !reference(s))
                    || (!c.method.is_empty() && c.method().is_none())
                    || !matches!(c.role.as_str(), "" | "entry" | "exit" | "direct")
            })
            || self.groups.iter().any(|g| {
                (!g.mode.is_empty() && g.mode().is_none())
                    || g.channels.iter().any(|s| !reference(s))
            })
            || self.rules.iter().any(|r| {
                !reference(&r.group_id)
                    || !matches!(r.kind.as_str(), "" | "domain" | "default")
                    || r.value.len() > 253
                    || !r
                        .value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
            })
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    pub(super) fn validate(&self) -> Issues {
        let mut errors = Issues::default();
        let mut ids = BTreeSet::new();
        for (path, key, name) in self.declarations() {
            if !id(key) || !ids.insert(key) {
                errors.add(
                    format!("{path}.id"),
                    "id",
                    "Use a unique ID of up to 64 letters, digits, underscores or hyphens.",
                );
            }
            if name.is_some_and(|s| s.trim().is_empty() || !label(s)) {
                errors.add(
                    format!("{path}.name"),
                    "name",
                    "Enter a name of up to 64 characters.",
                );
            }
        }
        let mut ips = BTreeSet::new();
        for (i, h) in self.hosts.iter().enumerate() {
            let path = format!("hosts[{i}]");
            if !label(&h.zone)
                || !matches!(
                    h.zone_source.as_str(),
                    "" | "manual" | "lookup" | "registry"
                )
            {
                errors.add(
                    format!("{path}.zone"),
                    "zone",
                    "Check the zone and its source.",
                );
            }
            if !(1..=65535).contains(&h.ssh_port) {
                errors.add(
                    format!("{path}.ssh_port"),
                    "ssh_port",
                    "Use an SSH port between 1 and 65535.",
                );
            }
            let Some(ip) = h
                .server
                .parse()
                .ok()
                .filter(|&ip| waymesh_link::desktop::supports_server(ip))
            else {
                errors.add(
                    format!("{path}.server"),
                    "server",
                    "Use a public VPS IPv4 address outside the tunnel, DNS and probe addresses.",
                );
                continue;
            };
            if !ips.insert(ip) {
                errors.add(
                    format!("{path}.server"),
                    "duplicate_host",
                    "Reuse the existing VPS for another channel.",
                );
            }
            if super::super::check_host(ip, 1, &h.fingerprint).is_err() {
                errors.add(
                    format!("{path}.fingerprint"),
                    "fingerprint",
                    "Confirm the SSH fingerprint independently before deployment.",
                );
            }
        }
        self.topology(&mut errors);
        self.routing(&mut errors);
        errors
    }

    fn topology(&self, errors: &mut Issues) {
        let mut ports = BTreeSet::new();
        let mut edges = BTreeMap::<&str, Vec<&str>>::new();
        for (i, c) in self.channels.iter().enumerate() {
            let path = format!("channels[{i}]");
            let host = self.hosts.iter().find(|h| h.id == c.host_id);
            if host.is_none() {
                errors.add(format!("{path}.host_id"), "host", "Select an existing VPS.");
            }
            if !(1024..=65535).contains(&c.port)
                || host.is_some_and(|h| h.ssh_port == c.port)
                || !ports.insert((&c.host_id, c.port))
            {
                errors.add(
                    format!("{path}.port"),
                    "port",
                    "Use a unique port between 1024 and 65535, separate from SSH.",
                );
            }
            if c.method()
                .is_none_or(|method| method.protocol().is_some() && c.role != "direct")
            {
                errors.add(
                    format!("{path}.method"),
                    "method",
                    "Choose a supported channel method. Entry and exit require Shadowsocks 2022.",
                );
            }
            if c.role == "entry" {
                let Some(b) = self
                    .channels
                    .iter()
                    .find(|b| c.exit_id.as_ref() == Some(&b.id) && b.role == "exit")
                else {
                    errors.add(
                        format!("{path}.exit_id"),
                        "exit",
                        "Select a dedicated exit channel.",
                    );
                    continue;
                };
                edges.entry(&c.host_id).or_default().push(&b.host_id);
                if let Some((a, b)) = host.zip(self.hosts.iter().find(|h| h.id == b.host_id))
                    && let (Ok(source), Ok(server)) = (a.server.parse(), b.server.parse())
                    && super::super::check_source(server, source).is_err()
                {
                    errors.add(
                        format!("{path}.exit_id"),
                        "source",
                        "An entry and its exit require distinct public VPS addresses.",
                    );
                }
            } else if !matches!(c.role.as_str(), "direct" | "exit") || c.exit_id.is_some() {
                errors.add(
                    format!("{path}.role"),
                    "role",
                    "Only an entry may reference an exit.",
                );
            }
            if c.role == "exit"
                && self
                    .channels
                    .iter()
                    .filter(|a| a.role == "entry" && a.exit_id.as_ref() == Some(&c.id))
                    .count()
                    != 1
            {
                errors.add(
                    format!("{path}.role"),
                    "pair",
                    "Assign exactly one entry to this exit.",
                );
            }
        }
        // Ports differ across pairs, but a cycle in the host graph would
        // still designate an upstream server as its own downstream route.
        for (i, c) in self
            .channels
            .iter()
            .enumerate()
            .filter(|(_, c)| c.role == "entry")
        {
            let mut queue = self
                .channels
                .iter()
                .filter(|b| c.exit_id.as_ref() == Some(&b.id) && b.role == "exit")
                .map(|b| b.host_id.as_str())
                .collect::<Vec<_>>();
            let mut seen = BTreeSet::new();
            while let Some(node) = queue.pop() {
                if node == c.host_id {
                    errors.add(
                        format!("channels[{i}].exit_id"),
                        "cycle",
                        "Remove the cycle between entry and exit servers.",
                    );
                    break;
                }
                if seen.insert(node)
                    && let Some(next) = edges.get(node)
                {
                    queue.extend(next);
                }
            }
        }
    }

    fn routing(&self, errors: &mut Issues) {
        for (i, g) in self.groups.iter().enumerate() {
            if g.mode().is_none() {
                errors.add(
                    format!("groups[{i}].mode"),
                    "mode",
                    "Choose quality, priority or round robin.",
                );
            }
            if !(1..=waymesh_tunnel::MAX_ENDPOINTS).contains(&g.channels.len()) {
                errors.add(
                    format!("groups[{i}].channels"),
                    "size",
                    "Select one to six desktop channels.",
                );
            }
            let mut members = BTreeSet::new();
            for (j, key) in g.channels.iter().enumerate() {
                if !members.insert(key)
                    || !self
                        .channels
                        .iter()
                        .any(|c| &c.id == key && matches!(c.role.as_str(), "entry" | "direct"))
                {
                    errors.add(
                        format!("groups[{i}].channels[{j}]"),
                        "member",
                        "Choose a unique direct or entry channel.",
                    );
                }
            }
        }
        let mut default = false;
        let mut domains = BTreeSet::new();
        for (i, r) in self.rules.iter().enumerate() {
            if !self.groups.iter().any(|g| g.id == r.group_id) {
                errors.add(
                    format!("rules[{i}].group_id"),
                    "group",
                    "Select an existing channel group.",
                );
            }
            match r.kind.as_str() {
                "default" if !default && r.value.is_empty() => default = true,
                "domain" => {
                    if !domain(&r.value) || !domains.insert(r.value.to_ascii_lowercase()) {
                        errors.add(
                            format!("rules[{i}].value"),
                            "domain",
                            "Use a unique domain name without a protocol or path.",
                        );
                    }
                }
                _ => errors.add(
                    format!("rules[{i}].kind"),
                    "rule",
                    "Use one default rule and optional domain previews.",
                ),
            }
        }
        if !default {
            errors.add(
                "rules",
                "default",
                "Choose one default group for the Windows tunnel.",
            );
        }
    }
}
