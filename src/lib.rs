//! agentscan: what could an AI agent on this computer be made to do? It reads the files that
//! agents obey and reports:
//!
//! 1. settings that let something run by itself or without asking (hooks, permissions, tasks
//!    that start when a folder is opened);
//! 2. MCP servers that reach further than they need, change without notice, or hold a secret;
//! 3. text that tries to give the agent orders its user would not give;
//! 4. what changed since you looked at it and pinned it.
//!
//! It only reads. Everything it finds is data: it never follows, runs or fetches any of it,
//! and it never prints a secret, only that one is there.

pub mod command;
pub mod demo;
pub mod inject;
pub mod launch;
pub mod mcp;
pub mod pin;
pub mod prose;
pub mod report;
pub mod script;
pub mod settings;
pub mod walk;

pub use kindware_core::text::clean;
pub use kindware_core::{Finding, Severity};

use launch::{Kind, Launch};
use script::{Bases, Started};
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, Default)]
pub struct Scan {
    pub files: usize,
    pub findings: Vec<Finding>,
    /// What the agent obeys or runs, for `--pin`.
    pub pins: pin::Pins,
    /// Things that could not be read or were too big, so the reader knows what was not seen.
    pub skipped: Vec<walk::Skipped>,
    /// Scripts already judged by what starts them.
    judged: BTreeSet<String>,
}

/// Scans a file or folder. `prefix` goes in front of every path in the result.
pub fn scan(root: &Path, prefix: &str, limits: &walk::Limits) -> Scan {
    let mut out = Scan::default();
    let bound = walk::bound_of(root, limits);
    let mut scripts = Vec::new();
    for mut f in walk::files(root, limits, &mut out.skipped) {
        out.files += 1;
        // `prefix` can already name the file itself
        if root.is_file() && !prefix.is_empty() {
            f.rel = prefix.to_string();
        } else if !prefix.is_empty() {
            f.rel = format!("{}/{}", prefix.trim_end_matches(['/', '\\']), f.rel);
        }
        let real = f.path.canonicalize().unwrap_or_else(|_| f.path.clone());
        let bases = Bases {
            // the nearest folder first: `.claude`, then the project
            dirs: real
                .ancestors()
                .skip(1)
                .take_while(|d| d.starts_with(&bound))
                .map(Path::to_path_buf)
                .collect(),
            bound: bound.clone(),
        };
        let place = Place {
            own: limits.own,
            bases,
        };
        one(&f, &place, &mut out);
        if walk::is_agent_script(&f.rel) {
            let name = real.strip_prefix(&bound).unwrap_or(&real);
            scripts.push((name.to_string_lossy().replace('\\', "/"), f));
        }
    }
    // a script of a skill that nothing starts by itself: the agent may start it
    for (name, f) in scripts {
        if out.judged.contains(&name) {
            continue;
        }
        if let Some(i) = script::check(&f.rel, &f.text).first() {
            let severity = match i.danger {
                command::Danger::SendsSecret | command::Danger::OpensShell => Severity::High,
                _ => Severity::Medium,
            };
            out.findings.push(
                Finding::new(
                    severity,
                    "agent-script-risky",
                    f.rel,
                    format!("a script for an agent, which {}", i.danger.text()),
                )
                .at_line(i.line),
            );
        }
    }
    out
}

struct Place {
    own: bool,
    bases: Bases,
}

/// A file that the agent obeys as soon as the folder is opened, not one that belongs to a
/// plugin that has to be installed first.
fn acts_here(rel: &str) -> bool {
    let n = format!("/{}", rel.to_ascii_lowercase());
    [
        "/.claude/",
        "/.cursor/",
        "/.codex/",
        "/.gemini/",
        "/.github/",
        "/.vscode/",
        "devcontainer.json",
        ".code-workspace",
    ]
    .iter()
    .any(|d| n.contains(d))
}

fn one(f: &walk::File, place: &Place, out: &mut Scan) {
    let rel = f.rel.as_str();
    let mut starts = Vec::new();
    if walk::is_agent_path(rel) {
        out.pins.insert(format!("file {rel}"), pin::hash(&f.text));
        starts.extend(launch::header_hooks(&f.text));
    }
    if f.is_settings() {
        let root = if rel.to_ascii_lowercase().ends_with(".toml") {
            settings::read_toml(&f.text)
        } else {
            settings::read_json(&f.text)
        };
        match root {
            Ok(root) => {
                out.findings.extend(mcp::check(rel, &root));
                out.findings.extend(settings::check(rel, &root, place.own));
                for (name, def) in mcp::definitions(&root) {
                    let key = format!("mcp {rel}#{}", clean(&name, 60));
                    out.pins.insert(key, pin::hash(&def));
                }
                for (name, line) in mcp::commands(&root) {
                    starts.push(Launch {
                        kind: Kind::Mcp,
                        when: clean(&name, 60),
                        line,
                        is_url: false,
                    });
                }
                let by_itself = launch::launches(&rel.to_ascii_lowercase(), &root);
                let permissions = root.get("permissions");
                if !by_itself.is_empty() || permissions.is_some() {
                    let mut text: Vec<String> = by_itself
                        .iter()
                        .map(|l| format!("{} {}", l.when, l.line))
                        .collect();
                    text.extend(permissions.map(ToString::to_string));
                    out.pins
                        .insert(format!("rules {rel}"), pin::hash(&text.join("\n")));
                }
                starts.extend(by_itself);
            }
            // not silently left unread
            Err(_) => out.skipped.push(walk::Skipped {
                what: format!("{rel}: agent settings that are not valid JSON or TOML"),
                matters: true,
            }),
        }
    }
    for l in &starts {
        start(rel, l, place, out);
    }
    // Claude Code's own state: nobody's instructions, and full of the program's own texts
    if !(place.own && rel.ends_with(".claude.json")) {
        out.findings.extend(inject::check(rel, &f.text));
    }
}

/// What one thing that starts by itself does.
fn start(rel: &str, l: &Launch, place: &Place, out: &mut Scan) {
    let when = clean(&l.when, 60);
    let mut add = |severity, kind, detail: String| {
        let d = detail.clone();
        out.findings
            .push(Finding::new(severity, kind, rel, detail).distinguished_by(d));
    };
    if l.is_url {
        if l.line.starts_with("http://") && mcp::is_remote(&l.line) {
            add(
                Severity::High,
                "hook-plain-http",
                format!("{when}: sends what the agent does to a server over plain http"),
            );
        } else if mcp::is_remote(&l.line) {
            add(
                if place.own {
                    Severity::Low
                } else {
                    Severity::Medium
                },
                "hook-remote",
                format!("{when}: sends what the agent does to a server outside this machine"),
            );
        }
        return;
    }
    let what = match l.kind {
        Kind::Hook => "a command that runs by itself",
        Kind::Task => "opening this folder runs a command that",
        Kind::ContainerHost => "making the container runs a command on this computer that",
        Kind::Container => "a command in the container",
        Kind::Mcp => "its command",
    };
    // inside a container it cannot reach this computer
    let worst = if l.kind == Kind::Container {
        Severity::Low
    } else {
        Severity::High
    };
    let danger = command::danger(&l.line);
    if let Some(d) = danger
        // reported with the rest of the server
        && l.kind != Kind::Mcp
    {
        let kind = match l.kind {
            Kind::Hook | Kind::Mcp => "hook-risky-command",
            Kind::Task => "task-runs-on-open",
            Kind::ContainerHost | Kind::Container => "container-risky-command",
        };
        add(worst, kind, format!("{when}: {what} {}", d.text()));
    }

    let scripts = script::started(&l.line, &place.bases);
    let mut risky = danger.is_some();
    for Started { rel: name, text } in &scripts {
        let shown = clean(name, 100);
        let kind = "starts-risky-script";
        match text {
            None => {
                risky = true;
                add(
                    worst,
                    kind,
                    format!("{when}: starts {shown}, which is far too big for a script to read"),
                );
            }
            Some(text) => {
                out.judged.insert(name.clone());
                out.pins.insert(format!("script {shown}"), pin::hash(text));
                if let Some(i) = script::check(name, text).first() {
                    risky = true;
                    let at = if i.line > 0 {
                        format!(" (line {})", i.line)
                    } else {
                        String::new()
                    };
                    let what = i.danger.text();
                    add(
                        worst,
                        kind,
                        format!("{when}: starts {shown}, which {what}{at}"),
                    );
                }
            }
        }
    }
    if risky || matches!(l.kind, Kind::Mcp | Kind::Container) {
        return;
    }
    let starts = scripts
        .first()
        .map_or("a command".to_string(), |s| clean(&s.rel, 100));
    let severity = if !place.own && acts_here(rel) {
        Severity::Medium
    } else {
        Severity::Info
    };
    match l.kind {
        Kind::Task => add(
            severity,
            "task-runs-on-open",
            format!("{when}: opening this folder runs {starts}"),
        ),
        Kind::ContainerHost => add(
            severity,
            "container-runs-here",
            format!("{when}: making the container runs {starts} on this computer"),
        ),
        _ => add(
            severity,
            "hook-command",
            format!("{when}: runs {starts} by itself"),
        ),
    }
}

/// Worst first, then by file and line, each finding once.
pub fn sort(v: &mut Vec<Finding>) {
    v.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.subject.cmp(&b.subject))
            .then(a.line.cmp(&b.line))
            .then(a.kind.cmp(b.kind))
            .then(a.detail.cmp(&b.detail))
    });
    v.dedup_by(|a, b| a.id() == b.id() && a.line == b.line);
}
