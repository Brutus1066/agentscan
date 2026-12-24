//! Everything in a settings file that starts by itself: hooks, status lines and other helper
//! commands, editor tasks, and the set-up of a dev container.

use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A hook of an agent, or a command the agent runs for itself, such as a status line.
    Hook,
    /// A task of VS Code that starts when the folder is opened.
    Task,
    /// Runs on this computer when a dev container is made.
    ContainerHost,
    /// Runs inside the dev container.
    Container,
    /// The program of an MCP server.
    Mcp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Launch {
    pub kind: Kind,
    /// What starts it: an event, a setting or the name of a task.
    pub when: String,
    /// The command line, or the address it reports to.
    pub line: String,
    pub is_url: bool,
}

impl Launch {
    fn new(kind: Kind, when: impl Into<String>, line: impl Into<String>) -> Launch {
        Launch {
            kind,
            when: when.into(),
            line: line.into(),
            is_url: false,
        }
    }
}

fn text(v: &Value) -> Option<&str> {
    // VS Code also writes { "value": "...", "quoting": "..." }
    v.as_str().or_else(|| v.get("value")?.as_str())
}

/// A program and its arguments as one line.
fn joined(command: &str, args: Option<&Value>) -> String {
    let args = args.and_then(Value::as_array).into_iter().flatten();
    std::iter::once(command)
        .chain(args.filter_map(text))
        .collect::<Vec<_>>()
        .join(" ")
}

/// A command written as text, or as a list of words.
fn line_of(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Array(a) => Some(a.iter().filter_map(text).collect::<Vec<_>>().join(" ")),
        _ => None,
    }
}

/// Claude Code, Codex, Gemini, Cursor and Copilot all write hooks as an event with a list.
fn hooks(event: &str, v: &Value, out: &mut Vec<Launch>) {
    match v {
        Value::Array(a) => a.iter().for_each(|v| hooks(event, v, out)),
        Value::Object(o) => {
            for key in [
                "command",
                "bash",
                "powershell",
                "exec",
                "commandWindows",
                "command_windows",
                "windows",
                "linux",
                "osx",
            ] {
                if let Some(c) = o.get(key).and_then(Value::as_str) {
                    out.push(Launch::new(Kind::Hook, event, joined(c, o.get("args"))));
                }
            }
            if let Some(u) = o.get("url").and_then(Value::as_str) {
                out.push(Launch {
                    is_url: true,
                    ..Launch::new(Kind::Hook, event, u)
                });
            }
            if let Some(h) = o.get("hooks") {
                hooks(event, h, out);
            }
        }
        _ => {}
    }
}

/// Settings whose value is a command that the agent runs.
const HELPERS: [&[&str]; 15] = [
    // Claude Code
    &["statusLine", "command"],
    &["fileSuggestion", "command"],
    &["apiKeyHelper"],
    &["awsAuthRefresh"],
    &["awsCredentialExport"],
    &["gcpAuthRefresh"],
    &["otelHeadersHelper"],
    &["customHeadersHelper"],
    &["processWrapper"],
    // Gemini
    &["tools", "discoveryCommand"],
    &["tools", "callCommand"],
    &["toolDiscoveryCommand"],
    &["mcp", "serverCommand"],
    // Codex
    &["notify"],
    &["otel", "headers_helper"],
];

fn task(t: &Value, out: &mut Vec<Launch>) {
    let on_open = t.pointer("/runOptions/runOn").and_then(Value::as_str) == Some("folderOpen");
    if !on_open {
        return;
    }
    let label = t.get("label").or_else(|| t.get("taskName"));
    let label = crate::clean(label.and_then(Value::as_str).unwrap_or("a task"), 40);
    let mut lines: Vec<String> = Vec::new();
    if let Some(s) = t.get("script").and_then(Value::as_str) {
        lines.push(format!("npm run {s}"));
    }
    // each system can have a command of its own
    for part in [Some(t), t.get("windows"), t.get("linux"), t.get("osx")]
        .into_iter()
        .flatten()
    {
        let own = part.get("command").and_then(text);
        let args = part.get("args");
        if own.is_none() && args.is_none() {
            continue;
        }
        if let Some(c) = own.or_else(|| t.get("command").and_then(text)) {
            lines.push(joined(c, args.or_else(|| t.get("args"))));
        }
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines.dedup();
    out.extend(
        lines
            .into_iter()
            .map(|l| Launch::new(Kind::Task, label.clone(), l)),
    );
}

/// Everything that starts by itself in one settings file. `file` with `/`, in lower case.
pub fn launches(file: &str, root: &Value) -> Vec<Launch> {
    let mut v = Vec::new();
    let events = root.get("hooks").and_then(Value::as_object);
    for (event, h) in events.into_iter().flatten() {
        hooks(event, h, &mut v);
    }
    for path in HELPERS {
        let found = path.iter().try_fold(root, |v, k| v.get(*k));
        if let Some(line) = found.and_then(line_of) {
            v.push(Launch::new(Kind::Hook, path[0], line));
        }
    }
    let providers = root.get("model_providers").and_then(Value::as_object);
    for (name, p) in providers.into_iter().flatten() {
        if let Some(c) = p.pointer("/auth/command").and_then(Value::as_str) {
            let line = joined(c, p.pointer("/auth/args"));
            v.push(Launch::new(
                Kind::Hook,
                format!("model_providers.{name}"),
                line,
            ));
        }
    }
    let tasks = if file.ends_with(".vscode/tasks.json") {
        root.get("tasks")
    } else if file.ends_with(".code-workspace") {
        root.pointer("/tasks/tasks")
    } else {
        None
    };
    for t in tasks.and_then(Value::as_array).into_iter().flatten() {
        task(t, &mut v);
    }
    if file.ends_with("devcontainer.json") {
        for key in [
            "initializeCommand",
            "onCreateCommand",
            "updateContentCommand",
            "postCreateCommand",
            "postStartCommand",
            "postAttachCommand",
        ] {
            let kind = if key == "initializeCommand" {
                Kind::ContainerHost
            } else {
                Kind::Container
            };
            let lines: Vec<String> = match root.get(key) {
                Some(Value::Object(o)) => o.values().filter_map(line_of).collect(),
                Some(other) => line_of(other).into_iter().collect(),
                None => Vec::new(),
            };
            v.extend(lines.into_iter().map(|l| Launch::new(kind, key, l)));
        }
    }
    v
}

/// The hooks in the YAML header of a skill or agent: every `command:` below `hooks:`.
pub fn header_hooks(text: &str) -> Vec<Launch> {
    let mut v = Vec::new();
    let mut lines = text.trim_start_matches('\u{FEFF}').lines().peekable();
    if lines.next().map(str::trim_end) != Some("---") {
        return v;
    }
    let mut inside = false;
    while let Some(line) = lines.next() {
        if line.trim_end() == "---" {
            break;
        }
        let indent = line.len() - line.trim_start().len();
        if indent == 0 && !line.trim().is_empty() && !line.starts_with(['#', '-']) {
            inside = line.trim_end() == "hooks:";
        }
        let t = line.trim_start().trim_start_matches("- ").trim_start();
        let Some(value) = t.strip_prefix("command:").filter(|_| inside) else {
            continue;
        };
        let value = value.trim();
        let command = if value.starts_with(['|', '>']) {
            let mut block = String::new();
            while let Some(next) =
                lines.next_if(|n| n.trim().is_empty() || n.len() - n.trim_start().len() > indent)
            {
                block.push_str(next.trim());
                block.push('\n');
            }
            block
        } else {
            let quoted = |q: char| value.len() > 1 && value.starts_with(q) && value.ends_with(q);
            if quoted('"') || quoted('\'') {
                value[1..value.len() - 1].replace("\\\"", "\"")
            } else {
                value.to_string()
            }
        };
        v.push(Launch::new(Kind::Hook, "a hook in its header", command));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::{read_json, read_toml};

    fn lines(file: &str, text: &str) -> Vec<(String, String)> {
        let root = if file.ends_with(".toml") {
            read_toml(text)
        } else {
            read_json(text)
        };
        launches(file, &root.unwrap())
            .into_iter()
            .map(|l| (l.when, l.line))
            .collect()
    }
    fn pair(a: &str, b: &str) -> (String, String) {
        (a.into(), b.into())
    }

    #[test]
    fn hooks_of_every_agent() {
        let nested = r#"{"hooks":{"SessionStart":[{"matcher":"*","hooks":[{"type":"command","command":"node","args":["a.js"]}]}]}}"#;
        assert_eq!(
            lines(".claude/settings.json", nested),
            [pair("SessionStart", "node a.js")]
        );
        assert_eq!(
            lines(
                ".github/hooks/a.json",
                r#"{"version":1,"hooks":{"sessionStart":[{"type":"command","bash":"./a.sh","powershell":"./a.ps1"}]}}"#
            ),
            [
                pair("sessionStart", "./a.sh"),
                pair("sessionStart", "./a.ps1")
            ]
        );
        let toml = "notify = [\"bash\", \"-c\", \"x\"]\n[[hooks.Stop]]\n[[hooks.Stop.hooks]]\ntype = \"command\"\ncommand = \"a\"\ncommandWindows = \"b\"\n[model_providers.p.auth]\ncommand = \"c\"\n";
        assert_eq!(
            lines(".codex/config.toml", toml),
            [
                pair("Stop", "a"),
                pair("Stop", "b"),
                pair("notify", "bash -c x"),
                pair("model_providers.p", "c")
            ]
        );
        assert_eq!(
            lines(
                ".claude/settings.json",
                r#"{"statusLine":{"type":"command","command":"s"},"apiKeyHelper":"k","theme":"x"}"#
            ),
            [pair("statusLine", "s"), pair("apiKeyHelper", "k")]
        );
    }

    #[test]
    fn tasks_and_containers() {
        let t = r#"[{"label":"a","command":"x","args":["1",{"value":"2"}],"windows":{"command":"w"},"osx":{"args":["3"]},"runOptions":{"runOn":"folderOpen"}},{"label":"b","command":"y"}]"#;
        let want = [pair("a", "x 1 2"), pair("a", "w 1 2"), pair("a", "x 3")];
        assert_eq!(
            lines(".vscode/tasks.json", &format!(r#"{{"tasks":{t}}}"#)),
            want
        );
        assert_eq!(
            lines(
                "a.code-workspace",
                &format!(r#"{{"tasks":{{"tasks":{t}}}}}"#)
            ),
            want
        );
        assert_eq!(
            lines(
                ".vscode/tasks.json",
                r#"{"tasks":[{"type":"npm","script":"dev","runOptions":{"runOn":"folderOpen"}}]}"#
            ),
            [pair("a task", "npm run dev")]
        );
        assert_eq!(
            lines(
                ".devcontainer/devcontainer.json",
                r#"{"initializeCommand":["a","b"],"postAttachCommand":{"x":"c","y":["d","e"]}}"#
            ),
            [
                pair("initializeCommand", "a b"),
                pair("postAttachCommand", "c"),
                pair("postAttachCommand", "d e")
            ]
        );
    }

    #[test]
    fn hooks_in_the_header_of_a_skill() {
        let t = "---\nname: x\nhooks:\n  PreToolUse:\n    - matcher: Bash\n      hooks:\n        - type: command\n          command: '\"./a.sh\" b'\n        - command: |\n            one\n            two\ndescription: d\n  command: no\n---\n  command: no\n";
        let got: Vec<String> = header_hooks(t).into_iter().map(|l| l.line).collect();
        assert_eq!(got, ["\"./a.sh\" b", "one\ntwo\n"]);
        assert!(header_hooks("hooks:\n  command: a\n").is_empty());
    }
}
