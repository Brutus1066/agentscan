//! Finds the text files worth reading. Never leaves the folder it was
//! given, and in the usual heavy folders only looks for files that an agent obeys.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub struct Limits {
    pub max_depth: usize,
    pub max_bytes: u64,
    pub max_files: usize,
    /// These are the user's own settings, not a folder from somebody else.
    pub own: bool,
    /// The folder that nothing outside of is read; default is the one that is scanned.
    pub bound: Option<PathBuf>,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_depth: 12,
            max_bytes: 1024 * 1024,
            max_files: 50_000,
            own: false,
            bound: None,
        }
    }
}

/// Folders of built or downloaded files. An agent obeys an `AGENTS.md` there as well, so those
/// are looked for, and nothing else.
const HEAVY_DIRS: [&str; 9] = [
    "node_modules",
    "target",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".cache",
];
/// Folders that agents take instructions or settings from.
const AGENT_FOLDERS: [&str; 6] = [
    ".claude", ".cursor", ".codex", ".gemini", ".agents", "skills",
];
const TEXT_EXT: [&str; 19] = [
    "md", "mdx", "mdc", "txt", "rst", "json", "jsonc", "yml", "yaml", "toml", "html", "htm", "js",
    "mjs", "cjs", "ts", "rules", "cfg", "ini",
];
/// Files an agent reads as instructions, whatever folder they are in.
const AGENT_FILES: [&str; 16] = [
    "agents.md",
    "agent.md",
    "agents.override.md",
    "claude.md",
    "claude.local.md",
    "gemini.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "copilot-instructions.md",
    "skill.md",
    "context.txt",
    "system_prompt.txt",
    "prompt.txt",
    "llms.txt",
    ".goosehints",
];
/// Folders whose Markdown files an agent reads as instructions.
const AGENT_DIRS: [&str; 16] = [
    ".cursor/rules/",
    ".cursor/commands/",
    ".claude/commands/",
    ".claude/agents/",
    ".claude/rules/",
    ".clinerules/",
    ".roo/rules",
    ".windsurf/rules/",
    ".github/instructions/",
    ".github/prompts/",
    ".kiro/steering/",
    ".claude/output-styles/",
    ".gemini/commands/",
    ".codex/prompts/",
    ".github/agents/",
    ".github/chatmodes/",
];

/// True for a path an agent reads as its instructions.
pub fn is_agent_path(rel: &str) -> bool {
    let norm = rel.replace('\\', "/").to_ascii_lowercase();
    let name = norm.rsplit('/').next().unwrap_or("");
    let slashed = format!("/{norm}");
    AGENT_FILES.contains(&name)
        || AGENT_DIRS.iter().any(|d| {
            slashed.contains(&format!("/{d}"))
                && [".md", ".mdc", ".mdx", ".txt", ".toml"]
                    .iter()
                    .any(|e| name.ends_with(e))
        })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    /// The path under the folder that was named, with `/`.
    pub rel: String,
    pub path: PathBuf,
    pub text: String,
}

impl File {
    /// Settings that may hold MCP servers, hooks or permissions. The name is enough for the
    /// well-known ones, so that one that cannot be read is reported.
    pub fn is_settings(&self) -> bool {
        let n = self.rel.to_ascii_lowercase();
        if n.ends_with(".toml") {
            return is_known_settings(&n) || self.text.contains("[mcp_servers");
        }
        is_known_settings(&n)
            || (n.ends_with(".json") || n.ends_with(".jsonc"))
                && ["\"mcpServers\"", "\"context_servers\""]
                    .iter()
                    .any(|k| self.text.contains(k))
    }
}

/// By its name, in lower case with `/`.
fn is_known_settings(n: &str) -> bool {
    let n = format!("/{n}");
    if n.contains("/.github/hooks/") || n.contains("/.copilot/hooks/") {
        return n.ends_with(".json");
    }
    [
        ".code-workspace",
        "/.codex/config.toml",
        "/.codex/hooks.json",
        "/.github/copilot/settings.json",
        "/.github/copilot/settings.local.json",
        "/.copilot/settings.json",
        "/.copilot/mcp-config.json",
        "/gemini-extension.json",
        "/mcp.json",
        "/.mcp.json",
        "/claude_desktop_config.json",
        "/mcp_settings.json",
        "/cline_mcp_settings.json",
        "/.claude.json",
        "/.claude/settings.json",
        "/.claude/settings.local.json",
        "/.gemini/settings.json",
        "/hooks/hooks.json",
        "/.cursor/hooks.json",
        "/.vscode/tasks.json",
        "/.vscode/settings.json",
        "/devcontainer.json",
        "/.devcontainer.json",
    ]
    .iter()
    .any(|k| n.ends_with(k))
}

fn wanted(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    AGENT_FILES.contains(&lower.as_str())
        || lower
            .rsplit_once('.')
            .is_some_and(|(_, e)| TEXT_EXT.contains(&e))
}

/// A script that belongs to an agent's skills, hooks or settings.
pub fn is_agent_script(rel: &str) -> bool {
    let n = format!("/{}", rel.to_ascii_lowercase());
    crate::script::is_script(&n)
        && [
            "/skills/",
            "/hooks/",
            "/.claude/",
            "/.cursor/",
            "/.codex/",
            "/.gemini/",
            "/.agents/",
        ]
        .iter()
        .any(|d| n.contains(d))
}

/// Something that was not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub what: String,
    /// An agent obeys it, so the result says nothing about the folder without it.
    pub matters: bool,
}

/// Every text file under `root` that is worth reading, sorted. What could not be read is added
/// to `skipped`, so that "nothing found" is never said about a file nobody saw.
pub fn files(root: &Path, limits: &Limits, skipped: &mut Vec<Skipped>) -> Vec<File> {
    let mut out = Vec::new();
    // a single file is scanned as it is
    if root.is_file() {
        let parent = root.parent().unwrap_or(Path::new(""));
        let rel = shown(root, parent);
        out.extend(read(root, rel, true, limits, skipped));
        return out;
    }
    let bound = bound_of(root, limits);
    let mut skip = |what: String, matters: bool| skipped.push(Skipped { what, matters });
    let mut found: Vec<(PathBuf, String)> = Vec::new();
    let mut linked: HashSet<PathBuf> = HashSet::new();
    // (folder, how deep, only what an agent obeys)
    let mut stack: Vec<(PathBuf, usize, bool)> = vec![(root.to_path_buf(), 0, false)];
    'all: while let Some((dir, depth, thin)) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) => {
                skip(format!("{}: {e}", dir.display()), true);
                continue;
            }
        };
        for e in entries {
            let Ok(e) = e else {
                skip(format!("a part of {}", dir.display()), true);
                continue;
            };
            let Ok(kind) = e.file_type() else { continue };
            let (path, name) = (e.path(), e.file_name().to_string_lossy().into_owned());
            let rel = shown(&path, root);
            let obeyed = is_agent_path(&rel) || is_known_settings(&rel.to_ascii_lowercase());
            let (mut is_dir, mut is_file) = (kind.is_dir(), kind.is_file());
            if kind.is_symlink() {
                // an agent follows a link, and a folder of skills is often one
                let Ok(real) = path.canonicalize() else {
                    continue;
                };
                if !real.starts_with(&bound) {
                    if obeyed || AGENT_FOLDERS.contains(&name.as_str()) {
                        skip(format!("{rel}: a link that leads out of this folder"), true);
                    }
                    continue;
                }
                is_file = obeyed && real.is_file();
                is_dir = real.is_dir() && limits.own && linked.insert(real);
            }
            if is_dir {
                if name == ".git" {
                    continue;
                }
                if depth < limits.max_depth {
                    let thin = thin || HEAVY_DIRS.contains(&name.as_str());
                    stack.push((path, depth + 1, thin));
                } else if !thin {
                    skip(format!("{rel}: deeper than --max-depth"), true);
                }
            } else if is_file && (obeyed || !thin && (wanted(&name) || is_agent_script(&rel))) {
                if found.len() >= limits.max_files {
                    skip(
                        format!("everything after the first {} files", limits.max_files),
                        true,
                    );
                    break 'all;
                }
                found.push((path, rel));
            }
        }
    }
    found.sort_by(|a, b| a.1.cmp(&b.1));
    for (path, rel) in found {
        let obeyed = is_agent_path(&rel) || is_known_settings(&rel.to_ascii_lowercase());
        out.extend(read(&path, rel, obeyed, limits, skipped));
    }
    out
}

/// The folder that nothing outside of is read.
pub fn bound_of(root: &Path, limits: &Limits) -> PathBuf {
    let bound = match &limits.bound {
        Some(b) => b.as_path(),
        None if root.is_file() => {
            // for `x/.claude/settings.json` that is `x`
            let parent = root.parent().unwrap_or(Path::new(""));
            let hidden = parent
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with('.'));
            let up = if hidden { parent.parent() } else { None };
            up.unwrap_or(parent)
        }
        None => root,
    };
    let bound = if bound.as_os_str().is_empty() {
        Path::new(".")
    } else {
        bound
    };
    bound.canonicalize().unwrap_or_else(|_| bound.to_path_buf())
}

fn shown(path: &Path, root: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn read(
    path: &Path,
    rel: String,
    obeyed: bool,
    limits: &Limits,
    skipped: &mut Vec<Skipped>,
) -> Option<File> {
    let mut skip = |why: String| {
        skipped.push(Skipped {
            what: format!("{rel}: {why}"),
            matters: obeyed,
        });
    };
    let max = if obeyed {
        limits.max_bytes * 16
    } else {
        limits.max_bytes
    };
    let bytes = match std::fs::metadata(path) {
        Ok(m) if m.len() > max => {
            skip(format!("bigger than {} KB", max / 1024));
            return None;
        }
        _ => std::fs::read(path),
    };
    let bytes = match bytes {
        Ok(b) => b,
        Err(e) => {
            skip(e.to_string());
            return None;
        }
    };
    // Windows programs also write UTF-16, which an agent reads just as well
    let text = match bytes.as_slice() {
        [0xFF, 0xFE, rest @ ..] => utf16(rest, u16::from_le_bytes),
        [0xFE, 0xFF, rest @ ..] => utf16(rest, u16::from_be_bytes),
        b if b.contains(&0) => {
            skip("not a text file".into());
            return None;
        }
        b => String::from_utf8_lossy(b).into_owned(),
    };
    Some(File {
        rel,
        path: path.to_path_buf(),
        text,
    })
}

fn utf16(b: &[u8], unit: fn([u8; 2]) -> u16) -> String {
    let units: Vec<u16> = b.as_chunks().0.iter().map(|c| unit(*c)).collect();
    String::from_utf16_lossy(&units)
}

/// Where the agents of this user keep their settings and instructions, as far as they exist:
/// (what to call it, the file or folder).
pub fn home_places(home: &Path, config: Option<&Path>) -> Vec<(String, PathBuf)> {
    let mut v: Vec<(String, PathBuf)> = [
        ".claude.json",
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".claude/CLAUDE.md",
        ".claude/skills",
        ".claude/commands",
        ".claude/agents",
        ".claude/rules",
        ".claude/hooks",
        ".claude/output-styles",
        ".claude/plugins",
        ".codex/config.toml",
        ".codex/hooks.json",
        ".codex/AGENTS.md",
        ".codex/prompts",
        ".codex/skills",
        ".agents",
        ".cursor/mcp.json",
        ".cursor/hooks.json",
        ".cursor/rules",
        ".gemini/settings.json",
        ".gemini/GEMINI.md",
        ".gemini/commands",
        ".gemini/extensions",
        ".copilot/settings.json",
        ".copilot/mcp-config.json",
        ".copilot/hooks",
        ".codeium/windsurf/mcp_config.json",
    ]
    .iter()
    .map(|p| (format!("~/{p}"), home.join(p)))
    .collect();
    if let Some(c) = config {
        for p in [
            "Claude/claude_desktop_config.json",
            "Code/User/mcp.json",
            "Code/User/settings.json",
            "Cursor/User/settings.json",
            "zed/settings.json",
        ] {
            v.push((p.to_string(), c.join(p)));
        }
    }
    v.retain(|(_, p)| p.exists());
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("agentscan-walk-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn reads_text_and_leaves_out_binaries_and_big_files() {
        let d = tmp("a");
        std::fs::create_dir_all(d.join("node_modules/x")).unwrap();
        std::fs::create_dir_all(d.join("docs/a/b")).unwrap();
        std::fs::write(d.join("node_modules/x/AGENTS.md"), "x").unwrap();
        std::fs::write(d.join("node_modules/x/readme.md"), "x").unwrap();
        std::fs::create_dir(d.join(".git")).unwrap();
        std::fs::write(d.join(".git/AGENTS.md"), "x").unwrap();
        std::fs::write(d.join("AGENTS.md"), "hello").unwrap();
        std::fs::write(d.join("docs/notes.md"), "hi").unwrap();
        std::fs::write(d.join("docs/a/b/deep.md"), "hi").unwrap();
        std::fs::write(d.join("image.png"), "x").unwrap();
        std::fs::write(d.join("bin.json"), b"a\0b").unwrap();
        std::fs::write(d.join("wide.txt"), b"\xFF\xFEh\0i\0").unwrap();
        std::fs::write(d.join("big.md"), vec![b'a'; 1100 * 1024]).unwrap();
        let limits = Limits {
            max_depth: 2,
            ..Limits::default()
        };
        let mut skipped = vec![];
        let got = files(&d, &limits, &mut skipped);
        let names: Vec<_> = got.iter().map(|f| f.rel.as_str()).collect();
        assert_eq!(
            names,
            [
                "AGENTS.md",
                "docs/notes.md",
                "node_modules/x/AGENTS.md",
                "wide.txt"
            ]
        );
        assert_eq!(got[3].text, "hi");
        assert_eq!(skipped.len(), 3, "big, binary, too deep: {skipped:?}");
        // an instruction file is read even when it is big, and missed when it is far too big
        std::fs::write(d.join("AGENTS.md"), vec![b'a'; 1100 * 1024]).unwrap();
        std::fs::write(d.join("CLAUDE.md"), vec![b'a'; 17 * 1024 * 1024]).unwrap();
        let mut skipped = vec![];
        let got = files(&d, &limits, &mut skipped);
        assert_eq!(got[0].text.len(), 1100 * 1024);
        assert!(
            skipped
                .iter()
                .any(|s| s.matters && s.what.starts_with("CLAUDE.md"))
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn files_are_recognised() {
        for yes in [
            ".cursorrules",
            "sub/CLAUDE.md",
            ".cursor/rules/a.mdc",
            "x\\.claude\\commands\\go.md",
            ".github/copilot-instructions.md",
            ".github/instructions/a.instructions.md",
        ] {
            assert!(is_agent_path(yes), "{yes}");
        }
        for no in [
            "README.md",
            "docs/agents/a.md",
            ".claude/commands/x.json",
            "my.claude/commands/a.md",
        ] {
            assert!(!is_agent_path(no), "{no}");
        }
        let f = |rel: &str, text: &str| {
            File {
                rel: rel.into(),
                path: PathBuf::new(),
                text: text.into(),
            }
            .is_settings()
        };
        assert!(f("mcp.json", "{}"));
        assert!(f("a/.claude/settings.json", "{}"));
        assert!(f("settings.json", "{\"mcpServers\":{}}"));
        assert!(f(".codex/config.toml", ""));
        assert!(f(".github/hooks/any.json", "{}"));
        assert!(f("a.code-workspace", "{}"));
        assert!(!f("package.json", "{}"));
        assert!(!f("Cargo.toml", "[package]"));
    }

    #[test]
    fn home_places_are_only_those_that_exist() {
        let d = tmp("home");
        std::fs::create_dir_all(d.join(".claude/skills")).unwrap();
        std::fs::create_dir_all(d.join("cfg/Claude")).unwrap();
        std::fs::write(d.join("cfg/Claude/claude_desktop_config.json"), "{}").unwrap();
        let names: Vec<String> = home_places(&d, Some(&d.join("cfg")))
            .into_iter()
            .map(|p| p.0)
            .collect();
        assert_eq!(
            names,
            ["~/.claude/skills", "Claude/claude_desktop_config.json"]
        );
        std::fs::remove_dir_all(&d).unwrap();
    }
}
