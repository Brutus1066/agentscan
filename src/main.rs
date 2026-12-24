use agentscan::demo::Demo;
use agentscan::pin::{self, Pins};
use agentscan::walk::{self, Limits};
use agentscan::{Finding, Severity, report, scan, sort};
use clap::Parser;
use kindware_core::cli::Common;
use kindware_core::{baseline, exit};
use std::collections::HashSet;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

/// What could an AI agent on this computer be made to do? Reads the files that agents obey
/// (Claude, Codex, Cursor, Gemini, Copilot, VS Code, Windsurf): hooks, permissions, MCP
/// servers, skills, rules and instructions. Read-only: it never runs, fetches or follows
/// anything it finds, and never prints a secret.
///
/// Exit codes: 0 nothing to report, 1 findings at or above --fail-on, 2 could not run or could
/// not read a file that an agent obeys, 3 something changed since --pin. 1 beats 2, 2 beats 3.
#[derive(Parser)]
#[command(version, about, after_help = "Only scan folders you own or may check.")]
struct Args {
    /// Folders or files to scan; default is the current folder
    paths: Vec<PathBuf>,

    /// Scan this user's own agent settings, skills and instructions
    #[arg(long)]
    home: bool,

    /// Show what it says about a made-up repository with the tricks of real attacks
    #[arg(long, conflicts_with_all = ["paths", "home", "pin"])]
    demo: bool,

    #[command(flatten)]
    common: Common,

    /// Also report MCP servers, hooks and instruction files that are new or changed since this
    /// pin file was made
    #[arg(long, value_name = "FILE")]
    pin: Option<PathBuf>,

    /// Write the pin file: remember everything as it is now
    #[arg(long, requires = "pin")]
    save_pin: bool,

    /// Deepest folder level to look in
    #[arg(long, default_value_t = 12, value_name = "N")]
    max_depth: usize,
}

fn main() -> ExitCode {
    match run(&Args::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("agentscan: {e}");
            exit::could_not_run()
        }
    }
}

/// (the name to show, the path, whether it is the user's own)
type Place = (String, PathBuf, bool);

fn places(a: &Args) -> Result<Vec<Place>, String> {
    let mut v: Vec<Place> = Vec::new();
    if a.home {
        let home = home()?;
        let config = if cfg!(windows) {
            std::env::var_os("APPDATA").map(PathBuf::from)
        } else if cfg!(target_os = "macos") {
            Some(home.join("Library/Application Support"))
        } else {
            Some(
                std::env::var_os("XDG_CONFIG_HOME")
                    .map_or_else(|| home.join(".config"), PathBuf::from),
            )
        };
        let found = walk::home_places(&home, config.as_deref());
        v.extend(found.into_iter().map(|(name, path)| (name, path, true)));
        if v.is_empty() && a.paths.is_empty() {
            return Err("no agent settings in your home folder".into());
        }
    } else if a.paths.is_empty() {
        v.push((String::new(), PathBuf::from("."), false));
    }
    // one folder needs no name in front of its files
    let alone = v.is_empty() && a.paths.len() == 1 && a.paths[0].is_dir();
    for p in &a.paths {
        if !p.exists() {
            return Err(format!("{} does not exist", p.display()));
        }
        let name = if alone {
            String::new()
        } else {
            p.to_string_lossy().replace('\\', "/")
        };
        v.push((name, p.clone(), false));
    }
    Ok(v)
}

fn home() -> Result<PathBuf, String> {
    std::env::home_dir().ok_or("cannot find your home folder".into())
}

fn run(a: &Args) -> Result<ExitCode, String> {
    let settings = a.common.settings()?;
    let known = match &a.common.baseline {
        Some(p) => baseline::load(p)?,
        None => HashSet::new(),
    };
    let pinned = match &a.pin {
        Some(p) if !a.save_pin => Some(pin::load(p)?),
        _ => None,
    };
    let demo = if a.demo {
        Some(Demo::new().map_err(|e| format!("cannot make the demo: {e}"))?)
    } else {
        None
    };
    let places = match &demo {
        Some(d) => vec![(String::new(), d.path().to_path_buf(), false)],
        None => places(a)?,
    };

    let (mut files, mut all, mut skipped, mut pins) = (0, Vec::new(), Vec::new(), Pins::new());
    for (name, path, own) in places {
        let limits = Limits {
            max_depth: a.max_depth,
            own,
            bound: if own { Some(home()?) } else { None },
            ..Limits::default()
        };
        let s = scan(&path, &name, &limits);
        files += s.files;
        all.extend(s.findings);
        pins.extend(s.pins);
        skipped.extend(s.skipped);
    }

    let mut err = anstream::stderr().lock();
    let unread = skipped.iter().filter(|s| s.matters).count();
    // those that matter first
    skipped.sort_by_key(|s| !s.matters);
    for s in skipped.iter().take(unread.max(5)) {
        let _ = writeln!(err, "not read: {}", s.what);
    }
    if skipped.len() > unread.max(5) {
        let _ = writeln!(err, "not read: {} more", skipped.len() - unread.max(5));
    }

    let mut changed = false;
    if let Some(old) = &pinned {
        let diff = pin::compare(old, &pins);
        changed = diff.iter().any(|f| f.severity > Severity::Info);
        all.extend(diff);
    } else if let Some(p) = &a.pin {
        if unread > 0 {
            return Err("nothing was pinned, because of the files above".into());
        }
        pin::save(p, &pins)?;
        let _ = writeln!(err, "{} thing(s) pinned in {}", pins.len(), p.display());
    }
    sort(&mut all);
    if let Some(p) = a
        .common
        .baseline
        .as_ref()
        .filter(|_| a.common.save_baseline)
    {
        let ids: Vec<String> = all.iter().map(Finding::id).collect();
        baseline::save(p, &ids)?;
        let _ = writeln!(
            err,
            "baseline saved: {} finding(s) in {}",
            ids.len(),
            p.display()
        );
    }

    let shown: Vec<&Finding> = all
        .iter()
        .filter(|f| f.severity >= settings.min && !known.contains(&f.id()))
        .collect();
    let mut out = anstream::stdout().lock();
    let written = if settings.jsonl {
        shown.iter().try_for_each(|f| writeln!(out, "{}", f.json()))
    } else {
        report::print(&shown, &mut out)
    };
    if let Err(e) = written
        && e.kind() != std::io::ErrorKind::BrokenPipe
    {
        return Err(format!("cannot write the report: {e}"));
    }

    let count = |s: Severity| shown.iter().filter(|f| f.severity == s).count();
    let hidden = all.len() - shown.len();
    let mut line = if shown.is_empty() {
        format!("Nothing found in {files} files")
    } else {
        let mut parts = Vec::new();
        for s in [
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
        ] {
            if count(s) > 0 {
                parts.push(format!("{} {}", count(s), s.name()));
            }
        }
        format!("{} in {files} files", parts.join(", "))
    };
    if hidden > 0 {
        line.push_str(&format!(
            "; {hidden} smaller or known ones are not shown (--min-severity info shows more)"
        ));
    }
    let _ = writeln!(err, "{line}.");
    if unread > 0 {
        let _ = writeln!(
            err,
            "{unread} of the files that an agent obeys could not be read, so this is not a clean result."
        );
    }
    if a.demo {
        return Ok(ExitCode::SUCCESS);
    }
    let failing = shown.iter().any(|f| f.severity >= settings.fail_on);
    Ok(if !failing && unread > 0 {
        exit::could_not_run()
    } else {
        exit::code(failing, changed)
    })
}
