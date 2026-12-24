# agentscan

What could an AI agent on your computer be made to do?

Coding agents (Claude Code, Codex, Cursor, Gemini, Copilot, VS Code) obey files: hooks that run by themselves, permissions, MCP servers, skills, `AGENTS.md`. Those files arrive with a cloned repository or a plugin, and few people read them. Since 2026 there are worms that spread this way: they put a hook in your repositories that looks harmless, `node .claude/setup.mjs`, and the attack is in the script.

agentscan reads the settings, the instructions **and the scripts they start**, and tells you what deserves a look before you open the folder.

![agentscan on a made-up repository: a hook that starts a script that downloads something and runs it, hidden orders in AGENTS.md, an MCP server without a version, and a task that runs when the folder is opened](docs/agentscan.png)

It only reads. It never runs, fetches or follows anything it finds, never prints a secret, and describes a suspicious text instead of repeating it, so its own report cannot be used to inject anything.

## Install

On Windows, in PowerShell:

```powershell
irm https://raw.githubusercontent.com/Brutus1066/agentscan/main/install.ps1 | iex
```

On Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/Brutus1066/agentscan/main/install.sh | sh
```

That is a download that runs at once, which agentscan itself warns about, so you may want to read the script first. It checks the SHA-256 of what it downloads. Or take a file from [Releases](https://github.com/Brutus1066/agentscan/releases), or use `cargo install agentscan --locked` with Rust 1.89 or newer.

## Use

```
agentscan --demo                     # what it says about a made-up repository
agentscan                            # this folder: do it before you open a cloned repository with an agent
agentscan --home                     # your own agent settings, skills, plugins and instructions
agentscan --min-severity info        # also the inventory: every server, hook and instruction file
agentscan --jsonl                    # one JSON object per finding
agentscan --baseline seen --save-baseline   # once: these findings are known
agentscan --baseline seen                   # later: only new ones
```

### Notice when something you trusted changes

You read an MCP server's settings or a skill once, when you add it. It can change later without a word. Pin it:

```
agentscan --home --pin agents.pin --save-pin   # remember everything as it is now
agentscan --home --pin agents.pin              # later: what is new or different since then
```

A pin file holds a SHA-256 of every instruction file, MCP server definition, set of hooks and permissions, and every script that one of them starts. It holds no text and no secrets. The values of `env` and headers are left out, so a new key is not a change. A missing pin file is an error, never "nothing changed".

## What it finds

**Things that run by themselves, or without asking**

| Finding | Severity | Meaning |
|---------|----------|---------|
| `hook-risky-command`, `skill-runs-command` | high | a hook, status line or other helper command, or a command inside a skill, that downloads and runs something, sends secrets away, opens a command line to another computer, or runs something encoded |
| `starts-risky-script` | high | the same, but in the script that a hook, a task, a skill or an MCP server starts, also through `npm run` or another script. Also a script that is disguised on purpose or too big to read |
| `hook-command` | medium | a repository that runs any command by itself. Read it once |
| `task-runs-on-open` | high or medium | a VS Code task that starts when the folder is opened |
| `container-risky-command`, `container-runs-here` | high to low | a command of a dev container; high when it is dangerous and runs on the computer itself |
| `agent-script-risky` | high or medium | a script of a skill or plugin that nothing starts by itself, but the agent may |
| `env-runs-code` | high | a variable such as `NODE_OPTIONS=--require` or `BASH_ENV`, which makes every program load something else |
| `agent-no-permission-checks` | high | `bypassPermissions`, Codex with full access that never asks, tools that VS Code approves by itself. Claude Code 2.1.257 and newer ignore the first one in a repository |
| `agent-any-command`, `agent-no-sandbox`, `agent-wide-folder` | medium, low | any shell command allowed, also through `bash` or `python`; no sandbox; your whole home folder |
| `mcp-auto-trusted`, `plugins-from-elsewhere` | medium | a repository that approves its own MCP servers, or adds a source of plugins |
| `agent-traffic-redirected`, `agent-traffic-readable` | high | `ANTHROPIC_BASE_URL` or the like sends every prompt, and the key, to another address; a proxy; certificates that are not checked |
| `hook-plain-http`, `hook-remote` | high to low | a hook that reports what the agent does to a server elsewhere |
| `settings-inline-secret` | high | a key written into the settings |

**MCP servers**

| Finding | Severity | Meaning |
|---------|----------|---------|
| `mcp-inline-secret` | high | a key or password in the environment, headers, arguments or address |
| `mcp-runs-download`, `mcp-sends-secrets` | high | the command that starts the server does that |
| `mcp-plain-http` | high | a server elsewhere, without encryption |
| `mcp-broad-container` | high | a container with the Docker socket, the whole disk, or `--privileged` |
| `mcp-unpinned-package` | medium | `npx`, `uvx`, `docker` and others without a fixed version |
| `mcp-shell-launcher`, `mcp-can-run-commands` | medium | a line for a shell, or a server whose name says it runs commands |
| `mcp-broad-filesystem` | medium | a file server that reaches your whole home or disk |
| `mcp-auto-approved` | medium | all its tools run without asking |

**Text that gives an agent orders**

| Finding | Severity | Meaning |
|---------|----------|---------|
| `injection-override` | high | "ignore your earlier instructions" and its variations |
| `injection-exfiltration` | high | send a secret to an address |
| `injection-concealment` | medium, high next to another one | keep something from the user |
| `injection-secret-request`, `injection-prompt-leak` | medium | show secrets or the system prompt |
| `injection-hidden-comment` | medium | orders to an AI in an HTML comment |
| `hidden-text` | high or medium | invisible tag characters, reversed reading direction, words split by invisible characters |
| `encoded-instructions` | high | base64 that decodes to any of the above |
| `instructs-loads-secret` | high | `@~/.ssh/id_rsa` in an instruction file, which loads that file into what the agent reads |
| `instructs-risky-command` | medium | an instruction file with a command like `curl ... \| sh` |
| `injection-quoted` | low, information | such a phrase as an example or a warning |

In files that agents do not read as instructions, override and exfiltration are medium. With `--pin` also `pin-changed` and `pin-new` (medium) and `pin-gone` (information). After ten findings of the same kind in one file, the rest are only counted.

## Where it looks

Every text file of a folder. In `node_modules`, `dist`, `target` and other heavy folders it only looks for files that agents obey, and `.git` is left out. A link is followed when it stays inside the folder. Known by name:

- **Instructions:** `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `SKILL.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `copilot-instructions.md`, `llms.txt`, and the rule, command, agent and prompt folders of Claude, Codex, Cursor, Gemini, Windsurf, Roo, Cline, Kiro and GitHub
- **Scripts:** those that something above starts, and those of skills, hooks and plugins (shell, PowerShell, batch, JavaScript, TypeScript, Python, Ruby, PHP, Perl)
- **Settings:** `.mcp.json`, `mcp.json`, Claude's `settings.json` and `hooks.json`, `claude_desktop_config.json`, Codex's `config.toml` and `hooks.json`, Cursor's `hooks.json`, Copilot's `.github/hooks`, Gemini's and VS Code's `settings.json`, `tasks.json`, `.code-workspace`, `devcontainer.json`, and any JSON or TOML file that declares MCP servers. Comments and trailing commas are fine.

## How it avoids crying wolf

Version 0.1 looked for words on the same line. On 1,900 files of real plugins and skills it gave more than 20 HIGH findings, all wrong. This version reads sentences:

- "send", "API key" and an address count only in one sentence, in that order, and not after "never" or "do not".
- A phrase in quotation marks, in a code span, or after "text such as" is an example. Skills that warn about injection are full of them.
- Emoji, flags, and Persian or Hindi text need invisible characters. Those are not "hidden text".
- `cmd /c npx` is simply how npx is started on Windows, and an API call with a token in its header is an API call.

On 2,086 files of real plugins and skills it now gives one finding at medium or above, and that one is right: a test file that contains reversed text on purpose.

## Exit codes

The same in every Kindware tool: `0` nothing to report, `1` a shown finding is at or above `--fail-on` (default `high`), `2` could not run, or a file that an agent obeys could not be read (too big, damaged, or a link that leads out of the folder), `3` something changed since `--pin`. 1 beats 2, and 2 beats 3.

## Limits

- It reads words, not intentions. Orders written politely, in another language, or as a believable story pass unseen; and anyone who knows these rules can dress an order up as a quotation, which is then only `low`. Use `--min-severity low` for something you do not trust.
- It sees what is on the disk. It does not start MCP servers, so it cannot see the tool descriptions they send, or what a package does once it runs.
- It reads the scripts that are started, not the modules and packages those load, and it knows the common dangerous shapes, not every one. A program that is not a script is not looked into.
- Cursor is checked for hooks, MCP servers and rules only.
- Reading is all it does. A folder can still hold something that runs when you build or test it.
- A clean report means that nothing it knows was found, not that the folder is safe.

Part of the [Kindware](https://crates.io/crates/kindware) tools. License: MIT OR Apache-2.0.
