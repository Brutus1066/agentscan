# Changelog

## 1.0.0 - 2026-12-24

**Fixed: things that 0.2.0 passed as clean**

- **The script behind a hook was not read.** `node .claude/setup.mjs` looks harmless, and that is how the worms of 2026 work. Scripts that a hook, task, skill or MCP server starts are now read, also through `npm run` and through another script.
- Something that is downloaded in one command and started in the next, `curl -o a … && ./a`.
- Status lines and other helper commands, hooks of Codex and Copilot, hooks in the header of a skill, the per-system commands of VS Code tasks, workspace files, and all commands of a dev container.
- Instruction files in `dist`, `build`, `node_modules` and the like, and those that are links.
- Orders in JSON that is written without spaces.
- A file that an agent obeys but that could not be read gave exit code 0. It is now 2.
- A file stuffed with the same phrase could hold the scan up for a long time.

**New**

- Variables that take programs over, proxies, repositories that add plugin sources or approve their own servers, permissions that allow any command through `bash` or `python`, `@` imports of key files.
- A repository that runs any command by itself is reported at medium, so you see it before you open it.
- Pins cover the scripts too. **Pin files with hooks from 0.2.0 will show a change once.**
- A report by file, worst first, and `--demo`.
- Installers and builds for Windows, Linux and macOS.

`--jsonl`, baselines and the names of existing findings are the same, except that `settings-unreadable` is now a "not read" line with exit code 2.

## 0.2.0

First public release.

- Reads sentences instead of lines. Quoted examples, warnings and words that merely share a line are no longer reported as attacks.
- Hooks, permissions, sandbox settings, redirected API addresses, VS Code tasks that start when a folder is opened, dev containers, and commands inside skills.
- MCP servers of Codex (`config.toml`), Zed and Gemini too, settings with comments, secrets in arguments and addresses, containers with too much access, more package runners.
- `--home` scans your own agent settings, skills and plugins.
- `--pin` reports servers, hooks and instruction files that changed since you looked at them.
- Hidden text: tells tag characters, reversed text and split words apart from emoji, flags and scripts that need joiners. Base64 that decodes to an instruction. Escapes in JSON and UTF-16 files are read as an agent reads them.
- Files that could not be read are listed.

## 0.1.0

Private first version, not published.
