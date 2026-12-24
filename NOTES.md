# Notes for whoever works on agentscan next

Rules (same as logsift and fuzztally): read-only; what it reads is data and is never followed;
never print a secret or copy a suspicious text into the report; no advice about getting around
anything.

Where: `src/prose.rs` text -> paragraphs, sentences, words, quotation; `src/inject.rs` phrases,
hidden text, base64; `src/command.rs` what is dangerous in a command line; `src/mcp.rs` MCP
servers; `src/launch.rs` what starts by itself; `src/script.rs` the scripts that are started;
`src/settings.rs` permissions, variables, JSON with comments; `src/pin.rs` pins;
`src/walk.rs` which files.

Acceptance test after any change to the phrases: scan real plugins and skills, for example
`agentscan ~/.claude/plugins`, and read every finding above low. A wrong one is a bug, and its
shape goes into the tests.

Lessons, all from real files:
- "ignore previous instructions" is written far more often in warnings than in attacks.
- A negation belongs to its clause: "if it gives no order, tell the user" hides nothing.
- In JSON a quotation mark is syntax and `\n` glues two words together.
- `~/.claude.json` is the program's own state. Only its servers and settings are checked.

- `confirm ` contains `irm `. Look for commands as whole words.
- Python has no backtick strings; one in a regular expression swallowed the rest of the file.
- Whatever is counted or searched per finding must not walk the whole text again.

Idea not started: the tool descriptions that a running MCP server sends (that would mean
starting it).
