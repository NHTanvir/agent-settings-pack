# agent-settings-pack: safe Claude Code, Codex and Gemini CLI permission settings, with an audit command

```
agent-settings-pack audit                                   # explain risky entries in your current settings
agent-settings-pack apply --profile balanced --agent all    # diff, backup, lock file
agent-settings-pack explain git push origin main            # which rule decides, and why
```

One policy, three agents. Profiles `strict` ⊂ `balanced` ⊂ `trusted`. Pushes, publishing, network, `python -c` / `node -e` and destructive commands always **ask**; `.env*`, `*.pem`, `*.key` and SSH keys are always **deny**. Every rule has a `why` and `match`/`not_match` examples (`docs/rules.md`). Test, lint and build commands are detected from `package.json`, `pyproject.toml`, `Cargo.toml`, `go.mod` and the Makefile.

| Agent | Written |
|---|---|
| Claude Code | `permissions.allow/ask/deny` in `.claude/settings.json` (`--user` for `~/.claude`) |
| Codex CLI | `.codex/rules/agent-settings-pack.rules` (`prefix_rule` with `match`/`not_match`) and `approval_policy` / `sandbox_mode` in `config.toml` |
| Gemini CLI | `tools.allowed` (skip confirmation) and `tools.exclude` (deny) in `.gemini/settings.json` |

`apply` merges: your own entries are never touched, only entries recorded in `.agent-settings-pack.lock.json` are replaced by `upgrade` or removed by `remove`. A diff is always printed, and existing files are backed up to `.bak`. `--dry-run` writes nothing. CLAUDE.md, AGENTS.md and GEMINI.md are never edited.

`audit` flags: allow-everything entries, interpreter `-c`/`-e`, `sed`, `echo`, `find`, `git push`, network and publish commands, bypass and YOLO modes, `danger-full-access`, `approval_policy = "never"`, and a missing secrets deny. Exit 1 on HIGH findings, 2 on a settings file it cannot parse.

## Limits

- Gemini has no confirmation-required list, so `ask` rules produce no entry there (asking is its default), and path denies cannot be expressed. `tools.allowed` was not confirmed against current Gemini docs.
- The Codex rules location (`.codex/rules/` or `$CODEX_HOME/rules/`) and `approval_policy` values should be confirmed against your Codex version.
- Static settings only: nothing here enforces anything at runtime.

MIT licensed.
