import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

export interface Finding {
  severity: "HIGH" | "MED" | "LOW";
  file: string;
  kind: string;
  entry: string;
  reason: string;
  fix: string;
}

const RISKY_BASH: [RegExp, Finding["severity"], string, string][] = [
  [
    /^Bash$|^Bash\(\*\)$|^Bash\(:?\*\)$/,
    "HIGH",
    "allows every shell command",
    'allow specific prefixes such as "Bash(npm test:*)"',
  ],
  [
    /^Bash\((?:python3?|py) -c\b/,
    "HIGH",
    "arbitrary code execution",
    'allow "Bash(python -m pytest:*)" instead',
  ],
  [
    /^Bash\((?:node|deno|bun) (?:-e|--eval)\b/,
    "HIGH",
    "arbitrary code execution",
    "allow a named script instead",
  ],
  [/^Bash\((?:bash|sh|zsh) -c\b/, "HIGH", "arbitrary code execution", "allow the specific commands instead"],
  [/^Bash\((?:eval|exec|source|\.)\b/, "HIGH", "runs arbitrary code", "remove it"],
  [/^Bash\(sudo\b/, "HIGH", "runs commands as root", "remove it"],
  [/^Bash\(sed\b/, "MED", "sed -i edits files in place", 'allow "Bash(sed -n:*)" (read-only) instead'],
  [
    /^Bash\(echo\b/,
    "MED",
    "echo with > or >> writes files",
    "use the Edit or Write tools, which are checked separately",
  ],
  [/^Bash\(find\b/, "MED", "find -exec and -delete run commands and delete files", "use rg or ls"],
  [/^Bash\(git push\b/, "MED", "publishes commits", "keep git push on ask"],
  [/^Bash\((?:curl|wget)\b/, "MED", "network access and downloads", "keep network commands on ask"],
  [/^Bash\((?:rm|rmdir|mv)\b/, "MED", "deletes or moves files", "keep it on ask"],
  [
    /^Bash\((?:npm|pnpm|yarn|cargo|twine) (?:publish|upload)\b/,
    "HIGH",
    "publishes a package",
    "keep publishing on ask",
  ],
  [/^Bash\((?:ssh|scp|nc|ncat)\b/, "MED", "remote access", "keep it on ask"],
  [/^Bash\(chmod\b/, "LOW", "changes permissions", "keep it on ask"],
  [/^Bash\(docker\b/, "MED", "containers with broad host access", "keep it on ask"],
];

export function auditEntry(file: string, kind: string, entry: string): Finding[] {
  const out: Finding[] = [];
  for (const [re, severity, reason, fix] of RISKY_BASH)
    if (re.test(entry)) out.push({ severity, file, kind, entry, reason, fix });
  if (
    /^Bash\(.*:\*\)$/.test(entry) &&
    /^Bash\([^ :]+:\*\)$/.test(entry) &&
    !out.length &&
    !/^Bash\((?:git|ls|pwd|grep|rg|wc|npm|pnpm|yarn|cargo|go|make|pytest|uv|ruff|mypy|tsc|node|python3?|head|tail|cat|date|which|echo)\b/.test(
      entry,
    )
  ) {
    out.push({
      severity: "LOW",
      file,
      kind,
      entry,
      reason: "broad wildcard on a command this tool does not recognise",
      fix: "narrow it to the subcommands you need",
    });
  }
  return out;
}

const read = (file: string): string | null => (existsSync(file) ? readFileSync(file, "utf8") : null);

export function auditClaude(file: string, source: string): Finding[] {
  const data = JSON.parse(source) as {
    permissions?: { allow?: string[]; deny?: string[]; defaultMode?: string };
    skipDangerousModePermissionPrompt?: boolean;
  };
  const out: Finding[] = [];
  for (const entry of data.permissions?.allow ?? []) out.push(...auditEntry(file, "allow", `${entry}`));
  if (data.permissions?.defaultMode === "bypassPermissions")
    out.push({
      severity: "HIGH",
      file,
      kind: "mode",
      entry: "defaultMode: bypassPermissions",
      reason: "skips every permission prompt",
      fix: 'use "default" or "acceptEdits"',
    });
  if (data.skipDangerousModePermissionPrompt)
    out.push({
      severity: "HIGH",
      file,
      kind: "mode",
      entry: "skipDangerousModePermissionPrompt",
      reason: "hides the warning shown before bypass mode",
      fix: "remove it",
    });
  const deny = data.permissions?.deny ?? [];
  if (!deny.some((d) => /\.env|secret|\.pem|id_rsa/i.test(d)))
    out.push({
      severity: "MED",
      file,
      kind: "missing-deny",
      entry: "permissions.deny",
      reason: "no rule keeps the agent from reading .env files or keys",
      fix: 'add "Read(./.env*)" to permissions.deny (agent-settings-pack apply adds it)',
    });
  return out;
}

export function auditCodex(file: string, source: string): Finding[] {
  const out: Finding[] = [];
  const sandbox = /^sandbox_mode\s*=\s*"([^"]+)"/m.exec(source)?.[1];
  const approval = /^approval_policy\s*=\s*"([^"]+)"/m.exec(source)?.[1];
  if (sandbox === "danger-full-access")
    out.push({
      severity: "HIGH",
      file,
      kind: "mode",
      entry: 'sandbox_mode = "danger-full-access"',
      reason: "no sandbox: commands can touch the whole machine",
      fix: 'use "workspace-write"',
    });
  if (approval === "never")
    out.push({
      severity: sandbox === "danger-full-access" ? "HIGH" : "MED",
      file,
      kind: "mode",
      entry: 'approval_policy = "never"',
      reason: "commands run without ever asking",
      fix: 'use "on-request"',
    });
  if (/^\s*network_access\s*=\s*true/m.test(source))
    out.push({
      severity: "MED",
      file,
      kind: "mode",
      entry: "network_access = true",
      reason: "sandboxed commands may reach the network",
      fix: "enable only when needed",
    });
  return out;
}

export function auditGemini(file: string, source: string): Finding[] {
  const data = JSON.parse(source) as {
    tools?: { allowed?: string[]; core?: string[] };
    general?: { defaultApprovalMode?: string };
    security?: { disableYoloMode?: boolean };
    approvalMode?: string;
  };
  const out: Finding[] = [];
  const mode = data.approvalMode ?? data.general?.defaultApprovalMode;
  if (mode === "yolo")
    out.push({
      severity: "HIGH",
      file,
      kind: "mode",
      entry: `approvalMode: ${mode}`,
      reason: "runs every tool without confirmation",
      fix: 'use "default"',
    });
  for (const t of [...(data.tools?.allowed ?? []), ...(data.tools?.core ?? [])]) {
    if (t === "run_shell_command" || t === "ShellTool")
      out.push({
        severity: "HIGH",
        file,
        kind: "allow",
        entry: t,
        reason: "allows every shell command",
        fix: 'allow specific prefixes such as "run_shell_command(npm test)"',
      });
    const m = /^run_shell_command\((.+)\)$/.exec(t) ?? /^ShellTool\((.+)\)$/.exec(t);
    if (m) out.push(...auditEntry(file, "allow", `Bash(${m[1]}:*)`).map((f) => ({ ...f, entry: t })));
  }
  if (data.security?.disableYoloMode !== true)
    out.push({
      severity: "LOW",
      file,
      kind: "missing-setting",
      entry: "security.disableYoloMode",
      reason: "YOLO mode can be switched on",
      fix: "set it to true",
    });
  return out;
}

export function auditFiles(
  root: string,
  home = homedir(),
): { findings: Finding[]; errors: string[]; scanned: string[] } {
  const targets: [string, string, (f: string, s: string) => Finding[]][] = [
    [join(root, ".claude/settings.json"), ".claude/settings.json", auditClaude],
    [join(root, ".claude/settings.local.json"), ".claude/settings.local.json", auditClaude],
    [join(home, ".claude/settings.json"), "~/.claude/settings.json", auditClaude],
    [join(root, ".codex/config.toml"), ".codex/config.toml", auditCodex],
    [join(process.env.CODEX_HOME ?? join(home, ".codex"), "config.toml"), "~/.codex/config.toml", auditCodex],
    [join(root, ".gemini/settings.json"), ".gemini/settings.json", auditGemini],
    [join(home, ".gemini/settings.json"), "~/.gemini/settings.json", auditGemini],
  ];
  const findings: Finding[] = [];
  const errors: string[] = [];
  const scanned: string[] = [];
  const seen = new Set<string>();
  for (const [path, label, fn] of targets) {
    const src = read(path);
    if (src === null || seen.has(path)) continue;
    seen.add(path);
    scanned.push(label);
    try {
      findings.push(...fn(label, src));
    } catch (error) {
      errors.push(`${label}: ${(error as Error).message}`);
    }
  }
  const order = { HIGH: 0, MED: 1, LOW: 2 };
  return {
    findings: findings.sort((a, b) => order[a.severity] - order[b.severity] || a.file.localeCompare(b.file)),
    errors,
    scanned,
  };
}

export const formatFinding = (f: Finding): string =>
  `${f.severity} ${f.file} ${f.kind} "${f.entry}": ${f.reason} → ${f.fix}`;
