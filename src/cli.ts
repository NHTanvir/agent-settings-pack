import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { auditFiles, formatFinding } from "./audit.ts";
import { detect } from "./detect.ts";
import { diff } from "./diff.ts";
import { emitClaude } from "./emit/claude.ts";
import { CODEX_MODES, emitCodex, upsertToml } from "./emit/codex.ts";
import { emitGemini } from "./emit/gemini.ts";
import { decide as decideCmd } from "./match.ts";
import { applyClaude, applyGemini, LOCK, type Lock, readLock, removeClaude, removeGemini } from "./merge.ts";
import { PROFILES, type Profile, rulesFor } from "./policy.ts";

export interface Io {
  out(text: string): void;
  err(text: string): void;
  cwd: string;
  home?: string;
}

export const COMMANDS: [string, string][] = [
  ["audit [--json]", "Scan Claude, Codex and Gemini settings and explain risky entries"],
  [
    "apply --profile <strict|balanced|trusted> --agent <claude|codex|gemini|all> [--user] [--dry-run]",
    "Merge a policy into settings (diff, backup, lock file)",
  ],
  ["upgrade --profile P --agent A", "Replace the managed entries with the current policy"],
  ["remove --agent <claude|codex|gemini|all> [--user]", "Remove only what apply added"],
  ["explain <command...> [--profile P]", "Which rule decides a command, and why"],
];

const OPTIONS = {
  profile: { type: "string" },
  agent: { type: "string" },
  user: { type: "boolean" },
  "dry-run": { type: "boolean" },
  json: { type: "boolean" },
  help: { type: "boolean", short: "h" },
} as const;

class UsageError extends Error {}

export const help = (): string =>
  [
    "Usage: agent-settings-pack <command>",
    "",
    ...COMMANDS.map(([u, d]) => `  ${u.padEnd(96)} ${d}`),
    "",
    "Exit codes (audit): 0 clean, 1 high findings, 2 parse error. Others: 0 ok, 2 usage",
  ].join("\n");

export async function main(argv: string[], io: Io): Promise<number> {
  try {
    return run(argv, io);
  } catch (error) {
    io.err(`error: ${(error as Error).message}`);
    return 2;
  }
}

const agentsOf = (a: string | undefined): ("claude" | "codex" | "gemini")[] => {
  if (a === "all") return ["claude", "codex", "gemini"];
  if (a === "claude" || a === "codex" || a === "gemini") return [a];
  throw new UsageError("--agent must be claude, codex, gemini or all");
};

function files(
  agent: "claude" | "codex" | "gemini",
  root: string,
  home: string,
  user: boolean,
): { settings: string; label: string; rules?: string } {
  if (agent === "claude")
    return user
      ? { settings: join(home, ".claude/settings.json"), label: "~/.claude/settings.json" }
      : { settings: join(root, ".claude/settings.json"), label: ".claude/settings.json" };
  if (agent === "gemini")
    return user
      ? { settings: join(home, ".gemini/settings.json"), label: "~/.gemini/settings.json" }
      : { settings: join(root, ".gemini/settings.json"), label: ".gemini/settings.json" };
  const base = user ? (process.env.CODEX_HOME ?? join(home, ".codex")) : join(root, ".codex");
  return {
    settings: join(base, "config.toml"),
    label: user ? "~/.codex/config.toml" : ".codex/config.toml",
    rules: join(base, "rules", "agent-settings-pack.rules"),
  };
}

const readOr = (f: string): string | null => (existsSync(f) ? readFileSync(f, "utf8") : null);
const write = (f: string, c: string, backup: boolean): void => {
  mkdirSync(dirname(f), { recursive: true });
  if (backup && existsSync(f)) copyFileSync(f, `${f}.bak`);
  writeFileSync(f, c);
};

function run(rawArgv: string[], io: Io): number {
  // everything after `explain` is the command to judge, including its own flags
  const at = rawArgv.indexOf("explain");
  const argv =
    at === -1
      ? rawArgv
      : [...rawArgv.slice(0, at + 1), "--", ...rawArgv.slice(at + 1).filter((a) => a !== "--")];
  const { values, positionals } = parseArgs({
    args: argv,
    options: OPTIONS,
    allowPositionals: true,
    strict: true,
  });
  const [command, ...rest] = positionals;
  if (values.help || !command) {
    io.out(help());
    return command || values.help ? 0 : 2;
  }
  const root = resolve(io.cwd);
  const home = io.home ?? homedir();
  const profile = (values.profile ?? "balanced") as Profile;
  if (!PROFILES.includes(profile)) throw new UsageError(`--profile must be one of: ${PROFILES.join(", ")}`);

  if (command === "audit") {
    const { findings, errors, scanned } = auditFiles(root, home);
    if (values.json) io.out(JSON.stringify({ scanned, findings, errors }, null, 2));
    else {
      for (const f of findings) io.out(formatFinding(f));
      for (const e of errors) io.err(`parse error: ${e}`);
      io.out(
        `${findings.length} finding(s) in ${scanned.length} file(s): ${scanned.join(", ") || "no settings files found"}`,
      );
    }
    return errors.length ? 2 : findings.some((f) => f.severity === "HIGH") ? 1 : 0;
  }

  if (command === "explain") {
    const cmd = rest.join(" ");
    if (!cmd) throw new UsageError("usage: agent-settings-pack explain <command...>");
    const v = decideCmd(rulesFor(profile, detect(root)), cmd);
    io.out(
      v.rule
        ? `${v.decision}  "${v.segment}"  rule ${v.rule.id}: ${v.rule.why}`
        : `${v.decision}  ${v.segment ? `"${v.segment}"  no rule matches, so it asks` : "(empty command)"}`,
    );
    return 0;
  }

  if (command !== "apply" && command !== "upgrade" && command !== "remove")
    throw new UsageError(`unknown command "${command}". Run agent-settings-pack --help`);
  const lock: Lock = readLock(root);
  const rules = command === "remove" ? [] : rulesFor(profile, detect(root));
  let changed = 0;
  for (const agent of agentsOf(values.agent)) {
    const f = files(agent, root, home, values.user ?? false);
    const key = f.settings;
    const before = readOr(f.settings);
    const pieces: { file: string; before: string | null; after: string }[] = [];
    if (agent === "claude") {
      const prior = lock.claude?.[key];
      if (command === "remove") {
        if (!prior) {
          io.out(`${f.label}: nothing managed to remove`);
          continue;
        }
        pieces.push({ file: f.settings, before, after: removeClaude(before, f.label, prior) });
        delete lock.claude?.[key];
      } else {
        const r = applyClaude(before, f.label, emitClaude(rules), prior);
        pieces.push({ file: f.settings, before, after: r.after });
        lock.claude = { ...lock.claude, [key]: r.managed };
      }
    } else if (agent === "gemini") {
      const prior = lock.gemini?.[key];
      if (command === "remove") {
        if (!prior) {
          io.out(`${f.label}: nothing managed to remove`);
          continue;
        }
        pieces.push({ file: f.settings, before, after: removeGemini(before, f.label, prior) });
        delete lock.gemini?.[key];
      } else {
        const r = applyGemini(before, f.label, emitGemini(rules), prior);
        pieces.push({ file: f.settings, before, after: r.after });
        lock.gemini = { ...lock.gemini, [key]: r.managed };
      }
    } else {
      const prior = lock.codex?.[key];
      const rulesFile = f.rules as string;
      if (command === "remove") {
        if (!prior) {
          io.out(`${f.label}: nothing managed to remove`);
          continue;
        }
        if (existsSync(rulesFile) && !values["dry-run"]) rmSync(rulesFile);
        let toml = before ?? "";
        for (const [k, v] of Object.entries(prior.previous))
          toml =
            v === null ? toml.replace(new RegExp(`^${k}\\s*=.*\\n?`, "m"), "") : upsertToml(toml, { [k]: v });
        pieces.push({ file: f.settings, before, after: toml });
        delete lock.codex?.[key];
      } else {
        const modes = CODEX_MODES[profile];
        const previous =
          prior?.previous ??
          Object.fromEntries(
            Object.keys(modes).map((k) => [
              k,
              new RegExp(`^${k}\\s*=\\s*"([^"]*)"`, "m").exec(before ?? "")?.[1] ?? null,
            ]),
          );
        pieces.push({ file: rulesFile, before: readOr(rulesFile), after: emitCodex(rules) });
        pieces.push({ file: f.settings, before, after: upsertToml(before ?? "", modes) });
        lock.codex = { ...lock.codex, [key]: { rules: rulesFile, previous } };
      }
    }
    for (const p of pieces) {
      if (p.before === p.after) {
        io.out(`${p.file}: unchanged`);
        continue;
      }
      changed += 1;
      io.out(diff(p.before, p.after, p.file));
      if (!values["dry-run"]) write(p.file, p.after, true);
    }
  }
  if (!values["dry-run"]) {
    const lockFile = join(root, LOCK);
    const empty = !Object.values(lock).some((v) => v && Object.keys(v).length);
    if (empty) rmSync(lockFile, { force: true });
    else writeFileSync(lockFile, `${JSON.stringify(lock, null, 2)}\n`);
  }
  io.out(
    values["dry-run"]
      ? `\nDry run: ${changed} file(s) would change.`
      : changed
        ? `\n${changed} file(s) written (existing files are backed up to .bak).`
        : "\nNothing to change.",
  );
  return 0;
}
