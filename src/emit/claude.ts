import type { Rule } from "../policy.ts";

export interface ClaudeOut {
  allow: string[];
  ask: string[];
  deny: string[];
}

const pathGlob = (p: string): string => (p.startsWith("**/") ? p : `./${p}`);

/** Claude Code permission strings: Bash(npm test:*), Read(./.env*), Edit(./.env*). */
export function emitClaude(rules: Rule[]): ClaudeOut {
  const out: ClaudeOut = { allow: [], ask: [], deny: [] };
  for (const r of rules) {
    const entries =
      r.tool === "shell"
        ? [`Bash(${(r.prefix as string[]).join(" ")}:*)`]
        : r.tool === "read"
          ? [`Read(${pathGlob(r.path as string)})`]
          : [`Edit(${pathGlob(r.path as string)})`, `Write(${pathGlob(r.path as string)})`];
    for (const e of entries) if (!out[r.decision].includes(e)) out[r.decision].push(e);
  }
  return out;
}
