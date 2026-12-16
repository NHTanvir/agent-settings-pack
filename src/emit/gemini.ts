import type { Rule } from "../policy.ts";

export interface GeminiOut {
  allowed: string[];
  exclude: string[];
}

/**
 * Gemini CLI: allowed shell prefixes skip the confirmation prompt (`tools.allowed`), denied ones go to
 * `tools.exclude`. "ask" is Gemini's default, so it needs no entry. Path rules cannot be expressed here.
 */
export function emitGemini(rules: Rule[]): GeminiOut {
  const out: GeminiOut = { allowed: [], exclude: [] };
  for (const r of rules) {
    if (r.tool !== "shell" || !r.prefix) continue;
    const entry = `run_shell_command(${r.prefix.join(" ")})`;
    const list = r.decision === "allow" ? out.allowed : r.decision === "deny" ? out.exclude : null;
    if (list && !list.includes(entry)) list.push(entry);
  }
  return out;
}
