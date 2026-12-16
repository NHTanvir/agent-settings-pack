import type { Decision, Rule } from "./policy.ts";

/** Split a command line into words, honouring single and double quotes and backslash escapes. */
export function tokenize(command: string): string[] {
  const out: string[] = [];
  let cur = "";
  let quote = "";
  let any = false;
  for (let i = 0; i < command.length; i++) {
    const c = command.charAt(i);
    if (quote) {
      if (c === quote) quote = "";
      else if (c === "\\" && quote === '"' && i + 1 < command.length) cur += command.charAt(++i);
      else cur += c;
    } else if (c === '"' || c === "'") {
      quote = c;
      any = true;
    } else if (c === "\\" && i + 1 < command.length) cur += command.charAt(++i);
    else if (/\s/.test(c)) {
      if (cur || any) out.push(cur);
      cur = "";
      any = false;
    } else cur += c;
  }
  if (cur || any) out.push(cur);
  return out;
}

/** Split a command into the parts joined by &&, ||, ; and |, outside quotes. */
export function segments(command: string): string[] {
  const parts: string[] = [];
  let cur = "";
  let quote = "";
  for (let i = 0; i < command.length; i++) {
    const c = command.charAt(i);
    if (quote) {
      cur += c;
      if (c === quote) quote = "";
    } else if (c === '"' || c === "'") {
      quote = c;
      cur += c;
    } else if (c === "&" && command.charAt(i + 1) === "&") {
      parts.push(cur);
      cur = "";
      i++;
    } else if (c === "|" && command.charAt(i + 1) === "|") {
      parts.push(cur);
      cur = "";
      i++;
    } else if (c === ";" || c === "|" || c === "\n") {
      parts.push(cur);
      cur = "";
    } else cur += c;
  }
  parts.push(cur);
  return parts.map((p) => p.trim()).filter(Boolean);
}

const stripEnv = (words: string[]): string[] => {
  let i = 0;
  while (i < words.length && /^[A-Za-z_]\w*=/.test(words[i] as string)) i++;
  return words.slice(i);
};

export function matchesPrefix(prefix: string[], command: string): boolean {
  const words = stripEnv(tokenize(command));
  return prefix.length > 0 && prefix.every((p, i) => words[i] === p);
}

export interface Verdict {
  decision: Decision;
  rule?: Rule;
  segment?: string;
}

const ORDER: Decision[] = ["deny", "ask", "allow"];

/** Every part of a chained command is checked. Deny beats ask beats allow; an unmatched part needs asking. */
export function decide(rules: Rule[], command: string): Verdict {
  let result: Verdict = { decision: "allow" };
  const shell = rules.filter((r) => r.tool === "shell" && r.prefix);
  for (const segment of segments(command)) {
    const hit = ORDER.flatMap((d) =>
      shell.filter((r) => r.decision === d && matchesPrefix(r.prefix as string[], segment)),
    )[0];
    const verdict: Verdict = hit
      ? { decision: hit.decision, rule: hit, segment }
      : { decision: "ask", segment };
    if (result.segment === undefined) {
      result = verdict;
      continue;
    }
    if (
      ORDER.indexOf(verdict.decision) < ORDER.indexOf(result.decision) ||
      (result.decision === "allow" && verdict.decision !== "allow")
    )
      result = verdict;
  }
  return result;
}

/** Run a rule's own examples: every `match` must hit it, every `not_match` must not. Returns the failures. */
export function checkExamples(rule: Rule): string[] {
  if (rule.tool !== "shell" || !rule.prefix) return [];
  const bad: string[] = [];
  for (const m of rule.match) if (!matchesPrefix(rule.prefix, m)) bad.push(`${rule.id}: "${m}" should match`);
  for (const n of rule.not_match)
    if (matchesPrefix(rule.prefix, n)) bad.push(`${rule.id}: "${n}" should not match`);
  return bad;
}
