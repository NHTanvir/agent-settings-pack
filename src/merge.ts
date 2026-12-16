import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { ClaudeOut } from "./emit/claude.ts";
import type { GeminiOut } from "./emit/gemini.ts";

export const LOCK = ".agent-settings-pack.lock.json";

export interface Lock {
  claude?: Record<string, { allow: string[]; ask: string[]; deny: string[] }>;
  gemini?: Record<string, { allowed: string[]; exclude: string[] }>;
  codex?: Record<string, { rules: string; previous: Record<string, string | null> }>;
}

export function readLock(root: string): Lock {
  const file = join(root, LOCK);
  if (!existsSync(file)) return {};
  try {
    return JSON.parse(readFileSync(file, "utf8")) as Lock;
  } catch {
    throw new Error(`${LOCK} is not valid JSON; fix or delete it`);
  }
}

type Json = Record<string, unknown>;

export function parseSettings(source: string | null, label: string): Json {
  if (source === null || source.trim() === "") return {};
  try {
    const data = JSON.parse(source) as Json;
    if (typeof data !== "object" || data === null || Array.isArray(data))
      throw new Error("must be a JSON object");
    return data;
  } catch (error) {
    throw new Error(`${label} is not plain JSON (${(error as Error).message}); not touching it`);
  }
}

const indentOf = (s: string | null): string | number =>
  s && /^\t/m.test(s) ? "\t" : (/^( +)\S/m.exec(s ?? "")?.[1]?.length ?? 2);

/** Add entries to a list inside nested keys. Returns the entries that were new (the ones we now manage). */
function addTo(data: Json, path: string[], entries: string[]): string[] {
  let node = data;
  for (const key of path.slice(0, -1)) {
    if (typeof node[key] !== "object" || node[key] === null || Array.isArray(node[key])) node[key] = {};
    node = node[key] as Json;
  }
  const last = path[path.length - 1] as string;
  const list = Array.isArray(node[last]) ? (node[last] as string[]) : [];
  const added = entries.filter((e) => !list.includes(e));
  node[last] = [...list, ...added];
  return added;
}

function removeFrom(data: Json, path: string[], entries: string[]): void {
  let node: Json | undefined = data;
  for (const key of path.slice(0, -1))
    node = typeof node?.[key] === "object" ? (node?.[key] as Json) : undefined;
  const last = path[path.length - 1] as string;
  if (node && Array.isArray(node[last])) {
    const kept = (node[last] as string[]).filter((e) => !entries.includes(e));
    if (kept.length) node[last] = kept;
    else delete node[last];
  }
  if (path.length > 1 && node && Object.keys(node).length === 0) {
    let parent: Json = data;
    for (const key of path.slice(0, -2)) parent = parent[key] as Json;
    delete parent[path[path.length - 2] as string];
  }
}

export function applyClaude(
  before: string | null,
  label: string,
  out: ClaudeOut,
  managed?: { allow: string[]; ask: string[]; deny: string[] },
): { after: string; managed: { allow: string[]; ask: string[]; deny: string[] } } {
  const data = parseSettings(before, label);
  if (managed)
    for (const k of ["allow", "ask", "deny"] as const) removeFrom(data, ["permissions", k], managed[k]);
  const next = {
    allow: addTo(data, ["permissions", "allow"], out.allow),
    ask: addTo(data, ["permissions", "ask"], out.ask),
    deny: addTo(data, ["permissions", "deny"], out.deny),
  };
  for (const k of ["allow", "ask", "deny"] as const)
    if ((data.permissions as Json)[k] && ((data.permissions as Json)[k] as string[]).length === 0)
      delete (data.permissions as Json)[k];
  return { after: `${JSON.stringify(data, null, indentOf(before))}\n`, managed: next };
}

export function removeClaude(
  before: string | null,
  label: string,
  managed: { allow: string[]; ask: string[]; deny: string[] },
): string {
  const data = parseSettings(before, label);
  for (const k of ["allow", "ask", "deny"] as const) removeFrom(data, ["permissions", k], managed[k]);
  return `${JSON.stringify(data, null, indentOf(before))}\n`;
}

export function applyGemini(
  before: string | null,
  label: string,
  out: GeminiOut,
  managed?: { allowed: string[]; exclude: string[] },
): { after: string; managed: { allowed: string[]; exclude: string[] } } {
  const data = parseSettings(before, label);
  if (managed) {
    removeFrom(data, ["tools", "allowed"], managed.allowed);
    removeFrom(data, ["tools", "exclude"], managed.exclude);
  }
  const next = {
    allowed: addTo(data, ["tools", "allowed"], out.allowed),
    exclude: addTo(data, ["tools", "exclude"], out.exclude),
  };
  return { after: `${JSON.stringify(data, null, indentOf(before))}\n`, managed: next };
}

export function removeGemini(
  before: string | null,
  label: string,
  managed: { allowed: string[]; exclude: string[] },
): string {
  const data = parseSettings(before, label);
  removeFrom(data, ["tools", "allowed"], managed.allowed);
  removeFrom(data, ["tools", "exclude"], managed.exclude);
  return `${JSON.stringify(data, null, indentOf(before))}\n`;
}
