import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { Rule } from "./policy.ts";

const rule = (id: string, prefix: string[], why: string): Rule => ({
  id,
  tool: "shell",
  prefix,
  decision: "allow",
  why,
  match: [prefix.join(" ")],
  not_match: [],
  from: "balanced",
});
const read = (file: string): string | null => (existsSync(file) ? readFileSync(file, "utf8") : null);

/** Test, lint and build commands from the project's own manifests. */
export function detect(root: string): Rule[] {
  const out: Rule[] = [];
  const pkg = read(join(root, "package.json"));
  if (pkg) {
    try {
      const scripts = Object.keys((JSON.parse(pkg) as { scripts?: Record<string, string> }).scripts ?? {});
      const runner = existsSync(join(root, "pnpm-lock.yaml"))
        ? "pnpm"
        : existsSync(join(root, "yarn.lock"))
          ? "yarn"
          : "npm";
      for (const s of scripts.filter((n) =>
        /^(test|lint|build|typecheck|check|format|fmt|docs)(:|$)/.test(n),
      )) {
        out.push(
          rule(
            `${runner}-run-${s}`,
            runner === "npm" || runner === "pnpm" ? [runner, "run", s] : [runner, s],
            `runs the project's "${s}" script`,
          ),
        );
        if (s === "test") out.push(rule(`${runner}-test`, [runner, "test"], "runs the project's tests"));
      }
    } catch {
      // not valid JSON: nothing detected
    }
  }
  const py = read(join(root, "pyproject.toml"));
  if (py) {
    out.push(
      rule("pytest", ["python", "-m", "pytest"], "runs the project's tests"),
      rule("uv-run-pytest", ["uv", "run", "pytest"], "runs the project's tests"),
    );
    if (/\[tool\.ruff/.test(py))
      out.push(
        rule("ruff-check", ["ruff", "check"], "lints the project"),
        rule("uv-run-ruff", ["uv", "run", "ruff"], "lints the project"),
      );
    if (/\[tool\.mypy/.test(py))
      out.push(
        rule("mypy", ["mypy"], "type-checks the project"),
        rule("uv-run-mypy", ["uv", "run", "mypy"], "type-checks the project"),
      );
  }
  if (existsSync(join(root, "Cargo.toml")))
    for (const c of ["test", "check", "build", "clippy", "fmt"])
      out.push(rule(`cargo-${c}`, ["cargo", c], `cargo ${c}`));
  if (existsSync(join(root, "go.mod")))
    for (const c of ["test", "build", "vet"]) out.push(rule(`go-${c}`, ["go", c], `go ${c}`));
  const mk = read(join(root, "Makefile"));
  if (mk)
    for (const t of ["test", "lint", "build", "check"])
      if (new RegExp(`^${t}\\s*:`, "m").test(mk))
        out.push(rule(`make-${t}`, ["make", t], `make ${t} (target exists in the Makefile)`));
  return out;
}
