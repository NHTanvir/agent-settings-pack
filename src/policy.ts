export type Decision = "allow" | "ask" | "deny";
export type Profile = "strict" | "balanced" | "trusted";
export const PROFILES: Profile[] = ["strict", "balanced", "trusted"];

export interface Rule {
  id: string;
  tool: "shell" | "read" | "write";
  /** Command prefix tokens (shell) */
  prefix?: string[];
  /** Path glob (read/write), relative to the project, e.g. ".env*" */
  path?: string;
  decision: Decision;
  why: string;
  match: string[];
  not_match: string[];
  /** The smallest profile that includes this rule. Deny and ask rules are in every profile. */
  from: Profile;
}

const sh = (
  id: string,
  prefix: string,
  decision: Decision,
  from: Profile,
  why: string,
  match: string[],
  not_match: string[],
): Rule => ({ id, tool: "shell", prefix: prefix.split(" "), decision, why, match, not_match, from });
const secret = (id: string, path: string, why: string): Rule[] => [
  { id: `${id}-read`, tool: "read", path, decision: "deny", why, match: [], not_match: [], from: "strict" },
  { id: `${id}-write`, tool: "write", path, decision: "deny", why, match: [], not_match: [], from: "strict" },
];

/** Base rules; project test, lint and build commands are added by detect.ts. */
export const BASE: Rule[] = [
  ...secret("env", ".env*", "environment files hold secrets"),
  ...secret("pem", "**/*.pem", "private keys"),
  ...secret("key", "**/*.key", "private keys"),
  ...secret("ssh", "**/id_rsa*", "SSH private keys"),
  sh(
    "rm-root",
    "rm -rf /",
    "deny",
    "strict",
    "deletes the whole filesystem",
    ["rm -rf /"],
    ["rm -rf ./build"],
  ),
  sh("rm-home", "rm -rf ~", "deny", "strict", "deletes the home folder", ["rm -rf ~"], ["rm -rf ./tmp"]),
  sh("sudo", "sudo", "deny", "strict", "runs anything as root", ["sudo apt install x"], ["git status"]),
  sh(
    "git-push",
    "git push",
    "ask",
    "strict",
    "publishes commits to a remote",
    ["git push origin main"],
    ["git status"],
  ),
  sh(
    "git-reset-hard",
    "git reset --hard",
    "ask",
    "strict",
    "discards uncommitted work",
    ["git reset --hard HEAD~1"],
    ["git reset HEAD file"],
  ),
  sh("git-clean", "git clean", "ask", "strict", "deletes untracked files", ["git clean -fd"], ["git status"]),
  sh("git-rebase", "git rebase", "ask", "strict", "rewrites history", ["git rebase main"], ["git log"]),
  sh("rm", "rm", "ask", "strict", "deletes files", ["rm file.txt"], ["git rm --cached x"]),
  sh("npm-publish", "npm publish", "ask", "strict", "publishes a package", ["npm publish"], ["npm test"]),
  sh(
    "cargo-publish",
    "cargo publish",
    "ask",
    "strict",
    "publishes a crate",
    ["cargo publish"],
    ["cargo test"],
  ),
  sh(
    "twine",
    "twine upload",
    "ask",
    "strict",
    "publishes a package",
    ["twine upload dist/*"],
    ["twine check dist/*"],
  ),
  sh("curl", "curl", "ask", "strict", "network access", ["curl https://example.com"], ["git status"]),
  sh("wget", "wget", "ask", "strict", "network access", ["wget https://example.com"], ["git status"]),
  sh("ssh", "ssh", "ask", "strict", "remote shell", ["ssh host"], ["git status"]),
  sh(
    "scp",
    "scp",
    "ask",
    "strict",
    "copies files to or from a remote machine",
    ["scp a host:b"],
    ["git status"],
  ),
  sh(
    "docker",
    "docker",
    "ask",
    "strict",
    "controls containers with broad host access",
    ["docker run x"],
    ["git status"],
  ),
  sh("kubectl", "kubectl", "ask", "strict", "changes a cluster", ["kubectl apply -f x"], ["git status"]),
  sh(
    "python-c",
    "python -c",
    "ask",
    "strict",
    "arbitrary code execution",
    ["python -c print(1)"],
    ["python -m pytest"],
  ),
  sh(
    "python3-c",
    "python3 -c",
    "ask",
    "strict",
    "arbitrary code execution",
    ["python3 -c print(1)"],
    ["python3 -m pytest"],
  ),
  sh("node-e", "node -e", "ask", "strict", "arbitrary code execution", ["node -e 1"], ["node app.js"]),
  sh("chmod", "chmod", "ask", "strict", "changes permissions", ["chmod +x run.sh"], ["git status"]),
  sh(
    "git-status",
    "git status",
    "allow",
    "strict",
    "read-only repository state",
    ["git status", "git status -s"],
    ["git push"],
  ),
  sh("git-diff", "git diff", "allow", "strict", "read-only changes", ["git diff HEAD"], ["git push"]),
  sh("git-log", "git log", "allow", "strict", "read-only history", ["git log --oneline"], ["git push"]),
  sh("git-show", "git show", "allow", "strict", "read-only commit view", ["git show HEAD"], ["git push"]),
  sh("ls", "ls", "allow", "strict", "lists files", ["ls -la"], ["rm -rf x"]),
  sh("pwd", "pwd", "allow", "strict", "prints the folder", ["pwd"], ["rm x"]),
  sh("grep", "grep", "allow", "strict", "searches files", ["grep -rn x ."], ["rm x"]),
  sh("rg", "rg", "allow", "strict", "searches files", ["rg x"], ["rm x"]),
  sh("wc", "wc", "allow", "strict", "counts lines", ["wc -l f"], ["rm x"]),
  sh("git-add", "git add", "allow", "balanced", "stages changes locally", ["git add src/a.ts"], ["git push"]),
  sh(
    "git-commit",
    "git commit",
    "allow",
    "balanced",
    "records a local commit",
    ["git commit -m x"],
    ["git push"],
  ),
  sh(
    "git-switch",
    "git switch",
    "allow",
    "balanced",
    "changes branch locally",
    ["git switch main"],
    ["git push"],
  ),
  sh(
    "git-checkout",
    "git checkout",
    "allow",
    "balanced",
    "changes branch locally",
    ["git checkout main"],
    ["git push"],
  ),
  sh("git-stash", "git stash", "allow", "balanced", "saves work locally", ["git stash"], ["git push"]),
  sh("mkdir", "mkdir", "allow", "trusted", "creates folders", ["mkdir -p a/b"], ["rm -rf a"]),
  sh("touch", "touch", "allow", "trusted", "creates files", ["touch a"], ["rm a"]),
  sh("cp", "cp", "allow", "trusted", "copies files", ["cp a b"], ["rm a"]),
  sh("mv", "mv", "allow", "trusted", "moves files", ["mv a b"], ["rm a"]),
  sh(
    "npm-install",
    "npm install",
    "allow",
    "trusted",
    "installs dependencies from the lockfile or manifest",
    ["npm install"],
    ["npm publish"],
  ),
  sh(
    "pnpm-install",
    "pnpm install",
    "allow",
    "trusted",
    "installs dependencies",
    ["pnpm install"],
    ["pnpm publish"],
  ),
  sh("uv-sync", "uv sync", "allow", "trusted", "installs dependencies", ["uv sync"], ["uv publish"]),
];

export const rank = (p: Profile): number => PROFILES.indexOf(p);

export function rulesFor(profile: Profile, extra: Rule[] = []): Rule[] {
  return [...BASE, ...extra].filter((r) => rank(r.from) <= rank(profile));
}
