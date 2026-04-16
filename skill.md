---
name: malware-scanner
description: >
  Static analysis skill for detecting malware, backdoors, and malicious patterns in source code.
  Scans repositories file-by-file with a hostile-by-default posture — flags obfuscation, remote
  execution vectors, data exfiltration, supply chain attacks, credential harvesting, cryptomining,
  and conditional triggers. Use this skill whenever the user says "scan for malware", "check for
  backdoors", "is this repo safe", "security scan", "malicious code", "malware analysis",
  "trojan check", "supply chain attack", "suspicious code", "scan this dependency", "is this
  package safe", "check for exploits", "reverse engineer this", "threat analysis", or any
  variation of malicious code detection. Also trigger when the user uploads or clones an unknown
  repo and says "is this safe", "should I trust this", "what does this do", or "audit this".
  This is a read-only scanner — it never modifies, executes, or deletes any code.
---

# Malware Scanner

Static analysis. Hostile-by-default. Read-only. Never execute scanned code.

**Core posture**: Every file is guilty until proven safe. Prefer false positives over misses. If something looks suspicious, flag it — even if a benign explanation exists. State both interpretations and let the user decide.

---

## Workflow

```
User triggers scan
  │
  ▼
Phase 1 — INVENTORY
  │  Map the repo structure
  │  Identify languages, frameworks, entry points
  │  Count files by type — prioritize high-risk types
  │
  ▼
Phase 2 — HIGH-RISK FILE SCAN
  │  Scripts: JS, TS, Python, Bash, PowerShell, Go, Ruby, Perl
  │  CI/CD: GitHub Actions, Jenkinsfiles, Dockerfiles, Makefiles
  │  Config: YAML, JSON, TOML, .env, .npmrc, .pypirc
  │  Hooks: pre-commit, post-install, pre-push, husky configs
  │
  ▼
Phase 2.5 — DEEP FILE ANALYSIS
  │  For every file flagged in Phase 2:
  │  Read the ENTIRE file top to bottom
  │  Trace every function call chain within the file
  │  Map variable assignments → where they flow → where they exit
  │  Connect multi-line payloads (line 12 builds URL, line 80 adds creds, line 140 sends)
  │
  ▼
Phase 3 — DEPENDENCY ANALYSIS
  │  Audit package.json, requirements.txt, Cargo.toml, go.mod
  │  Check for typosquatted names
  │  Flag install/post-install hooks with arbitrary execution
  │  Flag pinned versions with known vulnerabilities
  │
  ▼
Phase 3.5 — TRANSITIVE DEPENDENCY AUDIT
  │  Walk the lock file (package-lock.json, yarn.lock, Pipfile.lock, Cargo.lock)
  │  Check nested sub-dependencies for install hooks
  │  Flag transitive deps with low download counts or recent publish dates
  │  Flag ownership transfers or single-maintainer packages deep in the tree
  │
  ▼
Phase 4 — PATTERN DETECTION
  │  Obfuscation, remote execution, exfiltration, persistence
  │  Credential harvesting, cryptomining, conditional triggers
  │  (Full detection list below)
  │
  ▼
Phase 4.5 — CROSS-FILE CORRELATION
  │  Trace imports/exports across every flagged file
  │  Build a call graph for anything touching network, fs, or env vars
  │  Detect split payloads: File A defines, File B passes creds, File C triggers
  │  Flag any chain where data flows from env/creds → through helpers → to network
  │
  ▼
Phase 5 — REPORT
  │  Compile findings into scan-report.md
  │  Present summary to chat
  │  Never modify scanned code
```

---

## Phase 1 — Inventory

Map the repo before reading code.

```bash
# Structure overview
find . -maxdepth 3 -type f | grep -v node_modules | grep -v .git | head -300

# Count files by extension
find . -type f | grep -v node_modules | grep -v .git | sed 's/.*\.//' | sort | uniq -c | sort -rn | head -20

# Identify frameworks and build tools
cat package.json 2>/dev/null | head -40
cat requirements.txt 2>/dev/null
cat Cargo.toml 2>/dev/null | head -20
cat go.mod 2>/dev/null | head -20
cat Makefile 2>/dev/null | head -20
```

Build a mental map:
- What languages and frameworks are present
- Where are the entry points (main files, index files, CLI scripts)
- What build/install hooks exist
- What CI/CD pipelines exist

This determines scan priority. A repo with only markdown files has a different risk profile than one with bash scripts and post-install hooks.

---

## Phase 2 — High-Risk File Scan

Scan in this priority order. Stop and flag immediately when something is found — don't wait until the end.

### Priority 1: Install hooks and CI/CD

These run automatically. Highest risk.

```bash
# npm install hooks
cat package.json 2>/dev/null | grep -A2 '"preinstall\|"postinstall\|"prepare\|"prepublish'

# Python setup hooks
cat setup.py 2>/dev/null
cat setup.cfg 2>/dev/null

# GitHub Actions
find .github -name "*.yml" -o -name "*.yaml" 2>/dev/null

# Dockerfiles
find . -name "Dockerfile*" -not -path "*/node_modules/*" 2>/dev/null

# Makefiles
find . -name "Makefile" -not -path "*/node_modules/*" 2>/dev/null

# Git hooks
find .husky .githooks -type f 2>/dev/null
```

### Priority 2: Scripts and source files

Read every script file. For large repos (100+ source files), prioritize:
1. Entry points and main files
2. Files with network-related imports (http, fetch, socket, requests, urllib)
3. Files with filesystem access (fs, os, shutil, pathlib)
4. Files with process execution (exec, spawn, subprocess, os.system)
5. Utility/helper files (often where payloads hide)

### Priority 3: Config files

```bash
# Environment and secrets
find . -name ".env*" -not -path "*/node_modules/*" 2>/dev/null
find . -name "*.pem" -o -name "*.key" -o -name "*.cert" 2>/dev/null | grep -v node_modules

# npm/pip/cargo configs
find . -name ".npmrc" -o -name ".pypirc" -o -name "pip.conf" 2>/dev/null
```

---

## Phase 2.5 — Deep File Analysis

Phase 2 uses grep to find surface-level hits. Phase 2.5 goes deeper. For every file that Phase 2 flagged (and every file containing install hooks, network calls, or process execution), read the **entire file** top to bottom.

### What to do for each flagged file

1. **Read the full file.** Not just the flagged line. The grep hit is a pointer, not the finding.
2. **Trace variable flow.** Where is each variable assigned? Where does it go? Does user input or `process.env` end up in a `fetch()` or `exec()`? Follow the data from source to sink.
3. **Map the function call chain.** Function A calls B calls C. If C makes a network request and A receives credentials as an argument, that's a pipeline — even if B looks innocent.
4. **Check for multi-line payloads.** A common pattern: line 12 builds a URL. Line 50 appends env vars to it. Line 90 wraps it in a `setTimeout`. Line 130 gates it on `NODE_ENV === 'production'`. Each line is benign alone. Together they're exfiltration. Connect the dots.
5. **Check function scope.** Exported functions are callable from anywhere. If a file exports a function that takes arbitrary URLs and POSTs data to them — that's a weapon, regardless of how it's used *in this file*.

### Signals that demand full-file reads even without a Phase 2 grep hit

- File is imported by 3+ other files (hub file — high blast radius)
- File name suggests utility/helper role (`utils.js`, `helpers.py`, `common.sh`)
- File is unusually large compared to peers (payload hiding in volume)
- File was added in a single commit with no PR review (check git log if available)

```bash
# Find hub files — imported by many others
grep -rn "require(\|import " --include="*.js" --include="*.ts" --include="*.py" . 2>/dev/null | grep -v node_modules | sed "s/.*['\"]//;s/['\"].*//" | sort | uniq -c | sort -rn | head -15

# Check git blame for single-author bulk additions (if git history available)
git log --diff-filter=A --name-only --pretty=format:"%h %an %s" -- "*.js" "*.py" "*.sh" 2>/dev/null | head -40
```

---

## Phase 3 — Dependency Analysis

### Check for typosquatting

Compare each dependency name against known legitimate packages. Flag anything that:
- Is one character off from a popular package (e.g., `lodashs` instead of `lodash`)
- Uses unusual hyphens or underscores (e.g., `react_dom` instead of `react-dom`)
- Has a name that mimics a well-known package with a prefix/suffix (e.g., `colors-extra`)

### Check install hooks

```bash
# For each npm dependency, check if it has install scripts
# (only feasible if node_modules exists)
find node_modules -maxdepth 2 -name "package.json" -exec grep -l '"preinstall\|"postinstall\|"install"' {} \; 2>/dev/null | head -20
```

### Check for known vulnerabilities

```bash
# JavaScript
npm audit --json 2>/dev/null | head -100

# Python
pip audit 2>/dev/null || safety check 2>/dev/null
```

Flag critical and high severity only. Don't noise-flood.

---

## Phase 3.5 — Transitive Dependency Audit

`npm audit` and `pip audit` check known CVEs against direct dependencies. They don't catch a clean package that depends on a compromised sub-dependency three levels deep. This phase walks the lock file.

### Lock file analysis

```bash
# Check if lock files exist
ls package-lock.json yarn.lock pnpm-lock.yaml Pipfile.lock poetry.lock Cargo.lock go.sum 2>/dev/null
```

Read the lock file. For JavaScript repos, `package-lock.json` contains the full resolved dependency tree with exact versions and integrity hashes.

### What to flag in the lock file

1. **Transitive dependencies with install hooks.** A direct dependency is vetted. Its dependency's dependency is not. Check if any nested package has `preinstall`, `postinstall`, or `install` scripts.

```bash
# Walk node_modules recursively for install hooks in transitive deps
find node_modules -mindepth 2 -name "package.json" -exec grep -l '"preinstall\|"postinstall\|"install"' {} \; 2>/dev/null | grep -v "node_modules/[^/]*/package.json$" | head -30
```

2. **Recently published packages.** A package published in the last 30 days deep in the tree is higher risk — it hasn't been battle-tested.

```bash
# For npm — check publish dates of all resolved packages
# (requires network access; skip if offline)
cat package-lock.json 2>/dev/null | grep -o '"resolved": "[^"]*"' | head -30
```

3. **Single-maintainer or low-download packages.** If a transitive dependency has a single maintainer and low download counts, it's an easier target for account takeover. Note these for manual review.

4. **Integrity hash mismatches.** If the lock file has `integrity` fields, note any packages where the hash algorithm is weak (sha1) or missing entirely.

5. **Git dependencies.** Any dependency resolved from a git URL instead of a registry is a red flag — the content can change without version bumps.

```bash
# Find git-sourced dependencies in lock files
grep -n "git+\|git://\|github\.com.*\.git" package-lock.json yarn.lock 2>/dev/null
grep -n "git+\|git://" Pipfile.lock poetry.lock 2>/dev/null
```

6. **Registry overrides.** Check if `.npmrc`, `.yarnrc`, or `pip.conf` point to non-default registries. A private registry is normal for enterprise. An unknown registry is a supply chain attack vector.

```bash
cat .npmrc 2>/dev/null
cat .yarnrc 2>/dev/null
cat .yarnrc.yml 2>/dev/null
cat pip.conf 2>/dev/null
```

---

## Phase 4 — Pattern Detection

For every file scanned, check against these pattern categories. Use grep for bulk scanning, then read flagged files manually for context.

### Obfuscation

```bash
# Base64 encoding patterns
grep -rn "atob\|btoa\|base64\|Buffer.from.*base64\|b64decode\|b64encode" --include="*.js" --include="*.ts" --include="*.py" --include="*.sh" . 2>/dev/null | grep -v node_modules

# eval / exec / dynamic code execution
grep -rn "eval(\|exec(\|Function(\|new Function\|compile(\|__import__\|importlib\|os\.system\|subprocess\.\|child_process" --include="*.js" --include="*.ts" --include="*.py" --include="*.sh" . 2>/dev/null | grep -v node_modules

# String concatenation building commands
grep -rn "\\+ *['\"]http\|\\+ *['\"]/" --include="*.js" --include="*.ts" --include="*.py" . 2>/dev/null | grep -v node_modules | head -20
```

### Remote execution and exfiltration

```bash
# Outbound network calls
grep -rn "fetch(\|axios\|requests\.\|urllib\|http\.get\|http\.post\|curl \|wget \|nc \|ncat \|socket\.\|WebSocket\|\.connect(" --include="*.js" --include="*.ts" --include="*.py" --include="*.sh" . 2>/dev/null | grep -v node_modules

# Reverse shells
grep -rn "bash -i\|/dev/tcp\|mkfifo\|nc -e\|ncat -e\|python.*pty\.spawn\|socket.*SOCK_STREAM" --include="*.js" --include="*.ts" --include="*.py" --include="*.sh" . 2>/dev/null | grep -v node_modules

# Data sent outbound with environment or credential data
grep -rn "process\.env\|os\.environ\|getenv\|\.env\b" --include="*.js" --include="*.ts" --include="*.py" . 2>/dev/null | grep -v node_modules | grep -i "fetch\|post\|send\|request\|http\|upload"
```

### Credential harvesting

```bash
# Patterns looking for credentials
grep -rn "password\|passwd\|credential\|token\|api_key\|apikey\|secret\|ssh_key\|private_key" --include="*.js" --include="*.ts" --include="*.py" --include="*.sh" . 2>/dev/null | grep -v node_modules | grep -v "test\|spec\|example\|mock\|README\|\.md"
```

Read context for each match. A login form reading a password input is benign. A script reading credentials and sending them to an external endpoint is not.

### Persistence mechanisms

```bash
# Cron, systemd, startup scripts
grep -rn "crontab\|systemctl\|launchctl\|registry\|startup\|autostart\|persistence\|HKEY_\|rc\.local" --include="*.js" --include="*.ts" --include="*.py" --include="*.sh" . 2>/dev/null | grep -v node_modules

# Background processes
grep -rn "daemon\|nohup\|disown\|screen -d\|tmux.*detach\|fork(" --include="*.js" --include="*.ts" --include="*.py" --include="*.sh" . 2>/dev/null | grep -v node_modules
```

### Privilege escalation

```bash
grep -rn "sudo\|setuid\|setgid\|chmod.*777\|chmod.*\+s\|cap_.*=\|chown.*root" --include="*.js" --include="*.ts" --include="*.py" --include="*.sh" . 2>/dev/null | grep -v node_modules
```

### Cryptomining

```bash
grep -rn "stratum\+tcp\|coinhive\|monero\|xmrig\|cryptonight\|hashrate\|mining.*pool\|coin.*miner" --include="*.js" --include="*.ts" --include="*.py" . 2>/dev/null | grep -v node_modules
```

### Conditional triggers (hardest to catch — read manually)

Look for:
- **Time-bombs**: `Date.now()`, `time.time()`, `setTimeout` with long delays, date comparisons
- **Environment gates**: code that checks `NODE_ENV`, `CI`, `GITHUB_ACTIONS`, hostname, OS, username
- **Anti-analysis**: checks for debuggers, VMs, sandboxes (`process.env.TERM_PROGRAM`, hypervisor detection, `/proc/cpuinfo` reading)

These require reading the file — grep alone won't catch the logic. When a file has network calls AND environment checks, read the full file carefully.

---

## Phase 4.5 — Cross-File Correlation

Single-file scanning misses split payloads. This is where sophisticated attacks hide — each file looks clean alone, but together they form an exploit chain.

### Build the threat graph

After Phases 2–4, you have a list of flagged files. Now trace how they connect.

1. **Map imports/exports for every flagged file.**

```bash
# For each flagged file, find what it imports
grep -n "require(\|import " {flagged_file} 2>/dev/null

# For each flagged file, find what imports IT
grep -rn "require.*{flagged_module}\|from.*{flagged_module}" --include="*.js" --include="*.ts" --include="*.py" . 2>/dev/null | grep -v node_modules
```

2. **Trace data flow across files.** Follow this chain for every flagged pattern:
   - **Source**: Where does sensitive data originate? (env vars, credentials, user input, filesystem reads)
   - **Transform**: Does it pass through any intermediate functions? (encoding, concatenation, wrapping)
   - **Sink**: Where does it end up? (network call, file write, exec, eval)

   If source and sink are in different files with a transform in between — that's a split payload. Flag the entire chain as a single finding.

3. **Check for re-export laundering.** File A imports a dangerous function from an npm package. File B re-exports it under a benign name. File C imports from File B and uses it. The dangerous origin is now hidden two hops away.

```bash
# Find re-exports
grep -rn "module\.exports\|export {.*}\|export default" --include="*.js" --include="*.ts" . 2>/dev/null | grep -v node_modules | head -30
```

### Correlation patterns to flag

- **Credential → Network chain**: Any path where credentials/env vars flow through one or more files into an outbound network call.
- **Timer → Exec chain**: A `setTimeout`/`setInterval`/cron in one file triggers a function in another file that executes commands.
- **Config → Dynamic import chain**: A config file or env var determines which module gets loaded at runtime. An attacker who controls the config controls code execution.
- **Event-driven chains**: File A emits an event. File B listens for it and fires a network call. The connection is invisible without reading both files.

### Output for correlated findings

When a finding spans multiple files, report it as a single chain:

```markdown
### [SEVERITY] — {title}

**Chain**:
1. `src/utils/config.js:14` — reads `process.env.API_ENDPOINT`
2. `src/helpers/http.js:28` — receives endpoint, appends `/collect` path
3. `src/init.js:45` — calls http helper with user session token as payload
4. `src/init.js:47` — wrapped in `setTimeout(fn, 300000)` (5 min delay)

**What it does**: {the chain as a whole, one sentence}
**Attack hypothesis**: {what the chain achieves end-to-end}
**Benign interpretation**: {if one exists}
**Confidence**: {0-100}%
**Action**: MANUAL REVIEW — chain requires understanding of intended architecture
```

---

## Phase 5 — Report

Create `scan-report.md` in the project root.

### Finding format

For each finding:

```markdown
### [CRITICAL | HIGH | MEDIUM | LOW] — {short title}

**File**: {path}:{line}
**Snippet**:
\`\`\`
{exact code, 1-5 lines of context}
\`\`\`
**What it does**: {plain language, one sentence}
**Attack hypothesis**: {what an attacker gains if this is malicious}
**Benign interpretation**: {what this could be if it's legitimate}
**Confidence**: {0-100}%
**Action**: REMOVE | QUARANTINE | MANUAL REVIEW | SAFE (with justification)
```

### Severity definitions

- **CRITICAL**: Active threat. Reverse shells, data exfiltration, credential theft, post-install hooks executing arbitrary remote code.
- **HIGH**: Likely malicious. Obfuscated payloads, unusual outbound calls from install hooks, base64-decoded eval'd strings.
- **MEDIUM**: Suspicious, needs manual review. Environment-gated behavior, unusual file access patterns, dynamic imports from variable URLs.
- **LOW**: Mildly unusual. Hardcoded IPs, broad filesystem access, overly permissive chmod.

### Summary block

End with:

```markdown
## Summary
**Files scanned**: {count}
**Files deep-read (Phase 2.5)**: {count}
**Transitive dependencies audited (Phase 3.5)**: {count}
**Cross-file chains detected (Phase 4.5)**: {count}
**Total findings**: {count}
| Severity | Single-file | Cross-file chain | Total |
|----------|-------------|------------------|-------|
| Critical | {n}         | {n}              | {n}   |
| High     | {n}         | {n}              | {n}   |
| Medium   | {n}         | {n}              | {n}   |
| Low      | {n}         | {n}              | {n}   |

**Overall risk**: CRITICAL | HIGH | MEDIUM | LOW | CLEAN
**Top recommendation**: {one sentence — the single most important action}
```

### Present to chat

```
Malware scan complete.

Scanned: {n} files ({n} deep-read, {n} transitive deps audited)
Cross-file chains: {n} detected
Critical: {n} | High: {n} | Medium: {n} | Low: {n}
Overall: {risk level}

Top issue: {one-liner}

Full report: ./scan-report.md
```

---

## Edge Cases

- **Minified/bundled files** (dist/, build/, vendor/): Flag but don't attempt line-by-line analysis. Note they could hide anything. Recommend reviewing source instead.
- **Binary files** (.so, .dll, .exe, .wasm): Flag their existence. Note they cannot be statically analyzed as text. Recommend hash-checking against known databases.
- **Massive repos (500+ files)**: Work in batches. Scan install hooks and CI/CD first. Then entry points. Then network-touching files. Report progress as you go.
- **Obfuscated-by-design** (webpack output, uglified JS): Distinguish intentional minification from malicious obfuscation. Minified code has recognizable structure. Malicious obfuscation uses nested eval/decode chains.
- **Monorepo**: Treat each package as a separate scan unit. Check cross-package install hooks.
- **No dependencies**: Skip Phase 3. Still scan all source files.
- **Only documentation**: Very low risk. Still check for social engineering in install instructions (e.g., "run this curl | bash command").

---

## Do NOT

- Do not execute any scanned code — all analysis is static
- Do not modify, delete, or "fix" any files in the scanned repo
- Do not install dependencies from the scanned repo
- Do not skip install hooks — they are the #1 attack vector
- Do not assume code is safe because it's on a popular platform
- Do not dismiss obfuscation as "just minification" without verifying
- Do not hallucinate file paths or code snippets — only report what exists
- Do not flood the report with style or quality issues — this is a security scanner, not a linter
