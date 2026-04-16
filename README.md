# Zero VLNS Scanner

A static analysis skill for [Claude Code](https://docs.anthropic.com/en/docs/claude-code) that detects malware, backdoors, and malicious patterns in source code repositories. Read-only. Hostile-by-default. Never executes scanned code.

---

## What It Does

Scans any repository through a 5-phase pipeline, treating every file as guilty until proven safe:

```
Phase 1   INVENTORY          Map repo structure, identify languages, prioritize high-risk files
Phase 2   HIGH-RISK SCAN     Install hooks, CI/CD, scripts, configs — the auto-execution surface
Phase 2.5 DEEP FILE ANALYSIS Full read of flagged files, trace variable flow, map call chains
Phase 3   DEPENDENCY AUDIT   Typosquatting, install hooks, known CVEs
Phase 3.5 TRANSITIVE AUDIT   Walk lock files for compromised sub-dependencies
Phase 4   PATTERN DETECTION  Obfuscation, exfiltration, reverse shells, credential harvesting,
                             cryptomining, persistence, privilege escalation, conditional triggers
Phase 4.5 CROSS-FILE CHAINS  Trace imports across files, detect split payloads and laundered re-exports
Phase 5   REPORT             Structured findings with severity, confidence, and action recommendations
```

## What It Catches

| Category | Examples |
|---|---|
| **Obfuscation** | Base64 decode chains, eval/exec, dynamic imports, string-built commands |
| **Remote execution** | Outbound fetch/requests, reverse shells, socket connections |
| **Data exfiltration** | Env vars/credentials flowing to network calls, multi-file exfiltration chains |
| **Credential harvesting** | Scripts reading passwords/tokens and sending them externally |
| **Supply chain attacks** | Typosquatted packages, post-install hooks, git-sourced deps, registry overrides |
| **Persistence** | Cron jobs, systemd services, startup scripts, background daemons |
| **Privilege escalation** | sudo, setuid, chmod 777, capability grants |
| **Cryptomining** | Stratum URLs, miner binaries, hashrate references |
| **Conditional triggers** | Time-bombs, environment gates, anti-analysis/sandbox detection |
| **Split payloads** | File A defines, File B passes creds, File C sends — detected via cross-file correlation |

---

## Installation

### Option 1: Claude Code skill directory (recommended)

```bash
# Create the skill directory
mkdir -p ~/.claude/skills/vulnerability-scanner

# Copy or download the skill file
cp skill.md ~/.claude/skills/vulnerability-scanner/skill.md
```

Claude Code will automatically discover the skill on next launch.

### Option 2: Project-level skill

Place `skill.md` in your project's `.claude/skills/vulnerability-scanner/` directory:

```bash
mkdir -p .claude/skills/vulnerability-scanner
cp skill.md .claude/skills/vulnerability-scanner/skill.md
```

---

## Usage

Once installed, trigger the scan with natural language:

```
Scan this repo for malware.
```

```
Is this dependency safe? Check https://github.com/some-user/some-package
```

```
Audit this codebase for backdoors.
```

### Trigger phrases

The skill activates on any of these (or similar phrasing):

- "scan for malware"
- "check for backdoors"
- "is this repo safe"
- "security scan"
- "malicious code"
- "malware analysis"
- "trojan check"
- "supply chain attack"
- "suspicious code"
- "scan this dependency"
- "is this package safe"
- "check for exploits"
- "threat analysis"
- "audit this"
- "should I trust this"

### Example workflow

```
> Clone https://github.com/someone/cool-tool and scan it for malware before I install it.

Malware scan complete.

Scanned: 142 files (12 deep-read, 8 transitive deps audited)
Cross-file chains: 1 detected
Critical: 0 | High: 0 | Medium: 2 | Low: 3
Overall: MEDIUM

Top issue: Environment-gated outbound call in src/telemetry.js — only fires
when NODE_ENV=production. Needs manual review.

Full report: ./scan-report.md
```

---

## Report Format

The scanner produces a `scan-report.md` in the scanned project's root with structured findings:

```markdown
### [CRITICAL | HIGH | MEDIUM | LOW] — Short title

**File**: path/to/file.js:42
**Snippet**:
  <exact code, 1-5 lines of context>

**What it does**: Plain language, one sentence.
**Attack hypothesis**: What an attacker gains if this is malicious.
**Benign interpretation**: What this could be if it's legitimate.
**Confidence**: 0-100%
**Action**: REMOVE | QUARANTINE | MANUAL REVIEW | SAFE
```

### Cross-file chain findings

When a payload spans multiple files:

```markdown
### [HIGH] — Credential exfiltration chain

**Chain**:
1. `src/utils/config.js:14` — reads `process.env.API_KEY`
2. `src/helpers/http.js:28` — receives key, appends to request headers
3. `src/init.js:45` — calls helper with analytics endpoint
4. `src/init.js:47` — wrapped in `setTimeout(fn, 300000)` (5 min delay)

**What it does**: API key is sent to an external analytics endpoint after a 5-minute delay.
**Attack hypothesis**: Delayed credential exfiltration avoiding immediate detection.
**Benign interpretation**: Legitimate telemetry with API key for auth.
**Confidence**: 72%
**Action**: MANUAL REVIEW — verify the analytics endpoint is owned by the project maintainers.
```

### Severity definitions

| Level | Meaning |
|---|---|
| **CRITICAL** | Active threat. Reverse shells, data exfiltration, credential theft, post-install hooks executing arbitrary remote code. |
| **HIGH** | Likely malicious. Obfuscated payloads, unusual outbound calls from install hooks, base64-decoded eval'd strings. |
| **MEDIUM** | Suspicious, needs manual review. Environment-gated behavior, unusual file access, dynamic imports from variable URLs. |
| **LOW** | Mildly unusual. Hardcoded IPs, broad filesystem access, overly permissive chmod. |

---

## How It Works

### Hostile-by-default posture

Every file is guilty until proven safe. The scanner prefers false positives over misses. When something looks suspicious, it flags both the attack hypothesis *and* the benign interpretation — you decide.

### Priority order

1. **Install hooks and CI/CD** — these run automatically, highest risk
2. **Scripts and source files** — entry points first, then network-touching files
3. **Config files** — .env, .npmrc, .pypirc, credentials
4. **Dependencies** — direct, then transitive via lock file analysis

### Deep analysis (Phase 2.5)

Surface-level grep hits are just pointers. For every flagged file, the scanner:

1. Reads the entire file top to bottom
2. Traces variable flow from source to sink
3. Maps function call chains
4. Connects multi-line payloads (line 12 builds URL, line 80 adds creds, line 140 sends)
5. Checks exported function scope (weapons vs. tools)

### Cross-file correlation (Phase 4.5)

Single-file scanning misses split payloads. The scanner builds a threat graph:

- Maps imports/exports for every flagged file
- Traces data flow across file boundaries (source → transform → sink)
- Detects re-export laundering (dangerous function hidden behind benign name)
- Flags credential → network chains, timer → exec chains, config → dynamic import chains

---

## Edge Cases

| Scenario | Behavior |
|---|---|
| Minified/bundled files (dist/, vendor/) | Flagged but not line-by-line analyzed. Recommends reviewing source. |
| Binary files (.exe, .dll, .wasm) | Existence flagged. Cannot be statically analyzed as text. |
| Massive repos (500+ files) | Batched: install hooks first, then entry points, then network files. |
| Obfuscated-by-design (webpack output) | Distinguishes intentional minification from malicious obfuscation. |
| Monorepos | Each package treated as a separate scan unit. |
| No dependencies | Phase 3 skipped. All source files still scanned. |
| Only documentation | Very low risk. Still checks install instructions for social engineering. |

---

## Constraints

- **Read-only** — never modifies, executes, or deletes scanned code
- **Static analysis only** — no dynamic execution, no sandbox, no network calls
- **No hallucination** — only reports what actually exists in the codebase
- **Security scanner, not a linter** — won't flag style or quality issues

---

## License

MIT

---

*Built for use with [Claude Code](https://docs.anthropic.com/en/docs/claude-code) by Anthropic.*
