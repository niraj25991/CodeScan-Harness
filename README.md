# vuln-harness

A 5-stage agentic pipeline that scans a local repository for vulnerabilities,
validates each candidate independently, writes a fix, and opens a PR.

```
orchestrator (this CLI)
  ├── Stage 1: Recon agent       → tech stack, entry points, sensitive areas
  ├── Stage 2: Hypothesis agent  → candidate vulns per entry point (parallel)
  ├── Stage 3: Validator agent   → confirms/rejects each hypothesis independently (parallel)
  ├── Stage 4: Remediation agent → writes the fix, in an isolated git worktree
  └── Stage 5: PR generator      → drafts PR text, then plain git/gh opens the PR
```

Each stage is a separate, stateless Claude Agent SDK call — the validator
never sees the hypothesis agent's reasoning trace, only its claim, and
re-derives everything from the actual code itself. This is deliberate: it
keeps false positives down and keeps every stage's context small and
on-task.

## Setup

Requires:
- Python ≥3.10
- Node.js (for the `claude` CLI, which `claude-agent-sdk` drives under the hood)
- [`gh`](https://cli.github.com/) CLI, authenticated (`gh auth login`) — only needed for `--auto-pr`
- Claude auth: either `claude login` once, or an `ANTHROPIC_API_KEY` env var

```bash
uv sync            # installs deps into .venv (Python 3.12 pinned via .python-version)
uv run vuln-harness --help
```

If `claude` or `gh` aren't already on your PATH, this environment installed
them user-locally:

```bash
export PATH="$HOME/.local/bin:$PATH"   # claude, gh, uv all live here
claude --version   # should already be logged in if you use Claude Code elsewhere,
                    # otherwise run: claude login
gh auth status      # run `gh auth login` if not authenticated
```

## Usage

```bash
# Dry run (default): finds + validates + fixes vulnerabilities, commits each
# fix to its own local branch/worktree under <repo>/.vuln-harness/, but
# pushes nothing and opens no PRs. Inspect the diffs before trusting them.
uv run vuln-harness scan /path/to/target-repo

# Once you trust it: push branches and open real PRs for confirmed fixes.
uv run vuln-harness scan /path/to/target-repo --auto-pr

# Tune what gets escalated to a PR
uv run vuln-harness scan /path/to/target-repo \
  --severity-threshold high \
  --max-hypotheses-per-entry-point 5 \
  --concurrency 8 \
  --base-branch main
```

## Triage findings from an external SAST tool

`triage` validates and risk-rates findings an external tool already found —
Checkmarx, Semgrep, CodeQL, Snyk Code, or anything else that can export a
SARIF report — instead of running our own recon/hypothesis stages. The
report already supplies the source and sink; we just re-verify each one
against the real code and risk-rate it independently. It's the same
Validator agent as `scan`, just fed an imported finding instead of one we
generated ourselves — and it never remediates or opens a PR, by design.

```bash
uv run vuln-harness triage /path/to/target-repo checkmarx-report.sarif

# Only triage what the tool itself called Critical/High — skip validating
# a pile of Low/Informational findings you don't care about right now.
uv run vuln-harness triage /path/to/target-repo checkmarx-report.sarif --severity critical,high
```

`--severity` filters on the *imported tool's own* severity rating, before
validation ever runs — it's `all` (default) or a comma-separated
combination of `low`, `medium`, `high`, `critical`. This is a SARIF-import
filter specifically (it has no equivalent on `scan`, since our own
hypotheses don't have a pre-existing external rating to filter on).

For each finding, this re-derives `reachable`/`exploitable` from the actual
code (not the tool's claim), assigns its own severity, and reports both
side by side — the disagreements are often the most useful part of the
output:

```
- Imported from: Checkmarx SAST (rule `SQL_Injection`)
- Severity — tool: high, ours: low (disagree)
- Reachable: ✅ yes · Exploitable: ❌ no
**Mitigated:** input reaches the query but as a bound parameter, not
string-interpolated SQL — sqlite3's parameter binding neutralizes it.
```

The summary tallies a false-positive rate per source tool ("Checkmarx: 2
imported, 1 confirmed true positive, 1 rejected as false positive — 50% FP
rate per our validation"). If the tool's own severity would have escalated
a false positive or missed a real critical, that shows up as a severity
disagreement on a confirmed/rejected finding, not just a count.

The importer targets SARIF specifically (not Checkmarx's native XML)
because it's a tool-agnostic standard — the same parser works for Semgrep,
CodeQL, Snyk Code, Fortify, etc. Checkmarx can export SARIF via its CLI/API
alongside its native format.

## Web UI

`vuln-harness web` starts a local server with a proper multi-page app —
login, a dashboard, a Projects page, and a Scans page spanning every project
— instead of the CLI's one-repo-at-a-time flow.

```bash
uv run vuln-harness web
# → http://127.0.0.1:8420, opens automatically
```

**First visit**: since there's no account yet, you land on a "create admin
account" form instead of login — pick a username/password once. Every visit
after that is a normal login. Single admin user, no signup flow, no roles;
see Persistence & auth below for exactly what that protects (and doesn't).

**Projects** wrap either an existing local repo path or a git URL to clone
(+ a default model profile), so you add a repo once instead of retyping its
path per run. Cloning goes into vuln-harness's own storage
(`~/.vuln-harness/repos/`) — the upstream repo is never touched, and it's a
shallow (`--depth 1`) clone since scanning needs current code, not history.
**Scans** are always launched
from a project's page, and always show up in two places: that project's own
scan list, and the global **Scans** page across every project. Starting a
scan or triage navigates to that scan's page: pipeline stages lighting up as
they run, a grid of agent chips (one per entry point / finding) animating
pending → running → done independently, findings streaming in as they
validate. The live log shows the actual output of every task as it
completes — which entry points recon found, which hypotheses each one
produced, each validator's evidence/exploit reasoning, each fix's summary
and the resulting PR — not just "started"/"finished" markers, plus an
elapsed-time clock, a running token/cost counter that ticks up after every
task (not just at the end), and a best-effort "~Ns left in <stage>" estimate
(derived from the durations of tasks in that stage that already finished,
so it has nothing to go on for the very first one). A "Terminate scan"
button on this page cancels the run immediately if you need to stop it. The
page then becomes the results view once the run finishes: KPI summary
(including total tokens), cost by stage, a sortable/filterable findings
table, and a detail drawer per finding. Revisiting a finished scan's page
later (even after a server restart) shows the same
results, reconstructed from the same JSON files the CLI itself writes.

### Persistence & auth

- **Catalog**: `~/.vuln-harness/app.db` (SQLite) — the one admin account,
  the list of projects, and a scan index (status, timestamps, a cached
  summary for fast listing). Lives outside any scanned repo since it spans
  many of them.
- **Clones**: `~/.vuln-harness/repos/` — where a project created from a git
  URL actually lives on disk. A project's `repo_path` always points at a
  real local directory either way; `git_url` is only set (and shown) for
  ones that got there by cloning.
- **Scan detail**: unchanged from before — full recon/hypotheses/
  validations/report.md/logs still live under
  `<project_repo>/.vuln-harness/runs/<scan_id>/`, written by the exact same
  code the CLI's `scan`/`triage` subcommands use. SQLite only indexes where
  to find it.
- **Auth**: a signed session cookie (HMAC-SHA256, stdlib `hmac` — no new
  dependency) after password login (PBKDF2, stdlib `hashlib`). The signing
  key lives at `~/.vuln-harness/secret_key`, generated on first use.
- **Still localhost-only, no external identity provider.** The login screen
  raises the bar over the previous no-auth version, but it's one shared
  local account, not a real multi-tenant permission system — it can trigger
  real git branches/commits and Bash-executing remediation agents, so don't
  bind `--host` to anything other than `127.0.0.1` on a machine you don't
  fully trust.

## Model selection

Each stage uses a different model by default (`--profile balanced`), chosen by how much
reasoning that stage actually needs and how many times it runs per scan:

| Stage | economy | balanced (default) | thorough | Why |
|---|---|---|---|---|
| recon | haiku | **sonnet** | opus | Runs once; sets the ceiling for everything downstream — a missed entry point never gets hypothesized about at all. |
| hypothesis | haiku | **haiku** | sonnet | Runs once *per entry point* (the widest fan-out) and is deliberately "cast a wide net" — the validator independently re-checks every claim, so a cheap model here costs little precision. |
| validator | sonnet | **sonnet** | opus | The precision-critical stage: it decides confirmed/rejected. A wrong call either ships a bogus automated PR or buries a real vulnerability — never drops below sonnet; opus is opt-in extra rigor via `--profile thorough`, not the default. |
| remediation | sonnet | **sonnet** | opus | Writes the actual code diff that becomes the PR, but only runs once per *confirmed* finding — the lowest-volume LLM stage, so a stronger model here is cheap in aggregate. |
| pr_draft | haiku | **haiku** | sonnet | Pure text formatting from already-extracted structured data — no code reasoning, no tools. A bigger model buys nothing. |

```bash
# Cost-optimized pass over a large repo
uv run vuln-harness scan /path/to/target-repo --profile economy

# Maximum reasoning depth everywhere (slower, more expensive)
uv run vuln-harness scan /path/to/target-repo --profile thorough

# Override just one stage, or force one model everywhere regardless of profile
uv run vuln-harness scan /path/to/target-repo --profile economy --validator-model claude-opus-5
uv run vuln-harness scan /path/to/target-repo --model claude-haiku-4-5-20251001

# Same flags work on triage — it's still the validator doing the work
uv run vuln-harness triage /path/to/target-repo report.sarif --profile thorough
```

Precedence per stage: an explicit `--<stage>-model` flag wins, then `--model` (uniform override),
then the chosen `--profile`'s default. The resolved model for every stage prints at the start of
each run, and the actual model billed against (which can differ from an alias) shows up per stage
in the terminal's Usage & cost table and in `report.md`.

Output for a run lands in `<repo>/.vuln-harness/runs/<timestamp>/`:
- `code_metrics.json` — cloc-style LOC-by-language breakdown (deterministic, no model involved)
- `coverage.json` — entry points analyzed vs failed, % of source files an agent actually read
- `usage.json` / `usage_calls.json` — tokens/cost per agent call and per stage, plus cost per 100K LOC
- `recon.json`, `hypotheses.json`, `validations.json`, `fixes.json`, `prs.json` — structured state per stage
- `logs/` — a transcript per agent call, for auditing *why* a verdict was reached
- `report.md` — the human-readable summary (code metrics, coverage, usage/cost, recon, and per-finding detail)

## Safety notes

- **Dry-run by default on the CLI; opens a real PR by default on the web
  app.** `vuln-harness scan` requires `--auto-pr` to push anything. The web
  app's "New scan" form starts with that box checked instead — the whole
  point there is: harness finds + fixes + opens a PR, your team reviews and
  approves it through your normal process. Uncheck it for a local
  dry-run — either way, everything not pushed happens in a local git
  worktree you can inspect and discard.
- **Read-only agents by default.** Recon, Hypothesis, and Validator only get
  `Read`/`Grep`/`Glob` — they cannot modify your code. Only the Remediation
  stage gets `Edit`/`Write`/`Bash`, and only inside its own disposable git
  worktree.
- **Sandboxed execution.** The Remediation agent's Bash access runs under the
  Claude Agent SDK's OS-level sandbox (filesystem/network isolation), since
  it's the one stage that both writes files and can run shell commands (e.g.
  to run the target repo's existing test suite after a fix).
- **The fix is instructed not to trade one vulnerability for another.** The
  remediation prompt explicitly checks for new-sink, disabled-check,
  hardcoded-secret, and broken-auth patterns before it's done, and must
  report a concrete `security_self_review` (what it actually checked, not a
  generic "looks safe") — shown in the PR body and the findings drawer. This
  is prompting discipline, not a formal guarantee — the PR still needs a
  human reviewer, same as any other change.
- **PR mechanics are plain code, not an agent.** Branching, committing,
  pushing, and calling `gh pr create` are deterministic Python — no agent is
  ever handed raw `git push`/`gh` access. Only the PR title/body text is
  LLM-drafted.
- **Validation is static/LLM-reasoning, not a live exploit.** The validator
  re-reads and re-traces the code path itself (not just the hypothesis
  agent's claim) but does not spin up the target app or run a real exploit.
  Treat "confirmed" as high-confidence, human-review-required — not proof.
- **A running scan can be terminated.** "Terminate scan" on the web app's
  scan page cancels the underlying task immediately. Whatever task was
  in-flight stops where it is; any fix already committed to its worktree
  stays there (nothing gets pushed unless that stage already reached the
  push). The CLI doesn't have an equivalent yet — Ctrl+C stops the process,
  but not as cleanly.

## Project layout

```
src/vuln_harness/
  cli.py             # argparse entrypoint: `scan`, `triage`, and `web` subcommands
  orchestrator.py    # drives the stages, concurrency, error handling, on_event progress hook
  config.py          # RunConfig + MODEL_PROFILES (economy/balanced/thorough)
  models.py          # Pydantic schemas passed between stages
  state.py           # incremental JSON persistence of a run
  report.py          # renders final state to report.md
  code_metrics.py    # Stage 0: cloc-style LOC-by-language counts — deterministic, no model
  usage.py           # aggregates per-call token/cost usage into a run-level summary
  git_utils.py        # clone/worktree/branch/commit/push/gh — deterministic, no agent involved
  importers/
    sarif.py           # parses a SARIF report (Checkmarx, Semgrep, CodeQL, ...) -> Hypothesis list
  web/
    app.py             # FastAPI app: auth, projects, project-scoped scans, SSE progress
    db.py               # SQLite catalog (users/projects/scans) at ~/.vuln-harness/app.db
    auth.py               # PBKDF2 password hashing + signed session cookies (stdlib only)
    static/index.html       # login/dashboard/projects/scans + the live progress & results view
  agents/
    base.py            # shared run_structured_agent() wrapper around claude-agent-sdk
    recon.py            # Stage 1 (scan only)
    hypothesis.py        # Stage 2 (scan only)
    validator.py          # Stage 3 (scan and triage)
    remediation.py         # Stage 4 (scan only)
    pr_generator.py         # Stage 5 (scan only; text drafting only)
```
