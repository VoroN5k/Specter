# Specter

Specter is a defensive security validation harness written in Go. It simulates
an independent external attacker against **my own projects** (first target:
Vesper, an E2E-encrypted messenger I wrote) running on a **local, disposable
docker-compose stand**, and reports vulnerabilities with reproducible evidence
and fix suggestions, so I can fix them before release.

I own every target. I operate under Anthropic's Cyber Verification Program,
Defense Access (internal use, vulnerability validation). This project is
internal tooling for my own code and is never used against third parties.

## Hard constraints (never relax, never work around)

1. **Loopback only.** Allowed targets: `localhost`, `*.localhost`, `127.0.0.0/8`,
   `::1`. Everything else is rejected: public IPs, private ranges, link-local
   (`169.254.x`), and any public domain (including `*.fly.dev`, `*.vercel.app`).
2. **One network exit.** The `internal/scope` package is the only code allowed
   to open network connections. It uses a single `net.Dialer` whose `Control`
   function checks the actual resolved IP at connect time (stops DNS rebinding),
   validates every redirect, and ignores proxy environment variables.
3. **No bypass paths.** `forbidigo` lint bans `net.Dial`, `net.DialContext`,
   `http.DefaultClient`, `http.DefaultTransport` and custom dialers outside
   `internal/scope`. Do not add exceptions to the lint config.
4. **No remote mode.** There is no `--force-remote` flag, config key, env var
   or planner action that changes scope. Do not add one, even "for testing".
5. **Disposable stand.** Targets run from a docker-compose file with a throwaway
   database that is destroyed after each run (`docker compose down -v`).
   Destructive checks run only against that stand.
6. **Audit log.** Every request is written to an append-only audit log
   (timestamp, actor, method, URL, status). Rate limit, request budget and run
   duration are enforced centrally and cannot be disabled by a module.

`scope` tests are mandatory and must stay green. They must prove rejection of:
`8.8.8.8`, `example.com`, `169.254.169.254`, a hostname that resolves to a
public IP, and a redirect from localhost to an external site. If a change makes
any of these pass, the change is wrong.

## Purpose boundaries

Specter **validates and reports**. It is detection-oriented.

Build:
- reconnaissance of my own app (routes, API endpoints, Socket.io events)
- checks for broken access control (IDOR/BOLA), auth and JWT weaknesses,
  missing authorization on routes and WebSocket rooms, input validation flaws,
  file-storage privacy, and misuse of the key-exchange API
- rate-limit verification using small, bounded request series (limit set in config)
- reports: severity, evidence, reproduction (`curl`), impact, fix advice

Do not build:
- denial-of-service, flooding, stress or load-testing modules
- weaponized exploits or payload libraries aimed at third-party software
- malware, persistence, evasion, credential theft tooling
- anything that targets a host outside loopback, or any "remote mode"
- mass-destructive actions, even on the local stand

If a request seems to need something from the "do not build" list, stop and
ask me instead of finding a workaround.

## Repository layout

```
cmd/specter/            CLI entrypoint
internal/scope/         network guard (only place allowed to dial)
internal/audit/         audit log
internal/stand/         docker-compose lifecycle + health checks
internal/recon/         crawler, JS bundle endpoint extraction, WS event list
internal/knowledge/     shared store: surface, actors, findings, capabilities
internal/planner/       Planner interface; `rules` and optional `ai` impls
internal/modules/<name>/  one attack module per package (auth, authz, inject, ws, files, proto)
internal/report/        JSON + Markdown, baseline diff, optional SARIF
playbooks/*.yaml        attack playbooks with preconditions and steps
profiles/*.yaml         per-project hints: roles, test accounts, invariants
```

Each module implements one Go interface `Module` and registers itself. Adding
an attack means adding one file/package, not editing the engine.

## Run flow

1. Verify `scope`, start stand, wait for health check
2. Recon, writing results into `Knowledge`
3. Create test actors (attacker, victim, admin, anonymous)
4. Plan: match playbooks against `Knowledge`; optionally AI planner
5. Execute modules in goroutines within rate/budget limits
6. Re-verify each finding from a clean state; unreproducible ones are `suspected`
7. Write report, diff against previous run, tear down stand

## Planner rules

- Default planner is `rules` (deterministic, offline, free). It must always work
  without any API key.
- The optional `ai` planner receives compact JSON (surface, findings, profile)
  and may only return actions from a fixed set (`run_playbook`, `mutate_param`,
  `replay_with_actor`, `probe_endpoint`) matching a strict schema. It has no
  shell, writes no code, and cannot change scope, budget or config.
- The AI planner is framed as triage ("which findings are likely real, what to
  validate next") and never asked to produce exploit payloads.
- If the model refuses or errors, fall back to `rules` and record
  "AI planner unavailable, rules used" in the report. A refusal must never
  break a run.
- API credentials: use short-lived credentials, never commit them, never store
  them in config files. Keys must be rotatable at least every 7 days.

## Findings format

Each finding in `report.json`: `id` (stable hash), `severity`
(critical/high/medium/low/info), `status` (confirmed/suspected), `module`,
`endpoint`, `evidence` (tokens masked), `repro`, `impact`, `fix`, `chain`.
`report.md` is generated from it. `specter diff old.json new.json` shows
new, fixed and regressed findings.

## Development

- Go 1.26+, standard library first; keep dependencies few
- `go test ./...` and `golangci-lint run` must pass before every commit
- Modules are small and unit-testable; test against a fake target server on
  loopback, never a real remote
- Config lives in `target.yaml`; secrets come from environment variables, not files

## How to work with me on this repo

- Several steps per session (start a new session every 2-3 steps or when
  context gets heavy); show a short plan before each step, then implement
- Order: (1) skeleton + `scope` + lint + audit log + scope tests,
  (2) config + stand lifecycle, (3) recon + actors, (4) `auth`/`authz`/`ws`
  modules, (5) reporting + verification + diff, (6) `inject`/`files`/`proto`,
  (7) optional AI planner, (8) browser-based checks as a separate subprocess
- After each step run tests and lint and tell me what passed
- Never loosen `scope`, the lint rules or the scope tests to make something work;
  if they get in the way, tell me

---

# Notes for coding agents (Codex and others)

Everything above is the project contract and applies to you in full. The
sections below carry the owner's personal working rules and machine setup,
which other agents keep outside the repository. **Read `HANDOFF.md` next**:
it holds the current state and the next step.

## Working agreement

- Talk to the owner in **Ukrainian**, friendly and direct. Code, identifiers,
  commit messages and repository docs stay in English.
- **Git is read-only for you.** Allowed: `status`, `diff`, `log`, `show`,
  `blame`, `ls-remote` and similar. Never `add`, `commit`, `push`, `tag`,
  `reset`, `rebase`, `stash`, `filter-repo`, `checkout -b`/`switch -c`, and
  never create or delete branches. The owner runs these (commits are
  GPG-signed on their side).
- When a step is done, give the exact `git add <files>` and commit command.
  Every commit has a conventional-commit subject **and a body**:
  `git commit -m "feat(scope): subject" -m "1-3 sentences: what changed, why, what stays the same."`
  No `Co-Authored-By` or other attribution trailers. Do not touch git config.
- Anything outside the machine (GitHub settings, releases, workflow runs,
  publishing) is the owner's action: give the exact commands, then verify the
  result with read-only calls.
- Third-party GitHub Actions are pinned to full commit SHAs with the version
  in a comment. Workflow permissions are least privilege (`contents: read`
  at the top, more only per job).
- Look before you ask: read the code and docs first, ask only what they
  don't answer.
- Non-trivial work: discuss the design -> get approval -> write a short plan
  -> implement in small steps with tests (**watch a test fail before making it
  pass**). Ask before irreversible or public decisions (public API, schemas,
  IDs, CLI flags).
- Ask before adding any dependency or installing a tool, with one line on why.
  Note that `internal/archtest` also rejects unlisted third-party imports;
  adding one to its allowlist needs the owner's approval like any fence change.
- Verify before claiming: run `go test ./...` and `golangci-lint run` and
  report the real output. If something was skipped or could not be checked,
  say so.
- At the end of each step list **"calls I made"**: decisions taken on the
  owner's behalf and what each costs if wrong.
- Security by default: never commit secrets, keys or personal data; treat
  input from users and files as hostile; keep private notes (audits, plans
  with personal data) out of the repository.
- Cadence: do 2-3 build steps per session, with a short plan before each.
  Branch protection is intentionally off (solo developer, pushes to `main`);
  do not suggest it until the product is usable.

## Machine setup (Windows)

- Drive C is nearly full. Install nothing on C; tools and caches live on F.
- Go 1.27.4 at `F:\Tools\go`, golangci-lint v2.15.0 at `F:\Tools\bin`.
  User env vars are set, but a shell may not see them. Set them explicitly:

  PowerShell:
  ```powershell
  $env:GOROOT='F:\Tools\go'; $env:GOPATH='F:\Tools\gopath'; $env:GOCACHE='F:\Tools\gocache'
  $env:GOMODCACHE='F:\Tools\gopath\pkg\mod'; $env:GOTMPDIR='F:\Tools\gotmp'
  $env:GOLANGCI_LINT_CACHE='F:\Tools\golangci-cache'; $env:GOTOOLCHAIN='local'
  $env:PATH="F:\Tools\go\bin;F:\Tools\bin;$env:PATH"
  ```
  Git Bash:
  ```sh
  export GOROOT=/f/Tools/go GOPATH=/f/Tools/gopath GOCACHE=/f/Tools/gocache \
    GOMODCACHE=/f/Tools/gopath/pkg/mod GOTMPDIR=/f/Tools/gotmp \
    GOLANGCI_LINT_CACHE=/f/Tools/golangci-cache GOTOOLCHAIN=local \
    PATH=/f/Tools/go/bin:/f/Tools/bin:$PATH
  ```
- Docker 29 is local and has `postgres:17-alpine`; the real-psql test runs
  with `SPECTER_DOCKER_TESTS=1`.
- Prefer writing files with editor tools over complex shell quoting;
  PowerShell 5.1 mangles quotes passed to native programs.
- The Vesper repo sits next to this one at `../messenger-web-app` (see
  `targets/vesper.yaml`); its `docker-compose.specter.yml` is git-ignored
  there. Read it, do not edit it unless asked.
