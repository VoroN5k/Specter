# Handoff: current state and next step

Last updated 2026-12-01. Update this file at the end of each step.

## State

- Local `main` contains baseline diff (`f781830`), repeat-run confirmation
  (`1f407c8`), and Markdown output (`7037418`), completing step 5.
- The Vesper exporter and Specter catalog now include the existing
  registration rate-limit test. The next resilience check is recovery
  after the rate-limit window.
- The confirmation step passed `go test -count=1 ./...` (including scope
  and architecture tests), `golangci-lint run` (0 issues), and
  `go build ./...` on 2026-12-01. The saved Vesper v1 artifact still imports.
  The Docker-gated test and a live Vesper v2 confirmation were not run.
- Owner edits in `AGENTS.md` and `CLAUDE.md` predate the diff and confirmation
  work. Treat those edits as owner work.
- Full Vesper recon passed after the psql stdin change. The stand became
  healthy in 43 seconds. Recon recorded 5 pages, 63 endpoints, 50 socket
  events, and 4 actors in `reports/20261201-191349/knowledge.json`. The
  `bystander` grant was marked `intentional_test_setup: true`. The stand
  was torn down, and no project containers or volumes remained.
- Packages that exist beyond the layout in `AGENTS.md`: `internal/actors`,
  `internal/config`, `internal/profile`, `internal/archtest` (source-level
  fence: bans dialers/resolvers/default HTTP clients, `syscall` outside
  `scope`, `os/exec` outside `stand`, and unlisted third-party imports).
- CLI today: `version`, `scope check`, `config validate`,
  `stand check|smoke|down`, `recon` (writes `knowledge.json` to the run dir,
  stand torn down after the run), `report import|confirm|markdown`, and `diff`.

## What step 4 builds on

- `internal/knowledge`: surface (pages, endpoints, WS events), actors with
  masked secrets, notes. Actor `Grants` with `intentional_test_setup: true`
  mark roles Specter granted itself (e.g. global admin via psql). **Never
  report those as findings.**
- `internal/actors`: attacker, victim, bystander (promoted to `global_admin`
  via psql), anonymous; each with its own `scope.Client` and cookie jar.
- `profiles/vesper.yaml`: registration is throttled to 3/min/IP, so keep at
  most three registered actors.
- `internal/modules` and `internal/report` process imported defensive results.
  Playbooks and the planner are future work.

## Step 4 - `auth` / `authz` / `ws` modules

Completed work:

1. Done: checked history, status, tests, lint, and build.
2. Done: ran full `specter recon -c targets/vesper.yaml` on the disposable
   Vesper stand and verified teardown.
3. Agreed direction: Vesper's defensive tests verify its security rules.
   Specter consumes test results for classification, reporting, and diffing.
4. First internal slice: `knowledge.Store` records findings by module, check
   key, operation, and resource. It provides ID-sorted snapshots. The
   draft SHA-256 ID ignores the source test name, and recon JSON retains
   its existing shape. Tests, lint, and build passed.
5. Approved direction: use a versioned result artifact and a project-specific
   check catalog. Vesper is the first producer. The Specter core is shared
   across project IDs and does not depend on Jest.
6. Internal processing slice: `results.Decode` reads an artifact,
   `modules.NewRegistry` binds classifiers to its project, and `report.Build`
   classifies results and produces a JSON-ready report. Tests exercise two
   synthetic projects with different policies for the same finding key.
   Verified with `go test -count=1 ./...`, `golangci-lint run`, and
   `go build ./...`.
7. The Vesper Jest reporter exports three existing defensive checks across
   `auth`, `authz`, and `ws`. See Vesper's
   `docs/design/2026-12-01-specter-results-design.md` for the exporter command.
   Import its output with `specter report import <results.json> catalogs/vesper.yaml`.
   Verified against three Vesper E2E suites (21 tests) on a disposable
   local database. The imported report was complete with three passes.
   The database containers and volumes were removed after the run.
8. Vesper's exporter and its supporting files are local. Vesper ignores
   the standalone Specter files, while its existing test and ESLint files
   continue to be tracked. Specter can develop step 5 using synthetic
   artifacts and the existing imported reports.

### Internal result contract v1

- Envelope: `schema_version: 1`, `project_id`, `state` (`complete` or
  `incomplete`), and a `results` array. Use a stable project ID that matches
  the catalog. Keep input to one UTF-8 JSON document up to 4 MiB.
- Result: `module`, `check_key`, `operation`, `resource`, `outcome`, and
  `test` with repository-relative `file` and a single-line source test
  `name` of up to 256 printable Unicode characters. Use an
  uppercase HTTP method with a route template (`{param}` for dynamic
  segments), or a Socket.IO direction with an event name. Keep test
  references static and omit credentials, raw logs, and runtime data.
- Record one result per finding key. Outcomes are `pass`, `violation`,
  `error`, and `skipped`. Reserve `violation` for an explicit security
  assertion. Test setup, including intentional grants, stays outside
  the result inventory.
- Catalog: one YAML document up to 1 MiB with `schema_version: 1`,
  `project_id`, and a `checks` array. Each check has `module`, `check_key`,
  `operation`, `resource`, `severity`, `impact`, and `fix`.
  The import command requires matching project IDs and exactly one catalog
  entry for each imported key. It writes the report as JSON to stdout.
- The report carries the project ID, run state, findings, error diagnostics,
  and `coverage` (finding ID to outcome, including passes and skips).
  Compare reports only within the same project ID. A complete run with
  an explicit pass for an ID can establish a fix. Absent IDs, errors,
  and skipped checks leave prior findings unverified.
- In an imported report, `repro` points to the defensive source test and
  every finding starts as `suspected`. The ID is the same SHA-256 over
  length-prefixed module, check key, operation, and resource, with the
  existing version byte. Test renames and project IDs do not affect it.

## Step 5 - reporting, confirmation, and diff

The offline baseline diff, repeat-run confirmation, and Markdown output
are implemented.

### Baseline diff

- Run `specter diff old.json new.json` with two local v1 or v2 reports for the
  same project. It validates finding IDs and report coverage, then writes
  `project_id` and an ID-sorted `changes` array of `{id, status}` entries to
  stdout. Findings present in both reports are `open`.
- A current violation is `regressed` when a complete baseline recorded an
  explicit pass for that ID. A violation absent from the baseline findings
  is otherwise `new`.
- A baseline finding is `fixed` when a complete current report records an
  explicit pass. A skipped, errored, missing, or otherwise inconclusive
  result leaves it `unverified`.
- CLI tests cover all transitions, incomplete runs, malformed and
  contradictory reports, and large v1 reports with repeated catalog text.

### Repeat-run confirmation

- Result artifacts and reports v2 add `run_id` and `fixture_id` as lowercase
  UUID v4 strings and `clean_start` as a Boolean. The launcher allocates the
  run ID per invocation and the fixture ID after provisioning a fresh
  disposable fixture. Reuses must carry the original fixture ID. Specter
  relies on the test producer for these assertions. A complete v2 run
  records only passes and violations.
- `specter report confirm <first-results.json> <repeat-results.json> <catalog.yaml>`
  writes the repeat report. A repeated violation is `confirmed` when both
  artifacts are complete v2 runs for the same project with distinct run and
  fixture IDs and `clean_start: true`. The report records both sets of IDs.
  A reused run or fixture ID fails confirmation. Legacy, incomplete, and
  unclean runs leave repeat violations `suspected`. A passing repeat has no
  finding for that check.
- `report import` keeps findings `suspected` and preserves the artifact version
  and provenance. The existing Vesper exporter emits v1. Synthetic v2
  fixtures cover confirmation until Vesper's launcher supplies provenance.

### Markdown output

- `specter report markdown <report.json>` validates a local v1 or v2 report
  with the same decoder as `diff` and writes Markdown to stdout. Output
  includes the run state, coverage counts, findings, and diagnostics.
  Findings and diagnostics are sorted by ID. Imported field values are
  rendered as single lines of escaped text.
- CLI tests cover empty v1 reports, v2 confirmation status, stable ordering,
  unsafe markup, diagnostics, and invalid reports with empty stdout. The
  saved Vesper v1 report rendered three passes and no findings.
- Verified with `go test -count=1 ./...`, `golangci-lint run` (0 issues), and
  `go build ./...` on 2026-12-01. The Docker-gated test and live Vesper
  confirmation were not run. Vesper's producer still emits v1.

## Recon backlog

Recon misses 4 Vesper Socket.IO handlers (agreed as a known gap, not a
blocker):

- `callUser`: the client calls `socket.timeout(10_000).emitWithAck('callUser', ...)`
  (`client/src/hooks/useWebRTC.ts` in Vesper); `emitRe` in
  `internal/recon/jsextract.go` only matches `.emit(`. Cheap fix: also match
  `emitWithAck`.
- `sendFriendRequest`, `respondFriendRequest`, `unpinMessage`: server
  `@SubscribeMessage` handlers with no client caller. A bundle scan cannot
  see them; the `ws` module needs another source, e.g. a profile list of
  known server events.

## Resilience testing backlog

Schedule this after step 5 so Specter can compare results across runs.
Vesper is the first producer. Reuse the project catalog and defensive
result format for other projects.

1. Done: import Vesper's existing registration rate-limit test under
   `registration-rate-limit`. A passing test observes the expected `429`.
   An accepted over-limit registration is a violation, and other unexpected
   responses are errors. The exporter still emits v1 and runs locally in
   Vesper.
   - Verified on 2026-12-01: five reporter tests and 21 E2E tests across
     three suites passed. Vesper's typecheck, lint for the edited server
     files, and build passed. The disposable Postgres fixture was removed.
   - `reports/specter-vesper-429-c36d5eb500ac/` holds the local v1 artifact
     and imported JSON and Markdown reports (four passes, zero findings).
     A synthetic violation rendered as a medium, suspected finding.
     Specter tests, lint (0 issues), and build passed.
   - Remaining: verify recovery after the rate-limit window. Any requests
     issued by Specter use its existing loopback, audit, rate, request
     budget, and duration controls.
2. Record recovery checks from disposable test fixtures. Verify the
   expected timeout or error when a stub dependency is unavailable, then
   verify that health and a normal request recover after it becomes available.
3. Keep routine capacity benchmarks in a separate disposable test
   environment. Consider a read-only import of aggregate latency, error
   rate, and recovery time into Specter once the baseline workflow is in
   place. Treat capacity metrics as observations and use explicit project
   assertions for findings.

## Small things noticed

- `README.md` is committed as UTF-16 LE with BOM (all other files are
  ASCII/UTF-8). Renders on GitHub, but grep/diff tools handle it badly.
  Ask the owner before converting.
- `AGENTS.md` repeats `CLAUDE.md` plus agent notes; if you change project
  rules in one, mirror them in the other.

## Routine that worked

To see CI before touching `main`, the owner pushes to a temporary branch,
opens a PR, waits for green, pushes `main`, deletes the branch. GitHub then
shows the PR as merged (same head commit); that is harmless.
