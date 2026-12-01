# Handoff: current state and next step

Last updated 2026-12-01. Update this file at the end of each step.

## State

- Steps 1-3 of the build order (see `AGENTS.md`) are done at `5100248` on
  `origin/main` as tracked locally. CI green (Go 1.26.x + stable, lint) per
  the previous handoff. The local head before this update was the docs-only
  commit `fc5c584`.
- Baseline re-checked 2026-12-01: `go test ./...` passed in all 10 packages,
  `golangci-lint run` reported `0 issues`, and the CLI built successfully.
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
  stand torn down after the run).

## What step 4 builds on

- `internal/knowledge`: surface (pages, endpoints, WS events), actors with
  masked secrets, notes. Actor `Grants` with `intentional_test_setup: true`
  mark roles Specter granted itself (e.g. global admin via psql). **Never
  report those as findings.**
- `internal/actors`: attacker, victim, bystander (promoted to `global_admin`
  via psql), anonymous; each with its own `scope.Client` and cookie jar.
- `profiles/vesper.yaml`: registration is throttled to 3/min/IP, so keep at
  most three registered actors.
- Not built yet: the `Module` interface, `internal/modules/`, `playbooks/`,
  `internal/planner`, `internal/report`.

## Next: step 4 - `auth` / `authz` / `ws` modules

Do this in order:

1. Done: checked history, status, tests, lint, and build.
2. Done: ran full `specter recon -c targets/vesper.yaml` on the disposable
   Vesper stand and verified teardown.
3. Agreed direction: Vesper's defensive tests verify its security rules.
   Specter consumes test results for classification, reporting, and diffing.
4. First internal slice: `knowledge.Store` records findings by module, check
   key, operation, and resource. It provides ID-sorted snapshots. The
   draft SHA-256 ID ignores the source test name, and recon JSON retains
   its existing shape. Tests, lint, and build passed.
5. Next design decision: approve the test-result input contract, `Module`
   interface and registration, and the published finding schema and ID.
   Use synthetic test results to develop the adapter and module processing.

## Backlog to raise while planning step 4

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
