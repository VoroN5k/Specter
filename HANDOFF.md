# Handoff: current state and next step

Last updated 2026-12-01. Update this file at the end of each step.

## State

- Steps 1-3 of the build order (see `AGENTS.md`) are done and pushed to
  `main`, head `5100248`. CI green (Go 1.26.x + stable, lint).
- Baseline re-checked 2026-12-01 on the owner's machine: `go test ./...` all
  packages `ok`, `golangci-lint run` -> `0 issues`.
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

1. Verify nothing changed: `git log --oneline -3`, `git status`, tests, lint.
2. Run a full `specter recon -c targets/vesper.yaml` against the real Vesper
   stand once. It has not been run since the psql stdin change (only the
   throwaway-Postgres docker test covers `compose exec -T` + stdin). Report
   the result before designing on top of it.
3. **Design first, no code yet.** Propose and get approval for:
   - the `Module` interface shape and registration;
   - how modules record findings in knowledge (fields per `AGENTS.md`
     "Findings format");
   - the finding `id` stable-hash scheme (inputs, so the same issue keeps
     its id across runs for `specter diff`).
4. Then a short plan, then TDD against a fake loopback server.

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
