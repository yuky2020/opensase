# Client updates, part 3: client core, desktop service and app — implementation plan

**Goal:** a Windows device acts on an administrator's update request: the user sees it, can wait up
to the deadline, then the service installs it and reports how it ended. Linux joins with part 4,
which only adds an `Updater`.

**Architecture:** the client core refreshes `/v1/edges` soon after a new snapshot and sends status
reports. `internal/desktop` keeps the request's state on disk and decides when to install. The
Flutter app shows the request and the deadline.

**Spec:** [design](../specs/2026-12-24-client-updates-from-console-design.md)

**How it is carried out:** Antigravity writes the code, Claude reviews every file and runs the tests.

## Global constraints

- Deadline: first seen + `postponeHours`, clamped to 0..24. A first-seen time in the future counts as
  now.
- At most 3 attempts per request, 6 hours apart; then the request is failed and nothing starts by
  itself. "Update now" always works.
- The signature, tag and version checks of `internal/selfupdate` do not change.
- Never log or report URLs with credentials: errors come from `selfupdate`, already cleaned.
- The state file is written before the installer starts.

## Task 1: client core (`mobile/`)

- `mobile/update.go`: `func (e *Engine) ReportUpdate(statusJSON string) error` parses an
  `api.ClientUpdateStatus`, keeps the newest one and returns without network access.
- A loop in the running tunnel sends the newest status to `POST /v1/update-status` at start and after
  each change; it retries with `backoff{30 s, 15 min}`. On 404 or 405 (older Control Plane) it stops
  until the next start.
- `edgesLoop` also refreshes after a new snapshot: random delay 0 to 30 s, and at least 1 minute
  after the previous refresh. The hourly refresh stays.

## Task 2: desktop service (`internal/desktop`)

- `updaterequest.go`: state file `update-request.json` in `Config.StateDir`:

```go
type updateRequestState struct {
	RequestID   string    `json:"requestId,omitempty"`
	FirstSeen   time.Time `json:"firstSeen,omitzero"`
	Attempts    int       `json:"attempts,omitempty"`
	LastAttempt time.Time `json:"lastAttempt,omitzero"`
	LastError   string    `json:"lastError,omitempty"`
	Installing  string    `json:"installing,omitempty"` // version whose installer was started, "" if none
}
```

- Every start of an update (user, window, deadline) goes through one function, which counts the
  attempt, saves the state and then calls `Updater.Run`.
- At daemon start: `Installing` set and the current version equal or newer: report `done`; older:
  report `failed`, "the installer did not finish".
- An installer still "installing" after 15 minutes in the same process counts as failed.
- The check runs every minute. `GET /v1/update` gains
  `"request":{"id","installBy","attempts","failed"}`.
- Reports: `idle` or `waiting` at start and when the request changes, then each phase while
  installing. `canInstall` is true only with an `Updater` and a release build.

## Task 3: app (`clients/mobile/lib`)

- The update notice shows a request with its deadline, **Update now** and **Later** (hides it for
  4 hours, but never in the last hour). A normal notice keeps **Dismiss**.

## Review focus

- State file missing, empty, truncated or from the future: treated as no state, never a crash.
- Request cancelled while the device waits: nothing is installed.
- Request replaced by a new one: attempts and deadline start again.
- Device offline at the deadline: the attempt fails, is counted and retried after 6 hours.
- Two starts at once (user and deadline): one run.
