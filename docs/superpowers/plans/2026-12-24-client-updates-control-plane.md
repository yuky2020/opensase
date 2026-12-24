# Client updates, part 2: Control Plane — implementation plan

**Goal:** a tenant admin can request an update for chosen devices, devices receive it and report
how it ended.

**Architecture:** two new tables hold the open request and the last report of each device. A request
issues a new snapshot for its devices, which wakes their long-poll; the request itself travels in
`GET /v1/edges`. A device reports on `POST /v1/update-status`.

**Tech stack:** Go, SQLite and PostgreSQL, chi.

**Spec:** [design](../specs/2026-12-24-client-updates-from-console-design.md)

**How it is carried out:** Antigravity writes the code, Claude reviews every file and runs the tests.

## Global constraints

- Types are in `pkg/api/types.go` and are not changed by the tasks.
- Requests expire after 30 days (`clientUpdateRequestTTL`); `postponeHours` is 24; at most 500
  devices per call; `error` at most 200 bytes.
- Only tenant admins and the super-admin change requests; every tenant role reads them.
- A device certificate can only report for its own device. A tenant never sees another tenant's data.

## Task 1: store

**Files:** create `pkg/store/clientupdaterequests.go` and its test; modify `copy.go`, `privacy.go`.
Migrations `0039` are written.

```go
type ClientUpdateRequest struct {
	ID, TenantID, DeviceID, Version, RequestedBy string
	CreatedAt, ExpiresAt time.Time
}
func (s *Store) PutClientUpdateRequests(ctx context.Context, reqs []ClientUpdateRequest) error // one transaction, upsert by device
func (s *Store) ClientUpdateRequest(ctx context.Context, deviceID string, now time.Time) (ClientUpdateRequest, error) // ErrNotFound if none or expired
func (s *Store) ClientUpdateRequests(ctx context.Context, tenantID string, now time.Time) (map[string]ClientUpdateRequest, error) // by device ID
func (s *Store) DeleteClientUpdateRequest(ctx context.Context, tenantID, id string) (deviceID string, err error) // ErrNotFound
func (s *Store) DeleteExpiredClientUpdateRequests(ctx context.Context, now time.Time) (int64, error)
func (s *Store) SetClientUpdateStatus(ctx context.Context, tenantID, deviceID string, st api.ClientUpdateStatus, at time.Time) error
func (s *Store) ClientUpdateStatus(ctx context.Context, deviceID string) (api.ClientUpdateStatus, error) // ErrNotFound
func (s *Store) ClientUpdateStatuses(ctx context.Context, tenantID string) (map[string]api.ClientUpdateStatus, error)
func (s *Store) DevicePostures(ctx context.Context, tenantID string) (map[string]api.DevicePosture, error) // in posture.go
```

Tests on both engines: replace, expiry boundary, wrong tenant, erasure by `EraseUser`, export.

## Task 2: endpoints

**Files:** create `internal/controlplane/clientupdaterequests.go` and its test; modify `server.go`
(routes), `clientupdates.go`, `handlers.go`, `posture.go`, `connector.go` (user export), housekeeping.

- Create: validates everything before it writes. Unknown or revoked device, no devices, more than 500
  or an invalid version: 400, nothing stored. Devices that already run the version are returned in
  `upToDate` and get no request.
- After a create or a cancel, `compileDevices` for the devices concerned.
- `GET /v1/edges`: an open request replaces version and release URL and adds `request`. It is left
  out when the device already runs the version.
- A posture report with a version equal to or newer than the request's closes the request.
- Status: phase must be known, version empty or semver, control characters removed from `error`,
  then cut at 200 bytes on a character boundary; `reportedAt` from the server clock.

Tests: roles, tenant isolation, wake-up of a waiting long-poll, closing, expiry, cancel, limits,
invalid reports, a connector or Edge certificate on the device endpoint.

## Task 3: `opensasectl`

`client-updates devices [-json]`, `client-updates request -device ID[,ID...] [-version V]`,
`client-updates cancel -id ID`, and their reference in `docs/reference/cli.md`.

## Review focus

- A device that runs `dev` or reported no version must not count as up to date.
- Two admins request at the same moment: one request per device remains, without an error.
- A device revoked after the request is not listed.
- An older client on `/v1/edges` ignores the new field.
- A long error text with multi-byte characters stays valid UTF-8.
