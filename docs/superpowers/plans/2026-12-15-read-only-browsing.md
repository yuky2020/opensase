# Read-only browsing Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let an admin open domains and web categories in read-only mode on the Edge's inspected path: only GET/HEAD/OPTIONS, no WebSocket, no file downloads, fail-closed by default when the host cannot be inspected.

**Architecture:** A new `WebPolicy.ReadOnly` contract field is compiled in `pkg/policy` into a host matcher exposed as `(*Compiled).ReadOnly(host)`. The Edge enforces it at three points: the hostname stage (`Filter.hostDecision`, flows that will not be intercepted), the request stage (`webFlow.handle`), and the response stage (`webFlow.scanDownload`). The Control Plane validates the categories; the admin UI gets a card.

**Tech Stack:** Go 1.27 (`net/http`, `httputil.ReverseProxy`), Flutter admin app (`clients/admin`).

**Spec:** `docs/superpowers/specs/2026-12-15-read-only-browsing-design.md`

## Global Constraints

- Never call it "browser isolation" anywhere (code comments, UI, docs, CHANGELOG). Name: "read-only browsing".
- Contract change limited to `ReadOnly ReadOnlyPolicy` in `WebPolicy` plus the `ReadOnlyPolicy` type (approved 2026-12-15). No change to `pkg/api/types.go`, `mobile/api.go`, `pkg/pqsession`.
- Allowed methods: exactly `GET`, `HEAD`, `OPTIONS`. Any request with an `Upgrade` header, or a body, is blocked.
- Rule IDs: `readonly:domain:<pattern>`, `readonly:cat:<category>`, `readonly:uninspected`, `readonly:download`.
- Limits: `ReadOnly.Domains` + `ReadOnly.Except` at most 1000 patterns each; `ReadOnly.Categories` at most 256.
- `ReadOnly` non-empty requires `Inspect: true`; a pattern in both `ReadOnly.Domains` and `Bypass` is rejected.
- Default fail-closed; `FailOpen: true` allows and records with action `allow`, rule `readonly:uninspected`.
- Go: gofmt, go vet, `-race`, table-driven tests, `log/slog`. No `go mod tidy`.
- agy only for Tasks 5 and 6 files; review every file it writes.

## Review Focus

1. A `POST` with `Content-Length: 0` or a `GET` with a body: blocked (body on a read-only host is never forwarded). Test in Task 3.
2. Method in lower case (`post`) or an unknown token (`PROPFIND`): blocked. Test in Task 3.
3. HTTP/2 request to a read-only host: same decisions as HTTP/1.1. Test in Task 3 (`newInspectFixtureH2`).
4. A read-only host on TCP 8443 (TLS, not intercepted): blocked fail-closed, allowed with `FailOpen`. Test in Task 4.
5. A host both in a blocked category and in `ReadOnly.Categories`: blocked by the category, never read-only. Test in Task 4.

---

### Task 1: Contract field and compile/validate in `pkg/policy`

**Files:**
- Modify: `pkg/policy/types.go` (in `WebPolicy`, after `Malware`; new type after `MalwarePolicy`)
- Modify: `pkg/policy/web.go` (`compiledWeb`, `compileWeb`, `HasWebRules`, new accessors)
- Modify: `pkg/policy/evaluate.go:348` (the condition that compiles `Web`)
- Test: `pkg/policy/web_test.go`

**Interfaces:**
- Produces:
  - `type ReadOnlyPolicy struct { Domains, Categories, Except []string; FailOpen bool }` with JSON `domains`, `categories`, `except`, `failOpen` (all `omitempty`), field `ReadOnly ReadOnlyPolicy \`json:"readOnly,omitzero"\`` — text exactly as in the spec.
  - `func (c *Compiled) ReadOnlyDomain(host string) (pattern string, ok bool)` — first matching `Domains` pattern, false if `Except` matches.
  - `func (c *Compiled) ReadOnlyCategories() []string` — clone, sorted as given.
  - `func (c *Compiled) ReadOnlyExcept(host string) bool`
  - `func (c *Compiled) ReadOnlyFailOpen() bool`
  - `HasWebRules()` also true when any `ReadOnly` list is non-empty.

- [ ] **Step 1: Write failing tests** `TestReadOnlyPolicy` (table): `Domains: ["*.example.com"]`, `Except: ["ok.example.com"]` → `ReadOnlyDomain("a.example.com") == ("*.example.com", true)`, `ReadOnlyDomain("ok.example.com")` false, `ReadOnlyDomain("other.org")` false; nil `Compiled.web` → false. `TestReadOnlyValidation` (table, `Compile` error field): readOnly without inspect → `web.readOnly`; bad pattern → `web.readOnly.domains[0]`; bad category name → `web.readOnly.categories[0]`; same pattern in `Bypass` and `ReadOnly.Domains` → `web.readOnly.domains[0]`; 1001 domains → `web.readOnly.domains`; 257 categories → `web.readOnly.categories`. JSON round-trip of a full `ReadOnlyPolicy`.
- [ ] **Step 2:** `go test ./pkg/policy -run 'ReadOnly' -race` → FAIL (undefined).
- [ ] **Step 3: Implement.** Add the type and field. `compiledWeb` gets `roDomains []compiledPattern`-like storage: keep a `domainSet` built with `buildSet(d, d, field)` per pattern so the matching pattern is returned (follow how `buildSet` stores `value`), `roExcept domainSet`, `roCats []string`, `roFailOpen bool`. Bypass overlap: compare normalized pattern strings. Extend the compile condition at `evaluate.go:348` with the `ReadOnly` lists.
- [ ] **Step 4:** `go test ./pkg/policy -race && go vet ./pkg/policy` → PASS.
- [ ] **Step 5: Commit** `feat(policy): read-only browsing policy (WebPolicy.ReadOnly)`.

### Task 2: Edge category lookup for read-only

**Files:**
- Modify: `internal/edge/categories.go` (`wantedCategories`, new `readOnlyHost`)
- Test: `internal/edge/categories_test.go`

**Interfaces:**
- Consumes: Task 1 accessors.
- Produces: `func (e *Edge) readOnlyHost(c *policy.Compiled, host string) (rule string, ok bool)` — returns `readonly:domain:<pattern>` or `readonly:cat:<category>`; false when `ReadOnlyExcept(host)`. Does **not** honour `DNSAllows` (spec). Category lookup: `cs.db.Lookup(host, c.ReadOnlyCategories())`.

- [ ] **Step 1: Failing tests** `TestReadOnlyHost` (table): domain match, category match (fixture DB with `gambling`), except wins, no categories loaded → false for category-only policy; `TestWantedCategoriesReadOnly`: a device with `Categories: ["adult"]` and `ReadOnly.Categories: ["gambling"]` → `["adult","gambling"]`.
- [ ] **Step 2:** `go test ./internal/edge -run 'ReadOnly|Wanted' -race` → FAIL.
- [ ] **Step 3:** Implement; `wantedCategories` adds `c.ReadOnlyCategories()` to the union.
- [ ] **Step 4:** tests PASS.
- [ ] **Step 5: Commit** `feat(edge): read-only host lookup`.

### Task 3: Request and response enforcement on the inspected path

**Files:**
- Modify: `internal/edge/inspect.go` (`webFlow.handle`, `webFlow.scanDownload`, new `readOnlyPage`)
- Test: `internal/edge/inspect_test.go`

**Interfaces:**
- Consumes: `readOnlyHost` (Task 2).
- Produces: `webFlow.ro string` (the rule, set once per connection in `serveHTTP` before serving; "" when not read-only). `func readOnlyPage(rw http.ResponseWriter, host, rule string)` writes 403 with the spec's text: `<host> is open in read-only mode: you can read it, but not send data or download files (rule <rule>). Ask your administrator if you need more.` (HTML-escaped).

- [ ] **Step 1: Failing test** `TestInspectionReadOnly` (table over HTTP/1.1 and HTTP/2 fixtures, policy `Inspect: true, ReadOnly.Domains: ["example.com"]`): GET `/` → 200; HEAD → 200; OPTIONS → 200; POST with body → 403 + record `readonly:domain:example.com`; POST `Content-Length: 0` → 403; PUT, DELETE, PATCH, PROPFIND → 403; GET with a body → 403; GET with `Upgrade: websocket` → 403 (HTTP/1.1 only); response `Content-Disposition: attachment` → 403 + record `readonly:download`; response `application/zip` → 403; response `text/html` → 200. Same requests to a host outside the policy → as today. Explicit `WebRule` allow for example.com does not lift it; explicit block still blocks with `url:` rule.
- [ ] **Step 2:** run → FAIL.
- [ ] **Step 3: Implement.** In `handle`, after the category URL check and before DLP: if `w.ro != ""` and (method not GET/HEAD/OPTIONS, or `r.Header.Get("Upgrade") != ""`, or `r.ContentLength != 0`, or `r.Body` not `http.NoBody` with unknown length) → `w.block(w.ro, path)` + `readOnlyPage`. In `scanDownload`, first: if `w.ro != "" && fileDownload(resp)` → close body, replace response with the read-only page (status 403), record `readonly:download`. Follow how `scanDownload` already replaces a response.
- [ ] **Step 4:** `go test ./internal/edge -race` → PASS.
- [ ] **Step 5: Commit** `feat(edge): enforce read-only browsing on inspected requests`.

### Task 4: Hosts that cannot be inspected

**Files:**
- Modify: `internal/edge/web.go` (`hostDecision`), `internal/edge/inspect.go` (`webConn` default branch)
- Test: `internal/edge/web_test.go`, `internal/edge/inspect_test.go`

**Interfaces:**
- Consumes: `readOnlyHost`, `ReadOnlyFailOpen`, `Inspects`.
- Produces: `func readOnlyIntercepted(c *policy.Compiled, flow policy.Flow, host string) bool` — true only for TCP to 443 with `c.Inspects(host)`, or TCP to 80.

- [ ] **Step 1: Failing tests** `TestHostDecisionReadOnly` (table): read-only host on TCP 443 inspected → no block; host in `Bypass`... (rejected by validation, so use a host bypassed by pattern `*.bank.example` with read-only category hit) → block `readonly:uninspected`; TCP 8443 → block; UDP 443 → existing `ruleQUIC` path unchanged; with `FailOpen` → no block and a record with action allow, rule `readonly:uninspected`; host in blocked category and read-only category → `cat:` block. In `inspect_test.go`, `webConn` splice branch with a read-only host → reset + record (defence in depth).
- [ ] **Step 2:** run → FAIL.
- [ ] **Step 3:** In `hostDecision`, after the category block and before `Evaluate`: `if rule, ok := f.e.readOnlyHost(c, flow.Domain); ok && !readOnlyIntercepted(c, flow, flow.Domain)` → block (or, `FailOpen`, record allow and continue). Same check in `webConn` before `spliceTo`.
- [ ] **Step 4:** `go test ./internal/edge -race && go vet ./...` → PASS.
- [ ] **Step 5: Commit** `feat(edge): fail-closed read-only for uninspected hosts`.

### Task 5: Control Plane validation and admin UI

**Files:**
- Modify: `internal/controlplane/categories.go` (`validateCategories(field string, names []string)`), `internal/controlplane/handlers.go:797` (also validate `tp.Web.ReadOnly.Categories` with field `web.readOnly.categories`)
- Test: `internal/controlplane/categories_test.go`
- agy: `clients/admin/lib/src/api/admin_models.dart` (`ReadOnlyPolicy` + `WebPolicy.readOnly`, JSON keys as the contract), `clients/admin/lib/src/ui/web_screen.dart` (a "Read-only browsing" card: domains, categories picker reusing the existing category list widget, exceptions, a switch "When a site cannot be inspected: block / allow", a warning when `inspect` is off), `clients/admin/lib/l10n/*.arb` strings, `clients/admin/test/` model round-trip test.

- [ ] **Step 1:** Failing Go test: unknown read-only category → 400 with field `web.readOnly.categories[0]`.
- [ ] **Step 2:** Implement; existing callers pass `"categories"`.
- [ ] **Step 3:** `go test ./internal/controlplane -race` → PASS. Commit `feat(controlplane): validate read-only categories`.
- [ ] **Step 4:** Write `.agy/prompts/readonly-admin-ui.md` (exact files above, no "isolation" wording, no commands), run `.agy/run.sh .agy/prompts/readonly-admin-ui.md /tmp/claude-1000/agy-readonly-admin-ui.log`, review the diff line by line.
- [ ] **Step 5:** `cd clients/admin && flutter analyze && flutter test` → clean/PASS; restore any regenerated l10n header that differs from main only by the local Flutter version. Commit `feat(admin): read-only browsing settings`.

### Task 6: Docs, e2e, CHANGELOG

**Files:**
- agy: `docs/admin/web-read-only.md` (new admin page; how it works, limits: page code still runs on the device, data in URLs, non-HTTP traffic to the host's IP), `mkdocs.yml` nav, `CHANGELOG.md` (Unreleased → Added), `docs/adr/0057-remote-browser-isolation.md` status line after PR #130 is merged (else a note in the PR).
- Me: `deploy/dev/e2e.sh` new section: read-only domain; GET 200; POST 403 with "read-only mode" in the body; download 403.

- [ ] **Step 1:** agy prompt `.agy/prompts/readonly-docs.md`, run, review.
- [ ] **Step 2:** Add the e2e section; run the full e2e on a clean dev stack → 0 FAIL.
- [ ] **Step 3:** `go test -race ./...`, `golangci-lint run`, `make sectest-unit` → clean.
- [ ] **Step 4: Commit** `docs: read-only browsing`; ask the lead before pushing / opening the PR.

---

## Revision R (2026-12-15): read-only as an outcome

The lead approved replacing `WebPolicy.ReadOnly` with an outcome model (spec "Contract change",
revised). Enforcement code and its tests stay; what decides "this request/host is read-only"
changes. Tasks 1–6 above are done; these replace their policy-facing parts.

### Task R1: contract and `pkg/policy`

- Remove `ReadOnly`/`ReadOnlyPolicy` and `pkg/policy/readonly.go` accessors `ReadOnlyDomain`,
  `ReadOnlyExcept`, `ReadOnlyFailOpen`; keep `ReadOnlyCategories() []string` (now from
  `CategoryRules` with action readonly).
- Add `ActionReadOnly`, `ActionIsolate` (reserved), `WebPolicy.CategoryRules []CategoryRule`,
  `WebPolicy.FailOpenUninspected`, schema entries.
- `compileWeb`: rule action allow|block|readonly; isolate → "not supported yet"; readonly rule
  or category rules require inspect; readonly rule domain identical to a Bypass pattern rejected;
  category rules: valid name, not `unknown`/`newly-registered`, action readonly, no duplicates,
  ≤256.
- New: `(c) ReadOnlyRule(host) (id string, ok bool)` — first readonly URL rule whose domains
  match host; `(c) HostRule(host) (Action, id string, ok bool)` — first URL rule for the whole
  host (no paths, no methods) matching host; `(c) FailOpenUninspected() bool`;
  `HasWebRules` true with category rules.
- Tests: `TestReadOnlyPolicy`, `TestReadOnlyValidation`, `TestReadOnlyJSON` rewritten for the
  new fields; `WebDecide` returns `readonly` for a readonly rule.

### Task R2: Edge

- `readOnlyHost(c, host)`: readonly rule → `readonly:url:<id>`; else a host-wide rule with
  another action → not read-only; else read-only category → `readonly:cat:<cat>`.
- `webFlow`: replace the per-connection `ro` with `readOnlyFor(r) string`: `WebDecide` readonly
  → `readonly:url:<id>`; allow → ""; no match → category (`readonly:cat:`); used by `handle`
  and `scanDownload`.
- Fail-open: `c.FailOpenUninspected()`.
- Tests: fixtures move to the new fields; `/ok` POST with an earlier allow rule now passes
  (URL rules win); a host-wide allow rule exempts a read-only category.

### Task R3: Control Plane, admin UI, docs, e2e

- `validateCategories("web.categoryRules", names of CategoryRules)`.
- agy: admin model (`CategoryRule`, `categoryRules`, `failOpenUninspected`, `readonly` in the
  rule action menu), web screen (category outcomes card, fail-open switch in the inspection
  card), strings, model test; docs and CHANGELOG to the new names and rule IDs.
- e2e policy: `rules: [{id: "e2e-ro", domains: ["example.com"], action: "readonly"}]`.
