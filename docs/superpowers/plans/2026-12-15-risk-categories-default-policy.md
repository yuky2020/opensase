# Risk categories, destination enforcement and the default policy — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add the `newly-registered` and `unknown` web categories, apply every category outcome to the destination of every flow (not only DNS), and give new tenants a working default policy.

**Architecture:** The Control Plane downloads two lists (WhoisDS newly registered domains, CrUX top 1M) as leader-only jobs into the Store, builds a `newly-registered` category and an inverted `unknown` category (the "known" set) and serves them to Edges with the other categories. The Edge evaluates `unknown` as "not in the known set", applies category outcomes to the SNI/Host, the QUIC Initial SNI, the device's resolved name and listed IP addresses on the first packet of every flow, and treats nameless web flows as `unknown`. Tenant creation stores a default policy.

**Tech Stack:** Go 1.27 (stdlib crypto only: `crypto/aes`, `crypto/cipher`, `crypto/hkdf`), `golang.org/x/net/publicsuffix` (already a dependency), SQLite/Postgres migrations in `pkg/store/migrations`, Flutter admin app (`clients/admin`).

**Spec:** `docs/superpowers/specs/2026-12-15-risk-categories-default-policy-design.md`

## Global Constraints

- Category names: `newly-registered`, `unknown` (exact). `isolate` stays refused.
- NRD window: 30 days. NRD refresh: daily. CrUX refresh: check weekly (the list changes monthly).
- Default NRD URL: `https://www.whoisds.com//whois-database/newly-registered-domains/<base64("YYYY-MM-DD.zip")>/nrd`.
- Default CrUX URL: `https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/global/current.csv.gz`, CSV `origin,rank`.
- Both URLs are Control Plane flags; empty disables that download. OpenSASE ships no list data.
- `unknown` applies only when UT1 and the CrUX list are both loaded.
- Default policy firewall rule IDs start with `default-`; `defaultAction: block`, `allowUserRules: false`; DNS `redirectQueries: true`; web `inspect: false`, `blockECH: true`; categories `["newly-registered", "unknown"]`.
- Contract files: `pkg/policy/types.go` and `pkg/api/types.go` do not change. If one must, stop and add a `// CONTRACT-CHANGE-REQUEST:` comment.
- Never log keys or tokens; `log/slog`; `context.Context` for blocking work; table-driven tests; `go test -race` clean; `gofmt`, `go vet`, golangci-lint clean.
- agy writes only the admin strings, the docs pages and the infrastructure domain list draft; review every file it writes.

## Review Focus

1. A QUIC Initial with a ClientHello split over two or three packets, coalesced packets, a Version Negotiation or Retry, QUIC v2, or garbage on UDP 443: the Edge must find the SNI or give up cleanly (no panic, bounded memory), and a flow with no SNI found counts as nameless.
2. A flow to a public IP that the device never resolved, on TCP 443 with no SNI and on UDP 443: treated as `unknown` when the policy names it, and never `unknown` on other ports.
3. Private app names, forwarder zones, the tenant zone, the Control Plane, the Edge and the identity provider hosts are never `unknown`, on DNS and on the flow path.
4. Two Control Plane replicas build the same `unknown` and `newly-registered` categories (same ETag) from the Store.
5. A popular site's subdomain (`api.example.com` with `www.example.com` in CrUX) and a public-suffix host (`foo.github.io`) are classified by registrable domain.

---

### Task 1: Category DB — inverted category, IP entries, list parsers

**Files:**
- Modify: `pkg/categories/categories.go`, `pkg/categories/lists.go`
- Create: `pkg/categories/risk.go`, `pkg/categories/risk_test.go`, `pkg/categories/infra.txt` (embedded)
- Test: `pkg/categories/risk_test.go`, fuzz target in `pkg/categories/categories_fuzz_test.go`

**Interfaces:**
- Produces:
  - `const TypeKnown = "known"`: a category whose `Lookup` matches hosts **not** in its set. `Encode`/`Decode` carry the type.
  - `func ParseNRD(r io.ReaderAt, size int64) ([]string, error)`: domains of one WhoisDS daily zip.
  - `func NewCategory(name, title, typ string, domains []string) (*Category, error)`.
  - `func ParseCrUX(r io.Reader) ([]string, error)`: registrable domains (public suffix list) of the CSV origins, unique.
  - `func InfraDomains() []string`: the embedded list.
  - `func BuildKnown(db *DB, extra ...[]string) *Category` returns the `unknown` category (TypeKnown) whose set is every domain hash of every category in `db` plus `extra`.
  - `func (db *DB) LookupIP(a netip.Addr, names []string) (string, bool)`: exact match of the address text against IP entries.
- `Lookup(host, names)`: for a TypeKnown category, matches when the host has a dot, is not an IP literal, and neither the host nor its registrable domain nor any parent is in the set.

- [ ] Step 1: tests `TestKnownLookup` (host in set → no match; parent in set → no match; absent → match; bare IP, `localhost`, empty → no match), `TestLookupIP` (exact only, `1.2.3.4` does not match `2.3.4`), `TestParseNRD` (zip with CRLF, comments, upper case, duplicates), `TestParseCrUX` (`https://www.example.com` → `example.com`; `https://foo.github.io` → `foo.github.io`; ports and bad rows skipped), `TestEncodeKnown` round trip keeps the type. Run `go test ./pkg/categories -run 'Known|LookupIP|ParseNRD|ParseCrUX'` → FAIL (undefined).
- [ ] Step 2: implement in `risk.go`; zip and gzip input size limited (`maxListBytes`); `infra.txt` drafted by agy (OS update/push/telemetry/connectivity-check and major CDN registrable domains, one per line, comments with `#`), reviewed by me line by line.
- [ ] Step 3: run the tests → PASS; add `FuzzParseCrUX` and run 20 s.
- [ ] Step 4: commit `feat(categories): known-set category, IP entries, NRD and CrUX parsers`.

### Task 2: Policy — accept the two names

**Files:** Modify `pkg/policy/readonly.go`; Test `pkg/policy/readonly_test.go`

**Interfaces:** Produces: `newly-registered` and `unknown` valid in `web.categoryRules` (readonly) and in `Snapshot.Categories`; `isolate` still refused.

- [ ] Step 1: change `TestReadOnlyValidation`: the two names now pass with `readonly`; add a case that `isolate` is still refused. Run → FAIL.
- [ ] Step 2: remove the two names from `reservedCategories` (keep the map for future names, empty is fine, or delete it if unused — lint decides).
- [ ] Step 3: `go test ./pkg/policy` → PASS; commit `feat(policy): accept newly-registered and unknown categories`.

### Task 3: Control Plane — risk lists, built categories, validation, exempt hosts

**Files:**
- Create: `internal/controlplane/risklists.go`, `internal/controlplane/risklists_test.go`, `pkg/store/risklists.go`, `pkg/store/risklists_test.go`, migrations `pkg/store/migrations/0033_risk_lists.sql` and `pkg/store/migrations/postgres/0033_risk_lists.sql`
- Modify: `internal/controlplane/server.go` (Config `NRDURL`, `PopularURL`; loop), `internal/controlplane/lists.go` (`publishCategories` adds the two categories), `internal/controlplane/categories.go` (`validateCategories` accepts the two names without a loaded list), `internal/controlplane/snapshot.go` (exempt hosts), `cmd/controlplane/main.go` (flags `-nrd-url`, `-popular-url`, defaults from Global Constraints)

**Interfaces:**
- Consumes: Task 1 parsers, `BuildKnown`.
- Produces:
  - Store: `PutRiskList(ctx, name, day string, data []byte) error`, `RiskLists(ctx, name string, since string) ([]RiskList, error)`, `PruneRiskLists(ctx, name, before string) error`; `RiskList{Name, Day string; Data []byte}`; name is `nrd` or `popular`; data is the parsed domain list (newline-joined, gzip-compressed).
  - Leader job (in `singletonJobs`): NRD — download each missing day of the last 4, store, prune older than 30 days; popular — weekly, store as one row (day = fetch date), keep the latest.
  - Every replica (in the categories loop): read the Store, build `newly-registered` (NRD union of the last 30 days) and `unknown` (`BuildKnown` over UT1, NRD, built-in lists, popular, `InfraDomains()`), only when UT1 and popular are loaded; publish with a version derived from the Store rows so replicas agree.
  - Snapshot: when the tenant's categories or category rules name `unknown`, the snapshot's `DNS.AllowDomains` gets the Control Plane host, every Edge host and the tenant's OIDC/SAML IdP hosts (not stored in the tenant policy).
- [ ] Step 1: store tests (both dialects via `storetest`) for put, read since, prune → FAIL; implement; PASS.
- [ ] Step 2: `TestRiskListsBuild` (fake HTTP server: two NRD days and a CrUX file → `newly-registered` contains the domains, `unknown` lookup false for a CrUX subdomain and true for a random domain; no popular list → no `unknown` category), `TestRiskListsReplicasAgree` (two servers on one Store publish the same version), `TestRiskListsLimits` (oversize and non-public address refused, like blocklists), `TestValidateRiskCategories`, `TestSnapshotUnknownExemptHosts` → FAIL; implement; PASS.
- [ ] Step 3: `go test -race ./internal/controlplane ./pkg/store/...` → PASS; commit `feat(controlplane): newly-registered and unknown categories from daily lists`.

### Task 4: Default policy at tenant creation

**Files:** Create `internal/controlplane/defaultpolicy.go`, `internal/controlplane/defaultpolicy_test.go`; Modify `internal/controlplane/handlers.go` (`handleCreateTenant`)

**Interfaces:** Produces `func defaultTenantPolicy() api.TenantPolicy`, stored right after `CreateTenant`.

Rules (all `action: allow`, `log: false`, priorities 100..170 in this order): `default-web-tcp` TCP 80, 443; `default-web-quic` UDP 443; `default-email` TCP 465, 587, 993; `default-calls` UDP 3478–3481, 19302; `default-ntp` UDP 123.

- [ ] Step 1: `TestDefaultTenantPolicy` (fields of Global Constraints, the five rules, compiles with `policy.Compile`), `TestCreateTenantStoresDefault` (POST creates, GET policy returns it; existing tenants untouched) → FAIL; implement; PASS.
- [ ] Step 2: commit `feat(controlplane): default policy for new tenants`.

### Task 5: Edge DNS — `unknown` exemptions and CNAMEs

**Files:** Modify `internal/edge/dns.go`, `internal/edge/categories.go`; Test `internal/edge/riskcat_test.go`

**Interfaces:** Produces `func (e *Edge) categoryFor(c *policy.Compiled, d *device, name string, viaCNAME bool) (string, bool)`: like `category`, but `unknown` is skipped for private app names, forwarder zones and CNAME targets.

- [ ] Step 1: tests: random domain blocked `cat:unknown`; CrUX subdomain resolves; private app name and forwarder zone not `unknown`; a name whose CNAME is an unknown CDN host resolves; a CNAME into `newly-registered` is still blocked; DNS allow exempts → FAIL; implement; PASS.
- [ ] Step 2: commit `feat(edge): unknown category on DNS with tenant-name and CNAME exemptions`.

### Task 6: QUIC Initial SNI

**Files:** Create `pkg/peek/quic.go`, `pkg/peek/quic_test.go`; fuzz target in `pkg/peek/quic_test.go`

**Interfaces:** Produces `type QUICPeek struct{...}` with `func (q *QUICPeek) Add(datagram []byte) (sni string, r Result)` (`Found`, `NeedMore`, `NotFound`), holding at most 3 Initial packets and 8 KiB of CRYPTO data; QUIC v1 (RFC 9001 salt) and v2 (RFC 9369 salt); header protection and AEAD with stdlib `crypto/aes`, `crypto/cipher`, `crypto/hkdf`; CRYPTO frames reassembled by offset, then `parseClientHello` reused.

- [ ] Step 1: tests with captured Initials (the RFC 9001 Appendix A client Initial as a fixed vector, and Initials built in the test from a real `crypto/tls` ClientHello (as `clientHello` in `internal/edge/web_test.go`) encrypted with the same key derivation, split over packets as needed): single packet, split over two packets, out-of-order CRYPTO frames, coalesced packets, v2, Retry/VN → `NotFound`, truncated and garbage → `NotFound`, 4th packet → `NotFound`. Run → FAIL.
- [ ] Step 2: implement; `go test ./pkg/peek` → PASS; `FuzzQUICPeek` 60 s, no failures.
- [ ] Step 3: commit `feat(peek): SNI from QUIC Initial packets`.

### Task 7: Edge flows — destination enforcement

**Files:** Modify `internal/edge/filter.go`, `internal/edge/web.go`, `internal/edge/categories.go`, `internal/edge/state.go` (conn gets a `quic *peek.QUICPeek`); Test `internal/edge/riskcat_test.go`

**Interfaces:**
- Consumes: Task 5 `categoryFor`, Task 6 `QUICPeek`, Task 1 `LookupIP`.
- Produces:
  - First packet of every flow: if the destination address matches an IP entry of a blocked category → block `cat:<name>`.
  - UDP 443: the flow holds datagrams in `QUICPeek` (up to its limits); SNI found → `hostDecision`; not found → nameless.
  - Any other flow (UDP not 443, TCP whose first bytes carry no name): the device's resolved name (`snoop.lookup`) goes through the category outcome (block, read-only as uninspected, `unknown`).
  - Nameless flow to a public address on TCP 80/443 or UDP 443 → category `unknown` when the policy names it (`cat:unknown`), on other ports → no category.
  - Private and tenant addresses (RFC 1918, CGNAT, ZTNA, mesh, link-local) are never nameless-`unknown`.
- [ ] Step 1: tests through the packet filter (pattern of `TestFilterReadOnlyUninspected`): QUIC to a blocked SNI dropped; QUIC to a popular SNI passes; UDP 5000 to a resolved blocked name dropped; TCP 8443 plain bytes to a resolved blocked name dropped; TCP 443 no SNI to a never-resolved public IP dropped with `unknown` in the policy and passing without it; UDP 3478 to a never-resolved IP passes; IP entry blocked on any port; private address never `unknown` → FAIL.
- [ ] Step 2: implement; `go test -race ./internal/edge` → PASS; golangci-lint clean.
- [ ] Step 3: commit `feat(edge): apply category outcomes to the destination of every flow`.

### Task 8: Admin, docs, e2e

**Files:** Modify `clients/admin/lib/src/l10n/app_en.arb`, `app_it.arb`, the categories screen; `docs/admin/web-security.md` (categories section), `docs/admin/categories.md` if present, `CHANGELOG.md`, `deploy/dev/e2e.sh`; regenerate l10n and `dart format -l 120`.

- [ ] Step 1 (agy): strings and a short section per category on the categories page (what it is, data date, "not loaded yet" warning); docs: sources, terms to accept (WhoisDS, CrUX), flags, destination enforcement, nameless web flows, default policy table. I review every file.
- [ ] Step 2: e2e section: a new tenant gets the default policy; its device resolves and browses a popular site; a domain served by a test NRD file is blocked on DNS and on direct IP with SNI; a random never-categorised domain is blocked `cat:unknown`. Run the full e2e → 0 FAIL.
- [ ] Step 3: `flutter analyze`, `flutter test`, `go test -race ./...` → PASS; commit `docs+admin: risk categories and default policy`.
