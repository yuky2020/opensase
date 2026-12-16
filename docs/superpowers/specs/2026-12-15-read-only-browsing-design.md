# Read-only browsing — design

Status: approved by the lead on 2026-12-15 (fail-open/closed made a setting). Decision record: ADR-0057 (option D), PR #130.

## Intent

Users must be able to read risky or unknown sites without being able to hand them anything:
no credentials, no form data, no uploads, and no files coming back.

This is **not** browser isolation and must never be presented as such (UI, docs, release notes,
marketing): page code still runs on the user's device. Remote browser isolation (pixel
streaming, ADR-0057 option A) is a separate, later feature with its own design; nothing here
may make it harder.

## Goals

- An admin can give URL rules and web categories the **read-only** outcome.
- On a read-only host, only reading works: `GET`, `HEAD` and `OPTIONS` go through. Everything
  else (form posts, logins, uploads, API writes) gets a block page that explains read-only mode.
- File downloads from a read-only host are blocked, whatever the file type.
- WebSocket upgrades to a read-only host are blocked (they carry data out once open).
- The admin sees which rule blocked what in the existing web logs.

## Non-goals

- Protection against browser exploits that run on page load. That needs option A.
- Stopping data sent out in URLs (query strings, path) with `GET`. Documented as a limit.
- The "unknown" and "newly-registered" categories: the names are reserved now and arrive with
  remote browser isolation (the Edge cannot tell "in no category" today, and newly registered
  needs a data source).
- Read-only on the device without the Edge (the device has no TLS inspection).

## Anti-goals

- A read-only host that is silently reachable but **not** read-only. When the Edge cannot apply
  read-only mode (host bypassed, no SNI), it blocks the host by default (fail-closed). The admin
  can choose fail-open (`FailOpenUninspected`); the flow is then logged as such.
- Any classic-TLS path or a new trust anchor: read-only rides on the existing inspection
  (ADR-0018) and its tenant CA.

## Approaches considered

| | Approach | Trade-off | Verdict |
|---|---|---|---|
| D | Read-only on the inspected path (this design) | Small, no new component; does not stop page-load exploits | **Chosen for 1.1** |
| A | Pixel streaming from a separate isolation node | Real isolation; 2–3 months, new component | Next step, separate design |
| C | Isolated browser on the Edge | Breaks the Edge sizing (ADR-0037) and widens the blast radius | Rejected |
| B | DOM reconstruction | Large, fragile, closed-source state of the art | Rejected |

The lead picked D, with A to be designed next.

## Contract change (approved by the lead, 2026-12-15; revised the same day)

Read-only is an **outcome** of the URL filtering policy, next to allow and block, so that remote
browser isolation can later add `isolate` the same way (the lead's model: "allow, block or
isolate" per URL rule and per category). The first version (a separate `WebPolicy.ReadOnly`
section) was replaced before any release.

`pkg/policy/types.go`:

```go
// ActionReadOnly: read-only browsing on the inspected path (web rules and category rules only).
ActionReadOnly Action = "readonly"
// ActionIsolate is reserved for remote browser isolation; not accepted yet.
ActionIsolate Action = "isolate"

// In WebPolicy:
// CategoryRules give web categories (ADR-0022) an outcome on the inspected path other than
// block (Snapshot.Categories still blocks): readonly. The names "unknown" and
// "newly-registered" are reserved and not accepted yet.
CategoryRules []CategoryRule `json:"categoryRules,omitempty"`
// FailOpenUninspected lets a host whose outcome needs inspection (readonly) through,
// unrestricted and logged, when the Edge cannot inspect it. Default false: blocked.
FailOpenUninspected bool `json:"failOpenUninspected,omitempty"`

type CategoryRule struct {
    Category string `json:"category"`
    Action   Action `json:"action"` // readonly
}
```

`WebRule.Action` accepts `allow`, `block` and `readonly`. Firewall rules keep `allow`, `block`
and `ask`. `Snapshot.Categories` (released in 1.0) is unchanged. No change to
`pkg/api/types.go`, `mobile/api.go` or `pkg/pqsession`.

## Behaviour

**Precedence.** URL rules win over categories: they are matched in order and the first match
decides (an `allow` rule exempts a host or path from a read-only category). With no matching
URL rule, the most restrictive category outcome applies: block (DNS and hostname, as today) >
readonly. Rule IDs: `readonly:url:<ruleId>`, `readonly:cat:<category>`.

**Host level** (used where only the host is known: hostname stage, uninspected flows). A host is
read-only when a `readonly` URL rule's domains match it (whatever its paths and methods), or
when it is in a read-only category and no URL rule for the whole host (no paths, no methods)
matches it first with another action.

**Order on the inspected path** (`webFlow.handle`), after the host-mismatch check:

1. URL rules (`WebDecide`): `block` blocks; `readonly` makes the request read-only; `allow`
   lets it through (no category outcome).
2. Category URL blocks (unchanged).
3. No URL rule matched: a read-only category of the host makes the request read-only.
4. Read-only request: method not in {GET, HEAD, OPTIONS}, an `Upgrade` header, or a body → 403
   read-only page.
5. DLP and malware on the body (unchanged).

On the response the same decision is taken again for the request; for a read-only request,
`readOnlyDownload(resp)` (an attachment, or a file opened as a page by `Sec-Fetch-Dest`; data
the page fetches such as `+json`/`+xml`, WebAssembly and streaming manifests passes) replaces
the response with the read-only page, rule `readonly:download`.

**When the Edge cannot apply it**: a flow to a read-only host (host level) that will not be
inspected is blocked with rule `readonly:uninspected`, or with `FailOpenUninspected` allowed and
recorded with action `allow` and the same rule. The Edge checks the name on the first packet
(from the device's DNS lookups through the Edge), on the first bytes (SNI or Host; with none,
the DNS name), and on the inspection listener. Inspected means TCP 443 to a host not in
`Bypass`, or TCP 80.

**Categories.** `wantedCategories` takes the union of `Categories()` and the category-rule
categories, so the Edge loads them. A read-only category is not added to the DNS or hostname
block.

**Validation** (`policy.Validate` and the Control Plane): a `readonly` URL rule or any category
rule requires `Inspect: true`; `isolate` and the reserved category names are refused ("not
supported yet"); at most 256 category rules, no duplicate category; category names must exist in
the loaded list (as for `Categories`). A `readonly` rule domain identical to a `Bypass` pattern
is rejected.

**Block page.** Same page as today, new text: "`<host>` is open in read-only mode: you can read
it, but not send data or download files (rule …). Ask your administrator if you need more."

**Logs.** The existing web flow record, action `block`, rule as above. No body, no query string.

**Devices.** Validate the field and ignore it (as for the rest of `Web`).

**Admin UI** (`clients/admin`, web screen): "Read-only" in the action menu of URL rules; a
"Category outcomes" card listing read-only categories (one per line); the "Allow sites that
cannot be inspected" switch next to the inspection settings; a warning when a read-only outcome
is set and inspection is off.

## Security notes

- Fail-closed by default at every point where read-only cannot be enforced; fail-open only when
  the admin sets it, and every such flow is logged.
- `GET` can still carry data in URLs; `OPTIONS` carries no body the Edge forwards (requests
  with a body other than GET/HEAD are blocked anyway: the Edge rejects any body on a read-only
  host, whatever the method).
- HTTP/2 and HTTP/1.1 both go through `webFlow.handle`; no other code path reaches upstream.
- Method matching is on `r.Method` as parsed by `net/http` (case-sensitive, standard tokens);
  an unknown method is blocked.

## Tests

- `pkg/policy`: table tests for matching (readonly rules, wildcard, category rules, URL rules over categories, block wins),
  validation errors, JSON round-trip, and fuzz on the new compile path via the existing policy
  fuzz target.
- `internal/edge`: table tests through `webFlow.handle` for each method, `Upgrade`, bodies,
  downloads (attachment, `application/zip`, `text/html` passes), the uninspected cases with and
  without `FailOpenUninspected`, and the category loading union.
- e2e (dev stack): a read-only domain, GET 200, POST 403 with the read-only page, download 403.

## Work split

- Me: the contract change, `pkg/policy` compile/evaluate/validate, Edge enforcement, Control
  Plane validation, security review.
- agy (reviewed file by file): test tables from the cases above, the admin UI card and its
  strings, docs (`docs/` admin guide page, ADR-0057 status to Accepted, CHANGELOG).

## Calls I made (check these)

1. File downloads blocked on read-only hosts whatever their type (revised after review: page
   data fetched by scripts passes, see Behaviour).
2. WebSocket blocked.
3. URL rules win over categories: an `allow` rule lifts a read-only category (approved).
4. Read-only requires inspection; without it the policy is rejected (`FailOpenUninspected`
   does not change this).
5. No "uncategorised" trigger in 1.1.
6. ADR-0057 becomes the decision record (status Accepted, option D for 1.1); no new ADR.
