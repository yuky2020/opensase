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

- An admin can put domains and web categories in **read-only mode**.
- On a read-only host, only reading works: `GET`, `HEAD` and `OPTIONS` go through. Everything
  else (form posts, logins, uploads, API writes) gets a block page that explains read-only mode.
- File downloads from a read-only host are blocked, whatever the file type.
- WebSocket upgrades to a read-only host are blocked (they carry data out once open).
- The admin sees which rule blocked what in the existing web logs.

## Non-goals

- Protection against browser exploits that run on page load. That needs option A.
- Stopping data sent out in URLs (query strings, path) with `GET`. Documented as a limit.
- An "uncategorised" or "newly registered domain" trigger. The Edge only loads the categories
  a policy names, so it cannot tell "in no category" today. Left for later.
- Read-only on the device without the Edge (the device has no TLS inspection).

## Anti-goals

- A read-only host that is silently reachable but **not** read-only. When the Edge cannot apply
  read-only mode (host bypassed, no SNI), it blocks the host by default (fail-closed). The admin
  can choose fail-open in the read-only section; the flow is then logged as such.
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

## Contract change (approved by the lead, 2026-12-15)

`pkg/policy/types.go`, in `WebPolicy`:

```go
// ReadOnly browses matching hosts in read-only mode on the inspected path (ADR-0057):
// only GET, HEAD and OPTIONS, no WebSocket, no file downloads.
ReadOnly ReadOnlyPolicy `json:"readOnly,omitzero"`

// ReadOnlyPolicy selects the hosts browsed read-only.
type ReadOnlyPolicy struct {
    Domains    []string `json:"domains,omitempty"`    // same syntax as Match.Domains
    Categories []string `json:"categories,omitempty"` // web categories (ADR-0022), by name
    // Except lists domains never read-only even when a category matches (same syntax).
    Except []string `json:"except,omitempty"`
    // FailOpen lets a read-only host through unrestricted when the Edge cannot inspect it
    // (bypassed, no SNI). Default false: such flows are blocked.
    FailOpen bool `json:"failOpen,omitempty"`
}
```

No change to `pkg/api/types.go` (the snapshot already carries `Web`), `mobile/api.go` or
`pkg/pqsession`.

## Behaviour

**Matching.** A host is read-only when it matches `Domains`, or it is in one of `Categories`,
and it does not match `Except`. Tenant DNS allow domains do not exempt it (they exempt from
blocking, not from read-only). A host in a *blocked* category stays blocked: block wins.

**Order on the inspected path** (`webFlow.handle`), after the host-mismatch check:

1. `WebRules` (`WebDecide`): an explicit `block` still wins. An explicit `allow` rule does **not**
   lift read-only mode (rules pick URLs; read-only is about the host). `Except` is the way out.
2. Category URL blocks (unchanged).
3. Read-only check: method not in {GET, HEAD, OPTIONS}, or an `Upgrade` header → 403 block
   page. Rule ID `readonly:domain:<pattern>` or `readonly:cat:<category>`.
4. DLP and malware on the body (unchanged; read-only requests have no body worth scanning).

On the response (revised after review, finding I3): when the host is read-only and `readOnlyDownload(resp)` is true (an attachment, or a file opened as a page by `Sec-Fetch-Dest`; data the page fetches such as `+json`/`+xml`, WebAssembly and streaming manifests passes), the response is
replaced by the block page, before any malware/DLP scan. `fileDownload` is the same test
ADR-0020 uses (attachment disposition, or a content type that is not page content).

**When the Edge cannot apply it** (hostname stage, `hostDecision`): a flow to a read-only host
that will not be inspected is blocked with rule `readonly:uninspected`, or, with `FailOpen`,
allowed and recorded with action `allow` and the same rule. That covers: inspection
off, host in `Bypass`, connections without SNI, and plain HTTP when no web rules are active
(today port 80 is only redirected with inspection or web rules; read-only counts as a web rule
for `HasWebRules`). QUIC to inspected hosts is already blocked (`ruleQUIC`).

**Categories.** `wantedCategories` takes the union of `Categories()` and the read-only
categories, so the Edge loads them. A read-only category is not added to the DNS or hostname
block.

**Validation** (`policy.Validate` and the Control Plane): `ReadOnly` non-empty requires
`Inspect: true` (otherwise everything matching would be blocked, which is never what an admin
meant); patterns follow `Match.Domains` rules; limits like the other web lists (at most 1000
domains, 100 categories); categories must exist in the loaded list (as for `Categories`).
A pattern in both `ReadOnly.Domains` and `Bypass` is rejected.

**Block page.** Same page as today, new text: "`<host>` is open in read-only mode: you can read
it, but not send data or download files (rule …). Ask your administrator if you need more."

**Logs.** The existing web flow record, action `block`, rule as above. No body, no query string.

**Devices.** Validate the field and ignore it (as for the rest of `Web`).

**Admin UI** (`clients/admin`, web screen): a "Read-only browsing" card with domains,
categories (picker from the category list) and exceptions; a "When a site cannot be inspected"
choice: block (default) or allow; a note that it needs TLS inspection and a warning when
inspection is off.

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

- `pkg/policy`: table tests for matching (domains, wildcard, categories, `Except`, block wins),
  validation errors, JSON round-trip, and fuzz on the new compile path via the existing policy
  fuzz target.
- `internal/edge`: table tests through `webFlow.handle` for each method, `Upgrade`, bodies,
  downloads (attachment, `application/zip`, `text/html` passes), the uninspected cases with and
  without `FailOpen`, and the
  category loading union.
- e2e (dev stack): a read-only domain, GET 200, POST 403 with the read-only page, download 403.

## Work split

- Me: the contract change, `pkg/policy` compile/evaluate/validate, Edge enforcement, Control
  Plane validation, security review.
- agy (reviewed file by file): test tables from the cases above, the admin UI card and its
  strings, docs (`docs/` admin guide page, ADR-0057 status to Accepted, CHANGELOG).

## Calls I made (check these)

1. All file downloads blocked on read-only hosts, not only executables and archives: content
   types are set by the server and easy to fake, so a type list would be a false promise.
2. WebSocket blocked.
3. An `allow` web rule does not lift read-only; `Except` does.
4. Read-only requires inspection; without it the policy is rejected (`FailOpen` does not
   change this: with inspection off nothing would be read-only).
5. No "uncategorised" trigger in 1.1.
6. ADR-0057 becomes the decision record (status Accepted, option D for 1.1); no new ADR.
