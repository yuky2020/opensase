# ADR-0070: Search every stored event on the Control Plane

Status: Accepted (2026-12-24), with the contract change below. Builds on
[ADR-0033](0033-postgresql-and-replicas.md) (SQLite and PostgreSQL),
[ADR-0028](0028-audit-hash-chain.md) (audit log) and
[ADR-0039](0039-per-tenant-retention.md) (retention).

## Context

The Control Plane keeps flow records for 7 days by default, but the portal read only the newest 500
and filtered them in the browser. With a lot of traffic, a block of one hour ago was already out of
**Activity**, **Security events** and the counters of the **Overview**. A plain query is no answer: on
2 million records, searching a domain without results took 4.7 s on SQLite and 27 s on PostgreSQL.

## Decision

1. **Two routes, readable by every tenant role.** `GET /v1/admin/tenants/{t}/flows/search` returns
   100 records a page, newest first; `GET .../flows/counts` returns the blocked records and the
   security events by kind. Filters: period, device, user, domain with its subdomains, blocked or
   not, kind of security event. An unknown or repeated parameter is refused, so that a misspelled
   filter never returns more than was asked. `GET .../flows?limit=` stays as it was.
2. **A cursor, not page numbers.** The next page starts after the start time and the row ID of the
   last record, so new records do not move or repeat the others.
3. **Three columns and six indexes on `flows`** (migration 0044). `domain_rev` is the domain with its
   labels reversed (`com.example.www.`), which makes a domain and its subdomains one index range;
   `blocked`; `kind`, from the prefix of the rule ID. The domain comes from devices: a value that
   cannot be a host name is stored as empty in the index and never makes a batch fail.
4. **Older records are indexed in the background.** `domain_rev` is NULL until then. The leader
   indexes 500 records per transaction, newest first, with a pause for the other writers. This also
   covers the records an older replica writes during a rolling upgrade. While older records are
   missing from a search, the answer says from which time it is complete.
5. **A slow search never holds up the devices.** SQLite has one connection for everything, so
   searches get a separate read-only pool. At most 4 searches run at once on a replica and 4 per
   admin credential (`429`), and each one stops after 5 seconds (`422`, with the advice to choose a
   shorter period).
6. **Searches about a person or a device are audited.** They show someone's browsing habits. The
   entry holds who searched, whose events and which period, not the domain. The result is sent only
   once the entry is stored. More pages, refreshes and counts by the same admin for the same person
   and no longer period add no entry for 10 minutes.

On SQLite the query names its index, because nothing collects table statistics there and without
them SQLite read the whole period for a rare domain. PostgreSQL chooses by itself.

## Measurements

2 million made-up records over 7 days, 80% in the searched tenant (1,000 devices), written and read
through the real store on a workstation with an NVMe disk. Medians.

| Operation | SQLite | PostgreSQL 17 |
|---|---|---|
| Domain without results | under 1 ms | under 1 ms |
| Most visited domain | 43 ms | 1 ms |
| One device, or the devices of one user | under 1 ms | 1 ms |
| Blocked records and security events of 7 days, counted | 3 ms | 59 ms |
| Counts under a whole top-level domain (worst case) | 1.9 s | 4.5 s |
| Writing 500 records | 27 ms | 18 ms |
| Migration of 2 million records at the first start | 5 s | 3 s |
| Indexing one batch of 500 older records | 12 ms | 21 ms |

The indexes make the database bigger, by about 40% in an earlier test with a copy of the table.

## Contract change

`pkg/api/types.go`: `FlowPage`, `FlowCounts`, the `FlowKind*` values and the two routes. The portal
finds out that they exist from `flow-search` in `AdminInfo.features`.

## Not included

- The **Overview** chart by layer still shows the last 500 records, as its title says: the layer is
  not a column.
- Layer, place of the decision, IP address, app and rule filter only the events already loaded.
- Testing a policy on yesterday's traffic before saving it. This search is the base for it.

## Consequences

- The first start after the upgrade takes a few seconds more on a large database.
- Writing records on SQLite is slower, but far above what one installation receives.
- The audit log can now hold `GET` entries.
