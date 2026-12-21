# Scope Policy (Milestone 1)

## Rule

No target may be scanned without an approved, unexpired scope and no active
exclusion. The current milestone has no scan endpoints, so enforcement is
exercised through `scope-preview` and is ready for scanner adapters to call.

## Target kinds

| Kind | Accepted | Canonical form |
|---|---|---|
| `domain` | DNS name; letters, digits, `-`, `.`; one optional trailing dot | lowercased, trailing dot removed |
| `ip` | IPv4 or IPv6 address | standard `IpAddr` text |
| `cidr` | CIDR with network address and no host bits; `/0` rejected | `network/prefix` |
| `url` | `http` or `https`, host, optional port/path/query; no userinfo, no fragment | host lowercased, default port removed |

Private and loopback addresses are allowed for controlled labs. Public
targets are allowed only when explicitly registered and approved.

## Exclusions

Up to 50 exclusions per target. Each exclusion is a domain, IP, or CIDR (not a
URL). Matching is conservative: any overlap blocks scannability.

- Domain exclusion matches the exact host or any subdomain.
- IP exclusion matches that address; CIDR exclusion matches any address in
  the range.
- CIDR target with overlapping exclusion (either direction) is blocked.
- URL target matches by its host against domain, IP, or CIDR exclusions.

## Lifecycle

1. A user with role `analyst`, `security_lead`, or `admin` registers a target.
   Status is `pending`; approver and expiry are unset.
2. An `admin` or `security_lead` who is not the owner approves with an expiry.
   The expiry must be in the future and at most 366 days away.
3. Changing `kind`, `value`, or `exclusions` resets status to `pending` and
   clears approver and expiry.
4. Approval or rejection is audited. Rejection clears expiry and records
   whether a reason was supplied (the reason text is not stored).
5. A rejected target is not scannable.

## Scannability evaluation

`GET /api/v1/targets/{id}/scope-preview` returns `scannable: true` only when
all reasons are absent. Reasons:

- `scope_not_approved` — status is pending or rejected
- `scope_rejected` — status is rejected
- `scope_expiry_missing` — approved without an expiry (should not occur)
- `scope_expired` — expiry is at or before now
- `excluded_by_active_exclusion` — at least one exclusion matches; matched
  entries are listed in `matched_exclusions`

## No automatic expansion

Discovered assets, links, subdomains, and network relationships never expand
scope automatically. Any discovered asset must be registered and approved
separately before scanning.

## Future scanner requirements

Scanner adapters are not implemented yet. When added, they must:

- Re-run `evaluate_scannability` immediately before execution.
- Resolve DNS and re-check resolved addresses against the approved target and
  exclusions at execution time (TOCTOU protection).
- Use typed argument arrays and constrained executable paths, never shell
  string concatenation.
- Enforce timeouts, rate limits, concurrency limits, cancellation, and
  emergency stop.
- Require separate approval for active web testing.
- Default to passive, non-destructive assessment.
- Never auto-approve scope or expand it.
