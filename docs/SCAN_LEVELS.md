# Scan Levels

## Level 1 — Quick Discovery

Purpose: fast confirmation of common exposed services.

- 27 common infrastructure/application ports
- TCP connect only
- service hint and exposure mapping
- 32 concurrent connections
- 20-second profile deadline
- no approval required after target scope validation

Use for onboarding, health checks and rapid Purple Team preparation.

## Level 2 — Standard Surface

Purpose: create a practical baseline without scanning the complete low-port range.

- TCP 1–256 plus selected high-value service ports
- passive read-only greeting banner for protocols that speak first
- HTTP response headers on known web ports
- TLS negotiation and certificate metadata on known TLS ports
- 64 concurrent connections
- 45-second profile deadline
- no approval required after target scope validation

The scanner never sends protocol login commands and never parses response bodies.

## Level 3 — Deep Configuration

Purpose: deeper configuration evidence for a scheduled security review.

- TCP 1–1024 plus selected high-value ports
- HTTP security headers and cookie attributes
- bounded safe paths such as `security.txt`, OpenAPI, metrics and health endpoints
- TLS certificate expiry and negotiated protocol/cipher metadata
- management/data-service exposure review
- 96 concurrent connections
- 90-second profile deadline
- valid approval required for active execution

The path list is fixed in code and redirects are not followed.

## Level 4 — Controlled Validation

Purpose: approved validation of a wider attack surface and selected non-destructive web controls.

- TCP 1–10000 plus selected high-value ports
- HTTP probe on all discovered open ports when request budget remains
- CORS preflight using an invalid external origin
- advertised HTTP method review
- one benign NTShield WAF canary request
- 160 concurrent connections
- 180-second profile deadline
- approval and authorization/change reference required

No exploit strings, credential submission, form actions or state-changing requests are used.

## Level 5 — Full TCP Surface

Purpose: explicitly authorized full TCP surface inventory.

- TCP 1–65535
- Level 4 enrichment on discovered services within request budget
- 256 concurrent connections
- 600-second profile deadline
- disabled by default
- requires `MAX_SCAN_LEVEL=5`
- requires `ENABLE_LEVEL5=true`
- requires approval code
- requires authorization reference
- requires `AUTHORIZED_LAB_FULL_SCAN` acknowledgement

Level 5 is a full port inventory, not an exploitation mode.

## Effective caps

Every plan applies the lower value between profile limits and server-wide caps:

- `NTSHIELD_SCAN_CONCURRENCY_CAP`
- `NTSHIELD_SCAN_DURATION_CAP_SECONDS`
- `NTSHIELD_SCAN_REQUEST_BUDGET_CAP`
- `NTSHIELD_SCAN_PARALLEL_JOBS`

The returned `ScanPlan` records the effective values and a SHA-256 digest of the exact port sequence.

## Custom ports

Custom port arrays are accepted because targeted validation is often safer than broad scanning. They remain limited by the chosen profile:

| Level | Max custom ports |
|---:|---:|
| 1 | 32 |
| 2 | 512 |
| 3 | 2,048 |
| 4 | 10,000 |
| 5 | 65,535 |

Custom ports do not bypass approval, feature flags, scope checks, deadline, concurrency or request budgets.
