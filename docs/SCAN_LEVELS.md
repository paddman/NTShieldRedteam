# Scan levels and guardrails

NTShield Red Team scan profiles increase **coverage**, not permission. Every live profile remains
restricted to private allowlisted lab targets.

## Profile matrix

| Profile | Level | Ports | Concurrency request | Follow-up cap | Approval | Extra gate |
|---|---:|---:|---:|---:|---|---|
| `passive` | 0 | 0 | 0 | 0 | no | none |
| `quick` | 1 | 46 | 32 | 64 | no | `authorized=true` for live run |
| `standard` | 2 | 1,057 | 64 | 96 | no | `authorized=true` for live run |
| `deep` | 3 | 10,004 | 96 | 128 | yes | `authorization_ref` |
| `exhaustive` | 4 | 65,535 | 128 | 256 | yes | `authorization_ref` and deployment feature flag |

The effective concurrency and follow-up cap are the smaller values between the profile and global
settings.

## L0 passive

L0 validates the target, environment, CIDR allowlist and requested profile, then returns the exact
plan. It sends no packets and is suitable for approval workflows and UI previews.

## L1 quick

L1 performs TCP connect checks against 46 common and high-value ports, followed by offline exposure
analysis. It is intended for rapid asset validation and continuous defensive checks.

## L2 standard

L2 scans TCP 1-1024 plus selected infrastructure ports. It then performs bounded unauthenticated
banner reads, HTTP header checks and TLS certificate inspection against discovered candidate ports.

## L3 deep

L3 expands TCP coverage to 1-10000 plus selected infrastructure ports. It adds:

- `OPTIONS /` to inspect advertised HTTP methods
- `HEAD` requests to a fixed safe path list
- one reverse-DNS lookup

A live L3 run requires `authorized=true`, an `authorization_ref` and a valid approval code.

## L4 exhaustive

L4 scans all TCP ports. Follow-up checks remain the same non-exploit modules used by L3. Live L4 is
denied unless all of these are true:

1. target is private and inside an allowed CIDR
2. `authorized=true`
3. `authorization_ref` is present
4. approval code matches
5. `NTSHIELD_SCAN_ENABLE_EXHAUSTIVE=true`
6. global kill switch is off

## Fixed safe web paths

The catalog contains only metadata and operational paths:

```text
/.well-known/security.txt
/robots.txt
/sitemap.xml
/openapi.json
/swagger.json
/metrics
/server-status
/actuator/health
/admin/
```

The scanner sends `HEAD`, does not follow redirects and does not retrieve response bodies. It does
not probe `.env`, repository contents, backups, credentials or exploit-specific paths.

## Risk scoring

Risk score is bounded from 0 to 100. Each finding contributes a severity weight multiplied by its
confidence. Informational open-port findings have negligible weight. The score is a triage aid, not
a claim of exploitability.

| Severity | Base weight |
|---|---:|
| info | 0.5 |
| low | 3 |
| medium | 8 |
| high | 20 |
| critical | 35 |

## Environment controls

```dotenv
NTSHIELD_SCAN_MAX_ACTIVE_SCANS=2
NTSHIELD_SCAN_MAX_CONCURRENCY=128
NTSHIELD_SCAN_MAX_FOLLOWUP_PORTS=128
NTSHIELD_SCAN_MAX_RESPONSE_BYTES=4096
NTSHIELD_SCAN_MAX_REPORTED_OPEN_PORTS=1024
NTSHIELD_SCAN_ENABLE_EXHAUSTIVE=false
NTSHIELD_SCAN_DNS_ENABLED=true
NTSHIELD_SCAN_AUDIT_ENABLED=true
NTSHIELD_SCAN_AUDIT_PATH=/tmp/ntshield-redteam-audit.jsonl
```

Changing these values can reduce resource use. Enabling L4 does not bypass CIDR, authorization,
approval or kill-switch controls.
