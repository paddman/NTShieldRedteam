# Safety Model

NTShield Red Team assumes every operator can make mistakes. Safety controls are therefore enforced in code rather than left as documentation.

## Mandatory controls

1. `NTSHIELD_ENV` must equal `lab`.
2. The target must be a private IP address.
3. The target must belong to an explicitly configured CIDR.
4. Public, multicast, unspecified and link-local targets are denied.
5. Active scans are denied while control secrets still contain shipped/example placeholders.
6. One request can target only one IP.
7. Scan levels are capped server-side.
8. Level 3–5 require approval for active execution.
9. Level 4–5 require an authorization/change reference.
10. Level 5 is disabled by default and requires an explicit acknowledgement.
11. Runtime kill switch is checked before and during scan workers.
12. Concurrency, duration, HTTP/TLS request count and parallel jobs are bounded.
13. Redirects, environment proxies and user-controlled URLs are disabled.
14. No arbitrary shell, subprocess, script or uploaded action exists.

## Kill switch

The scanner checks both:

- `NTSHIELD_KILL_SWITCH=true`
- existence of `NTSHIELD_KILL_SWITCH_FILE`

The file-based control allows an operator or automation platform to halt work without restarting the API.

## Approval secrets

- API key, approval secret and audit signing key must be different values.
- Approval code is excluded from serialization.
- Approval code is not persisted and is never sent to the LLM.
- Use an external secret manager in production.

## HTTP safety

The scanner may send only bounded `HEAD`, `OPTIONS` and one benign `GET` canary request. It does not:

- follow redirects
- submit forms
- authenticate
- send exploit payloads
- upload files
- use PUT/PATCH/DELETE/TRACE/CONNECT
- read response bodies for analysis

## Evidence interpretation

A port being open, a management path returning a response, or a header being absent does not by itself prove exploitability. Findings include confidence and remediation to support analyst review. Findings should be confirmed with the system owner and configuration evidence before change or escalation.

## Production hardening checklist

- mTLS and RBAC for API access
- short-lived operator identities
- separate approval service or dual-control workflow
- signed Rules of Engagement with start/end time
- central immutable audit export
- distributed job lease and cancellation
- dedicated lab network route with no production default route
- resource limits at host, container and orchestration layers
- image signing, SBOM and vulnerability scanning
- regular policy unit tests and controlled acceptance tests
