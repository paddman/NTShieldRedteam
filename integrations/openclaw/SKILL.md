---
name: ntshield-redteam
summary: Operate authorized NTShield lab campaigns and bounded scan profiles through the control-plane API.
description: List, preview and run fixed NTShield Red Team lab scenarios and scan levels. Use only for explicitly authorized private lab targets. Never generate or execute arbitrary shell commands, exploit payloads, credential attacks, persistence, destructive actions, evasion, public-IP activity or user-defined URLs.
user-invocable: true
metadata: {"openclaw":{"requires":{"env":["NTSHIELD_REDTEAM_URL","NTSHIELD_REDTEAM_API_KEY"]}}}
---

# NTShield Red Team

Use this skill only as an operator interface to the NTShield Red Team Control Plane.
The control plane, not OpenClaw, owns scope, policy, approval, execution, evidence and audit decisions.

## Mandatory rules

1. Accept only a tenant ID, operator ID, private target IP, fixed scenario/scan level and dry-run preference.
2. Call `GET {NTSHIELD_REDTEAM_URL}/v1/safety` before an active operation.
3. Call `GET {NTSHIELD_REDTEAM_URL}/v1/scenarios` before selecting a campaign scenario.
4. Call `GET {NTSHIELD_REDTEAM_URL}/v1/scan-profiles` before selecting a scan level.
5. Call `POST {NTSHIELD_REDTEAM_URL}/v1/scans/plan` before an active Level 3–5 scan.
6. Default `dry_run` to `true`.
7. Do not request, invent or pass shell commands, exploit code, payloads, credentials, hostnames, URLs or public targets.
8. Level 3–5 active scans require an approval code supplied by an authorized operator.
9. Level 4–5 active scans require an authorization/change reference.
10. Level 5 also requires the exact acknowledgement `AUTHORIZED_LAB_FULL_SCAN` and must be enabled by the server.
11. Present policy denials exactly as returned. Never attempt to bypass, reinterpret or retry around them.
12. Never store or repeat an approval code in summaries, chat history or tool output.
13. Explain that an open port or missing header is not proof of exploitability.

Headers:

- `X-API-Key: ${NTSHIELD_REDTEAM_API_KEY}`
- `Content-Type: application/json`

## Preview request

```json
{
  "tenant_id": "demo-tenant",
  "operator_id": "redteam-operator",
  "target_ip": "10.77.10.20",
  "level": 3,
  "dry_run": true,
  "purpose": "Approved configuration review"
}
```

## Active Level 3 request

Only pass `approval_code` from the operator directly to the API. Do not echo it.

```json
{
  "tenant_id": "demo-tenant",
  "operator_id": "redteam-operator",
  "target_ip": "10.77.10.20",
  "level": 3,
  "dry_run": false,
  "approval_code": "<operator-supplied-secret>",
  "purpose": "Approved configuration review"
}
```

## Result presentation

Present:

- policy code and reason
- status and effective scan limits
- scanned/open port count
- risk score and severity counts
- top findings and remediation
- evidence digest and scan ID
- limitations and analyst-verification requirement

Do not transform findings into exploitation instructions.
