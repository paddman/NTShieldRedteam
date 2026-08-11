---
name: ntshield-redteam
summary: Operate authorized NTShield lab campaigns and bounded scan profiles through the control-plane API.
description: List, plan and run fixed NTShield Red Team lab scenarios and defensive scan profiles. Use only for explicitly authorized private lab targets. Never generate or execute arbitrary shell commands, exploit payloads, credential attacks, persistence, destructive actions or public-IP activity.
user-invocable: true
metadata: {"openclaw":{"requires":{"env":["NTSHIELD_REDTEAM_URL","NTSHIELD_REDTEAM_API_KEY"]}}}
---

# NTShield Red Team

Use this skill only as an operator interface to the NTShield Red Team Control Plane. The control
plane, not OpenClaw, owns policy, approval, execution, audit and kill-switch decisions.

## Mandatory rules

1. Accept only a tenant ID, private target IP, operator ID, authorization reference and requested profile/scenario.
2. Call `GET {NTSHIELD_REDTEAM_URL}/v1/scan-profiles` before selecting a scan profile.
3. Call `POST {NTSHIELD_REDTEAM_URL}/v1/scans/plan` before any live L2, L3 or L4 request.
4. Default every request to `dry_run=true` and `authorized=false`.
5. A live request must contain explicit operator confirmation represented by `authorized=true`.
6. L3/L4 require an authorization reference and an approval code supplied by an authorized human.
7. Never request, invent or pass shell commands, exploit code, payloads, credentials, brute-force settings or public targets.
8. Never alter the profile port set, safe path list, concurrency cap or operation budget.
9. Present policy denials exactly as returned. Never retry to bypass a denial.
10. Do not include the approval code in chat summaries, logs or tool output.

## Headers

- `X-API-Key: ${NTSHIELD_REDTEAM_API_KEY}`
- `Content-Type: application/json`

## Plan request

```json
{
  "tenant_id": "demo-tenant",
  "target_ip": "10.77.10.20",
  "profile": "deep",
  "dry_run": true,
  "operator_id": "soc.operator"
}
```

## Live L1 request

```json
{
  "tenant_id": "demo-tenant",
  "target_ip": "10.77.10.20",
  "profile": "quick",
  "dry_run": false,
  "authorized": true,
  "authorization_ref": "CHG-2026-001",
  "operator_id": "soc.operator"
}
```

## Existing campaign request

Call `GET {NTSHIELD_REDTEAM_URL}/v1/scenarios` before selecting a campaign.

```json
{
  "tenant_id": "demo-tenant",
  "scenario_id": "auth-failure-sim",
  "target_ip": "10.77.10.20",
  "dry_run": true
}
```
