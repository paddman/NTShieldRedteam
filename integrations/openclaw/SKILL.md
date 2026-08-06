---
name: ntshield-redteam
summary: Operate authorized NTShield lab campaigns through the control-plane API.
description: List and run fixed NTShield Red Team lab scenarios. Use only for explicitly authorized private lab targets. Never generate or execute arbitrary shell commands, exploit payloads, credential theft, persistence, destructive actions, or public-IP activity.
user-invocable: true
metadata: {"openclaw":{"requires":{"env":["NTSHIELD_REDTEAM_URL","NTSHIELD_REDTEAM_API_KEY"]}}}
---

# NTShield Red Team

Use this skill only as an operator interface to the NTShield Red Team Control Plane.
The control plane, not OpenClaw, owns policy, approval, execution and audit decisions.

## Mandatory rules

1. Accept only a tenant ID, scenario ID, private target IP and dry-run preference.
2. Call `GET {NTSHIELD_REDTEAM_URL}/v1/scenarios` before selecting a scenario.
3. Call `POST {NTSHIELD_REDTEAM_URL}/v1/campaigns/run` only with a scenario returned by the API.
4. Default `dry_run` to `true`.
5. Do not request, invent or pass shell commands, exploit code, payloads, credentials or public targets.
6. Medium/high-risk scenarios require an approval code supplied by an authorized operator.
7. Present policy denials exactly as returned. Never attempt to bypass them.

Headers:

- `X-API-Key: ${NTSHIELD_REDTEAM_API_KEY}`
- `Content-Type: application/json`

Example request body:

```json
{
  "tenant_id": "demo-tenant",
  "scenario_id": "auth-failure-sim",
  "target_ip": "10.77.10.20",
  "dry_run": true
}
```
