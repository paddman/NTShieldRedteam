---
name: ntshield-redteam
summary: Operate authorized NTShield lab campaigns through the control-plane API.
description: List, run and review fixed NTShield Red Team lab scenarios. Use only for explicitly authorized private lab targets. Never generate or execute arbitrary shell commands, CALDERA abilities, exploit payloads, credential theft, persistence, destructive actions, or public-IP activity.
user-invocable: true
metadata: {"openclaw":{"requires":{"env":["NTSHIELD_REDTEAM_URL","NTSHIELD_REDTEAM_API_KEY","NTSHIELD_REDTEAM_TENANT_ID"]}}}
---

# NTShield Red Team

Use this skill only as an operator interface to the NTShield Red Team Control Plane.
The control plane, not OpenClaw, owns policy, approval, CALDERA access, execution and audit decisions.

## Mandatory rules

1. Accept only a tenant ID, scenario ID, private target IP and dry-run preference.
2. Call `GET {NTSHIELD_REDTEAM_URL}/v1/scenarios` before selecting a scenario.
3. Call `POST {NTSHIELD_REDTEAM_URL}/v1/campaigns/run` only with a returned scenario.
4. Default `dry_run` to `true`.
5. Do not request, invent or pass shell commands, CALDERA IDs, abilities, exploit code or credentials.
6. Medium/high-risk scenarios require an approval code supplied by an authorized operator.
7. Present policy denials exactly as returned. Never attempt to bypass them.
8. Read campaign status, evidence and MITRE coverage only with the creating tenant ID.
9. Call lifecycle sync only for an existing same-tenant campaign returned by the control plane.
10. Default lifecycle sync to `wait_for_terminal=false`.
11. Never exceed the control plane's configured polling timeout.
12. Never receive or store the CALDERA API key, database password or telemetry HMAC secret.

Headers for campaign calls:

- `X-API-Key: ${NTSHIELD_REDTEAM_API_KEY}`
- `Content-Type: application/json`

Headers for campaign reads and lifecycle sync:

- `X-API-Key: ${NTSHIELD_REDTEAM_API_KEY}`
- `X-Tenant-ID: ${NTSHIELD_REDTEAM_TENANT_ID}`

Lifecycle sync body:

```json
{
  "wait_for_terminal": false
}
```
