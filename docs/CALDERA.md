# CALDERA adapter

NTShield Red Team calls the CALDERA REST API v2 through one narrow adapter. It may create an
operation from a configured profile. It cannot submit arbitrary commands, create abilities, call the
Access exploit endpoint, or accept an adversary ID supplied by an LLM or API caller.

## Trust boundary

Run CALDERA on a separate isolated lab VM or container network. The control plane must reach only the
CALDERA API and approved lab targets. Do not expose CALDERA or its agents to production networks.

## Configuration

1. Create a low-risk discovery adversary, planner and source in CALDERA.
2. Put their identifiers in `.env` under a profile key.
3. Add the CALDERA hostname to `NTSHIELD_CALDERA_ALLOWED_HOSTS`.
4. Enable the adapter only after checking the lab route and snapshots.

```env
NTSHIELD_CALDERA_ENABLED=true
NTSHIELD_CALDERA_BASE_URL=http://caldera:8888/api/v2
NTSHIELD_CALDERA_API_KEY=replace-with-red-api-key
NTSHIELD_CALDERA_ALLOWED_HOSTS=["caldera"]
NTSHIELD_CALDERA_PROFILES={"discovery":{"adversary_id":"<uuid>","planner_id":"<uuid>","source_id":"<uuid>","group":"ntshield-lab","target_cidrs":["10.77.0.0/16"],"auto_close":true}}
```

The `caldera-discovery-emulation` catalog entry maps only to the `discovery` profile. Unknown or
incomplete profiles fail closed.

## Operation lifecycle

```text
Campaign request
  -> policy and human approval
  -> profile lookup
  -> POST /api/v2/operations
  -> operation ID stored in PostgreSQL
  -> execution evidence hashed and appended
  -> NTShield telemetry event delivered
```

PR 2 creates and records operations. Polling links, importing the final CALDERA report and cleanup
verification belong in PR 3 so the first integration remains small enough to review without an
archaeological expedition.
