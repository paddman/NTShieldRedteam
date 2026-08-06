# Architecture

```text
OpenClaw / Web UI / CLI
          |
          v
FastAPI Control Plane
          |
          +----------------------+----------------------+
          |                      |                      |
          v                      v                      v
LangGraph Campaign         PostgreSQL Store       NTShield Callback
State Machine              campaign/audit/        HMAC signed events
plan -> policy ->           telemetry/evidence            |
execute -> judge ->                 |                     v
summarize                           |              Detection callback
          |                         |                     |
          v                         +----------+----------+
Safe Action Catalog                           |
          |                                   v
          +-> synthetic event          Evidence timeline
          +-> bounded HTTP probe
          +-> CALDERA v2 profile adapter
                    |
                    v
          Isolated CALDERA server
          allowlisted adversary only
                    |
                    v
          Lifecycle Synchronizer
          poll -> terminal state -> redacted report
               -> cleanup verification -> MITRE coverage
```

## Lifecycle boundary

The campaign runner creates an allowlisted CALDERA operation and returns its external operation ID.
Lifecycle synchronization is a separate bounded read-only workflow. It can poll state, retrieve links,
import a final report without command or output fields, verify cleanup links, and calculate ATT&CK
coverage. It cannot create abilities, alter an operation, or submit commands.

`cleanup` is transitional. Only `finished` and `out_of_time` are treated as terminal. Cleanup passes
only when every cleanup link has a finish timestamp and CALDERA status `0`.

## Enforcement points

- Lab environment and private CIDR validation.
- Human approval for medium/high-risk catalog entries.
- CALDERA base host allowlist and configured profile map.
- No arbitrary shell, command, ability or adversary ID in API requests.
- Bounded polling timeout and operator-controlled waiting.
- Redaction of commands, agent output, usernames and fact values before evidence storage.
- HMAC-SHA256 on telemetry callbacks.
- Tenant and campaign match before reads or lifecycle synchronization.
- Canonical SHA-256 for every evidence payload.
- PostgreSQL append-only triggers for evidence and audit events.
- Global kill switch before execution.

## OpenClaw boundary

OpenClaw remains an optional operator interface. It receives no CALDERA API key, database credential,
Docker socket, arbitrary shell tool or production route. It may request a campaign lifecycle sync only
through the control-plane API and only for its configured tenant. Chat history is still not an
authorization system, despite humanity's recurring attempts to treat confidence as access control.
