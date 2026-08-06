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

A100 80 GB
  +-> vLLM OpenAI-compatible API
       +-> Qwen3.5-27B Red Director / summarizer
```

## Enforcement points

- Lab environment and private CIDR validation.
- Human approval for medium/high-risk catalog entries.
- CALDERA base host allowlist and configured profile map.
- No arbitrary shell, command, ability or adversary ID in API requests.
- HMAC-SHA256 on telemetry callbacks.
- Tenant and campaign match before telemetry storage.
- Canonical SHA-256 for every evidence payload.
- PostgreSQL append-only triggers for evidence and audit events.
- Global kill switch before execution.

## OpenClaw boundary

OpenClaw remains an optional operator interface. It receives no CALDERA API key, database credential,
Docker socket, arbitrary shell tool or production route. The control plane owns the decisions that
actually matter, because chat history is not an authorization system no matter how confident it
sounds.
