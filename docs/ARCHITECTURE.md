# Architecture

```text
OpenClaw / Web UI / CLI
          |
          v
FastAPI Control Plane
          |
          v
LangGraph Campaign State Machine
  plan -> policy -> approval -> execute -> judge -> summarize
          |                     |
          |                     +-> Safe Action Catalog only
          v
Deny-by-default Policy Engine
          |
          +-> lab environment check
          +-> private IP and CIDR allowlist
          +-> human approval
          +-> global kill switch
          +-> no arbitrary shell

A100 80 GB
  +-> vLLM OpenAI-compatible API
       +-> Qwen3.5-27B Red Director / summarizer

Future adapters
  +-> Apache/MITRE Caldera
  +-> Atomic Red Team
  +-> NTShield telemetry and incident API
```

## Why OpenClaw is not the core orchestrator

OpenClaw is useful as a single-operator chat gateway and skill surface. The Red Team control plane
needs deterministic state, tenant boundaries, approvals, replayable decisions and auditable policy.
Those controls remain in FastAPI and LangGraph. OpenClaw receives no direct shell, Docker socket,
production credential or unrestricted network access.

## Trust boundaries

- `control` network: API to model service.
- `lab` network: API to allowlisted targets only.
- No production route.
- OpenClaw uses a separate gateway/OS identity for each trust boundary.
- The LLM explains or selects catalog entries; it cannot create executors or commands.
