# Architecture

## Control-plane components

```text
Operator Console / API / OpenClaw
              |
              v
       FastAPI Control Plane
              |
      +-------+--------+
      |                |
      v                v
Campaign Graph     Scan Orchestrator
      |                |
      +-------+--------+
              v
       Policy Engine
              |
      +-------+----------------------------+
      | lab environment                    |
      | private IP + explicit CIDR scope   |
      | kill switch                        |
      | scan level ceiling                 |
      | approval + authorization reference|
      | Level 5 acknowledgement            |
      | cooldown + concurrency budgets     |
      +-------+----------------------------+
              |
      +-------+--------+
      |                |
      v                v
Safe Catalog       Safe Scanner
synthetic events   TCP/HTTP/TLS only
      |                |
      +-------+--------+
              v
     Finding analysis + risk score
              |
     SHA-256 evidence digest
              |
     JSON result store + HMAC audit chain
              |
     Optional LLM Thai summary
```

## Trust boundaries

### Operator boundary

- API key controls control-plane access.
- Active execution is denied while shipped/example secret placeholders remain configured.
- Approval secret is separate from API key.
- Approval code is excluded from Pydantic serialization, result storage and LLM context.
- Level 4–5 require an authorization/change reference.
- Level 5 additionally requires an exact acknowledgement and server-side feature flag.

### Network boundary

- Requests accept an IP address, not a hostname or URL.
- The policy engine requires `env=lab`.
- The target must be private and contained in one of the configured CIDRs.
- Multicast, unspecified and link-local addresses are rejected.
- HTTP clients disable environment proxies and redirect following.
- Every HTTP request targets the approved IP directly.
- Docker `lab` network has a host route so the scanner can reach explicitly allowlisted private lab CIDRs. On an appliance, bind this path to a dedicated VLAN/VRF and enforce egress policy at the host or hypervisor.

### Execution boundary

- Campaign executor dispatches only fixed executor identifiers.
- Scan implementation uses Python sockets and bounded HTTP/TLS clients.
- There is no shell, subprocess, command template, uploaded script or arbitrary plugin execution.
- No credentials are submitted.
- No state-changing HTTP methods are sent. `OPTIONS`, `HEAD` and a benign `GET` canary are the only active web validation requests.

### AI boundary

- The LLM receives compact, redacted evidence.
- It cannot change the target, ports, scan profile or policy decision.
- It cannot produce an executable action.
- Failure of the model service falls back to deterministic Thai summaries.

## Scan lifecycle

```text
request
  -> normalize and validate schema
  -> resolve fixed profile or bounded custom ports
  -> calculate effective caps
  -> policy decision
  -> target cooldown reservation
  -> global parallel-job semaphore
  -> TCP connect discovery
  -> bounded service enrichment
  -> deterministic finding analysis
  -> risk summary
  -> optional LLM summary
  -> evidence digest
  -> result store
  -> HMAC audit record
```

## Evidence integrity

The result digest covers:

- scan ID and target
- resolved plan and port digest
- policy decision and effective limits
- execution statistics, observations and findings
- summary and risk score

The audit log chains each record with `previous_hash` and signs the canonical record using HMAC-SHA256. This is tamper-evident, not immutable storage. Production deployments should export audit events to WORM/object-lock storage or a SIEM.

## Scaling notes

The current result store and cooldown guard target a single API worker. For horizontal scale:

- move results to PostgreSQL/object storage
- use Redis for cooldown, leases and cancellation
- use a queue for long Level 4–5 jobs
- make kill switch state centrally distributed
- sign scope/ROE documents and validate their time windows
