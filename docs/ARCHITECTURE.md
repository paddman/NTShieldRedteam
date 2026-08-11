# Architecture

```text
OpenClaw / Web UI / CLI / Automation
                  |
                  v
        FastAPI Control Plane
                  |
         +--------+---------+
         |                  |
         v                  v
Campaign Orchestrator     Scan Orchestrator
LangGraph state machine   deterministic asyncio pipeline
plan -> policy ->         scope -> tcp -> exposure -> banner
execute -> judge ->       -> http/tls -> methods/paths -> dns
summarize                    |
         |                  +-> operation budget
         |                  +-> concurrency cap
         |                  +-> response-size cap
         |                  +-> fixed safe paths
         v
Deny-by-default Policy Engine
  +-> lab environment only
  +-> private target only
  +-> exact CIDR allowlist
  +-> explicit live authorization
  +-> authorization reference for L3/L4
  +-> human approval for L3/L4
  +-> exhaustive-profile feature gate
  +-> global kill switch
  +-> no arbitrary shell or generated executor
                  |
         +--------+---------+
         |                  |
         v                  v
Isolated lab network     JSONL audit sink
allowlisted target       request/result metadata

A100 80 GB
  +-> vLLM OpenAI-compatible API
       +-> Red Director / sanitized SOC summarizer
```

## Control plane responsibilities

The API, not the operator chat layer, owns:

1. authentication
2. profile selection
3. target-scope validation
4. live-authorization acknowledgement
5. approval verification
6. concurrency admission
7. deterministic module execution
8. result normalization
9. audit records
10. the kill switch

The LLM receives sanitized summaries and finding metadata. It cannot select arbitrary ports, emit
shell commands, modify the network budget, add paths, create payloads or bypass policy.

## Scan execution model

Every profile is a frozen `ScanProfileDefinition` containing:

- level and risk
- port ranges and selected high-value ports
- deterministic module list
- connect timeout
- concurrency request
- maximum follow-up ports
- approval and feature-gate requirements

The global configuration can only reduce concurrency and follow-up limits. It cannot silently make
a profile more aggressive.

The TCP module scans in bounded chunks rather than allocating 65,535 simultaneous tasks. Follow-up
modules run only against discovered ports and are capped independently. Each network action consumes
from an operation budget computed from the selected profile.

## Module trust model

| Module | Network action | Bound |
|---|---|---|
| scope validation | none | local policy only |
| TCP connect | TCP handshake | profile port set, timeout, concurrency and operation budget |
| exposure analysis | none | static service-risk map |
| service banner | connect and limited read | open ports only, response-size cap |
| HTTP headers | `HEAD /` | known web ports only, no redirects |
| TLS inspection | TLS handshake | known TLS ports only, no application payload |
| HTTP methods | `OPTIONS /` | L3/L4 only |
| safe web paths | `HEAD` fixed paths | L3/L4 only, fixed catalog |
| reverse DNS | PTR lookup | one query per target |

There is no generic request-builder, shell adapter, script upload, credential source or exploit
execution path in the scan engine.

## Result model

A scan result contains:

- policy decision and enforced constraints
- exact plan
- module states: planned, completed, partial, skipped or failed
- module duration and network-operation count
- normalized findings with severity, confidence, evidence and remediation
- open-port summary
- coverage percentage
- bounded risk score
- sanitized Thai operator summary

Observations such as an open port are emitted as informational findings. A service is not labelled
vulnerable merely because a socket answered.

## Audit model

The default sink is append-only JSONL at `/tmp/ntshield-redteam-audit.jsonl`. It records scan request
metadata, policy outcome, final status, risk counts, ports and operation totals. Pydantic excludes the
approval code from serialization, and the audit writer never receives it.

For production, route this file to a write-only collector or replace the sink with the NTShield event
API. The scanner should not possess credentials that allow altering historical audit records.

## Trust boundaries

- `control` network: API to model service.
- `lab` network: API to allowlisted targets only.
- no production route from the container network.
- OpenClaw uses a separate gateway/OS identity.
- the API container drops Linux capabilities and runs as a non-root user.
- the L4 profile requires both operator approval and an explicit deployment feature flag.

## Future adapters

Adapters should implement the same policy and evidence contract:

- NTShield asset and incident API
- Apache/MITRE Caldera, constrained to approved abilities
- Atomic Red Team, constrained to approved atomics and disposable lab hosts
- signed scope manifests
- external immutable audit storage
- per-tenant quotas and distributed scan admission
- scheduled purple-team validation with blue-team telemetry assertions
