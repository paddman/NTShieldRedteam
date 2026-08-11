# NTShield Red Team

Controlled AI-assisted adversary emulation and bounded security posture scanning for
**authorized, isolated NTShield labs**.

Version **0.2.0** adds deterministic scan profiles, asynchronous TCP discovery, safe service
inspection, defensive findings, risk scoring and append-only audit records. The LLM is a SOC
summarizer only. It cannot create executors, payloads or shell commands.

## Safety boundary

The control plane enforces all of the following before live execution:

- `NTSHIELD_ENV=lab`
- private IP only and exact CIDR allowlist
- explicit `authorized=true` for every live scan
- authorization reference for L3/L4
- human approval code for L3/L4
- L4 exhaustive scanning disabled by default
- global kill switch
- fixed module catalog, bounded concurrency and request budget
- no exploit payloads, brute force, credential spraying, persistence or arbitrary shell
- JSONL audit events without the approval secret

OpenClaw, a Web UI or another operator client is only an interface. The FastAPI control plane owns
scope, approvals, execution, audit and the kill switch.

## Scan levels

| Level | Profile | TCP scope | Modules | Live approval |
|---:|---|---:|---|---|
| L0 | `passive` | 0 | scope validation and exact plan | No packets sent |
| L1 | `quick` | 46 selected ports | TCP connect and exposure analysis | explicit authorization |
| L2 | `standard` | 1-1024 plus selected infrastructure ports, 1,057 total | L1 plus banner, HTTP headers and TLS | explicit authorization |
| L3 | `deep` | 1-10000 plus selected infrastructure ports, 10,004 total | L2 plus HTTP methods, safe web paths and reverse DNS | authorization reference and approval code |
| L4 | `exhaustive` | 1-65535 | same non-exploit checks as L3 | approval code plus `NTSHIELD_SCAN_ENABLE_EXHAUSTIVE=true` |

L4 exists because sometimes an authorized maintenance window really does need all ports. It is
not enabled merely because someone found a dramatic button label compelling.

See [docs/SCAN_LEVELS.md](docs/SCAN_LEVELS.md) for the module matrix, operation budgets and finding
model.

## API start

```bash
cp .env.example .env
# Replace API/approval secrets and set only the exact isolated lab CIDRs.
docker compose up -d --build
curl http://127.0.0.1:8080/health
```

List profiles and modules:

```bash
curl -s http://127.0.0.1:8080/v1/scan-profiles \
  -H "X-API-Key: change-me"

curl -s http://127.0.0.1:8080/v1/scan-modules \
  -H "X-API-Key: change-me"
```

Plan an L3 scan without sending packets:

```bash
curl -s http://127.0.0.1:8080/v1/scans/plan \
  -H "X-API-Key: change-me" \
  -H "Content-Type: application/json" \
  -d '{
    "tenant_id": "demo-tenant",
    "target_ip": "10.77.10.20",
    "profile": "deep",
    "dry_run": true,
    "operator_id": "soc.operator"
  }'
```

Run an authorized L1 scan:

```bash
curl -s http://127.0.0.1:8080/v1/scans/run \
  -H "X-API-Key: change-me" \
  -H "Content-Type: application/json" \
  -d '{
    "tenant_id": "demo-tenant",
    "target_ip": "10.77.10.20",
    "profile": "quick",
    "dry_run": false,
    "authorized": true,
    "authorization_ref": "CHG-2026-001",
    "operator_id": "soc.operator"
  }'
```

Run an authorized L3 scan:

```bash
curl -s http://127.0.0.1:8080/v1/scans/run \
  -H "X-API-Key: change-me" \
  -H "Content-Type: application/json" \
  -d '{
    "tenant_id": "demo-tenant",
    "target_ip": "10.77.10.20",
    "profile": "deep",
    "dry_run": false,
    "authorized": true,
    "authorization_ref": "CHG-2026-002",
    "operator_id": "redteam.operator",
    "approval_code": "change-me-too"
  }'
```

## Findings and scoring

The scanner returns:

- module status and duration
- actual network-operation count
- open TCP ports
- service-exposure observations
- limited unauthenticated banners
- HTTP security-header observations
- TLS protocol and certificate lifetime
- advertised HTTP methods
- fixed safe-path visibility checks
- reverse-DNS context
- severity, confidence, evidence and remediation for each finding
- coverage percentage and bounded 0-100 risk score

A reachable port is not automatically called a vulnerability. Findings distinguish observation
from validated weakness, an innovation apparently still rare enough to deserve documentation.

## Existing adversary-emulation campaigns

The original fixed Safe Action Catalog remains available:

- `auth-failure-sim`
- `suspicious-process-sim`
- `privilege-change-sim`
- `web-waf-probe`
- `prompt-injection-sim`

```bash
curl -s http://127.0.0.1:8080/v1/campaigns/run \
  -H "X-API-Key: change-me" \
  -H "Content-Type: application/json" \
  -d '{
    "tenant_id": "demo-tenant",
    "scenario_id": "auth-failure-sim",
    "target_ip": "10.77.10.20",
    "dry_run": true
  }'
```

## A100 model service

Recommended single-GPU stack:

| Layer | Choice |
|---|---|
| Model serving | vLLM OpenAI-compatible API |
| Red Director | `Qwen/Qwen3.5-27B` BF16 |
| Campaign workflow | LangGraph |
| Control API | FastAPI |
| Scan engine | deterministic asyncio modules |
| Operator chat | OpenClaw, optional |
| Isolation | internal Docker networks plus dedicated lab VLAN/VM snapshots |

```bash
python -m venv .venv
source .venv/bin/activate
pip install --pre vllm --extra-index-url https://wheels.vllm.ai/nightly
./deploy/vllm-a100.sh
```

The model summarizes sanitized findings. It does not receive arbitrary shell access or permission
to invent new scan modules.

## Development

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
pytest -q
ruff check .
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
