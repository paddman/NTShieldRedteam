# NTShield Red Team

Controlled AI-assisted adversary emulation for **authorized, isolated NTShield labs**.
The project demonstrates Red-vs-Blue workflows without giving an LLM arbitrary shell access.

## Stack for one NVIDIA A100 80 GB

| Layer | Choice |
|---|---|
| Model serving | vLLM OpenAI-compatible API |
| Red Director model | `Qwen/Qwen3.5-27B` BF16 |
| Workflow | LangGraph |
| Control API | FastAPI |
| Audit and evidence | PostgreSQL |
| Adversary emulation | CALDERA REST API v2, optional |
| Operator chat | OpenClaw, optional gateway only |
| Isolation | Docker networks plus dedicated lab VLAN/VM snapshots |

**OpenClaw is an operator gateway, not the security boundary.** The API owns scope validation,
approvals, execution, tenant checks, audit, evidence hashing and the kill switch.

## PR 3 capabilities

- Bounded CALDERA operation polling with one-shot or wait-for-terminal modes.
- `cleanup` treated as an in-progress state; terminal import starts at `finished` or `out_of_time`.
- Idempotent final report import with command, output, username and fact-value redaction.
- Cleanup verification from CALDERA operation links.
- MITRE technique coverage split into planned, attempted, covered, failed and skipped results.
- PostgreSQL lifecycle fields and per-technique coverage records.
- Immutable SHA-256 evidence snapshots for operation state, final report, cleanup and coverage.
- Tenant-scoped lifecycle and MITRE coverage APIs.

## Included scenarios

- `auth-failure-sim`
- `suspicious-process-sim`
- `privilege-change-sim`
- `web-waf-probe`
- `prompt-injection-sim`
- `caldera-discovery-emulation`

The catalog contains synthetic telemetry, a bounded HTTP visibility probe and one configured CALDERA
profile hook. It deliberately contains no exploit payloads, credential theft, persistence,
destructive actions, public-target scanning or arbitrary command execution.

## Start

```bash
cp .env.example .env
# Replace every secret and set exact private lab CIDRs.
docker compose up -d
curl http://127.0.0.1:8080/health
```

For a persistent database, apply migrations in order and disable automatic schema creation:

```bash
psql "$NTSHIELD_DATABASE_DSN" -v ON_ERROR_STOP=1 \
  -f migrations/0002_caldera_telemetry_audit.sql
psql "$NTSHIELD_DATABASE_DSN" -v ON_ERROR_STOP=1 \
  -f migrations/0003_caldera_lifecycle_mitre_coverage.sql
```

## Run a safe campaign

List scenarios:

```bash
curl -s http://127.0.0.1:8080/v1/scenarios \
  -H "X-API-Key: change-me"
```

Run a dry campaign:

```bash
curl -s http://127.0.0.1:8080/v1/campaigns/run \
  -H "X-API-Key: change-me" \
  -H "Content-Type: application/json" \
  -d '{
    "tenant_id": "demo-tenant",
    "scenario_id": "auth-failure-sim",
    "target_ip": "10.77.10.20",
    "requested_by": "soc-demo",
    "dry_run": true
  }'
```

Retrieve a campaign and its evidence:

```bash
curl -s http://127.0.0.1:8080/v1/campaigns/cmp_xxx \
  -H "X-API-Key: change-me" \
  -H "X-Tenant-ID: demo-tenant"

curl -s http://127.0.0.1:8080/v1/campaigns/cmp_xxx/evidence \
  -H "X-API-Key: change-me" \
  -H "X-Tenant-ID: demo-tenant"
```

## CALDERA lifecycle sync

Poll once:

```bash
curl -s -X POST http://127.0.0.1:8080/v1/campaigns/cmp_xxx/caldera/sync \
  -H "X-API-Key: change-me" \
  -H "X-Tenant-ID: demo-tenant" \
  -H "Content-Type: application/json" \
  -d '{"wait_for_terminal":false}'
```

Wait within the configured bound, import the final report, verify cleanup and calculate coverage:

```bash
curl -s -X POST http://127.0.0.1:8080/v1/campaigns/cmp_xxx/caldera/sync \
  -H "X-API-Key: change-me" \
  -H "X-Tenant-ID: demo-tenant" \
  -H "Content-Type: application/json" \
  -d '{"wait_for_terminal":true,"timeout_seconds":120}'
```

Retrieve coverage:

```bash
curl -s http://127.0.0.1:8080/v1/campaigns/cmp_xxx/mitre-coverage \
  -H "X-API-Key: change-me" \
  -H "X-Tenant-ID: demo-tenant"
```

CALDERA runs separately on an isolated lab VM or network. Configure only approved profiles and never
put a CALDERA API key into OpenClaw.

See [docs/CALDERA.md](docs/CALDERA.md) and [docs/LIFECYCLE.md](docs/LIFECYCLE.md).

## NTShield telemetry loop

The control plane sends a normalized signed event after each execution and accepts signed detection
callbacks from NTShield. Callback events are idempotent and must match an existing tenant/campaign.

See [docs/TELEMETRY.md](docs/TELEMETRY.md).

## Run the model directly on A100

```bash
python -m venv .venv
source .venv/bin/activate
pip install --pre vllm --extra-index-url https://wheels.vllm.ai/nightly
./deploy/vllm-a100.sh
```

The default context is capped at 32k to leave VRAM for KV cache and concurrent
requests. A huge model
context value is a capability, not a legal obligation to consume every byte of memory.

## Development

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
python -m compileall -q ntshield_redteam
ruff check .
pytest -q
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
