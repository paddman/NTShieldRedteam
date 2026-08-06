# NTShield Red Team

Controlled AI-assisted adversary emulation for **authorized, isolated NTShield labs**.
The project demonstrates Red-vs-Blue workflows without giving an LLM arbitrary shell access.

## Recommended stack for one NVIDIA A100 80 GB

| Layer | Choice |
|---|---|
| Model serving | vLLM OpenAI-compatible API |
| Red Director model | `Qwen/Qwen3.5-27B` BF16 |
| Workflow | LangGraph |
| Control API | FastAPI |
| Operator chat | OpenClaw, optional |
| Execution | Fixed Safe Action Catalog; Caldera/Atomic adapters later |
| Isolation | Docker networks plus dedicated lab VLAN/VM snapshots |

**OpenClaw is an operator gateway, not the security boundary.** The API owns scope validation,
approvals, execution, audit and the kill switch.

## Included MVP scenarios

- `auth-failure-sim`
- `suspicious-process-sim`
- `privilege-change-sim`
- `web-waf-probe`
- `prompt-injection-sim`

The first release contains harmless synthetic telemetry and a bounded HTTP visibility probe only.
It deliberately contains no exploit payloads, credential theft, persistence, destructive actions,
public-target scanning or arbitrary command execution.

## Start

```bash
cp .env.example .env
# Change API and approval secrets, then set the exact lab CIDRs.
docker compose up -d
curl http://127.0.0.1:8080/health
```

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
    "dry_run": true
  }'
```

## Run the model directly on A100

```bash
python -m venv .venv
source .venv/bin/activate
pip install --pre vllm --extra-index-url https://wheels.vllm.ai/nightly
./deploy/vllm-a100.sh
```

The default context is intentionally capped at 32k to leave operational headroom. Increase it only
after measuring KV-cache usage and concurrency. A context length printed on a model card is not a
commandment from the heavens.

## OpenClaw integration

Install the bundled skill into a dedicated OpenClaw workspace:

```bash
openclaw skills install ./integrations/openclaw --as ntshield-redteam
```

Configure OpenClaw with sandbox mode enabled, no elevated tools, no Docker socket mount, and no
production credentials. Use a separate Gateway/OS user for this lab trust boundary.

## Development

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
pytest -q
ruff check .
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
