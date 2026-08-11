# NTShield Red Team

**Controlled AI-assisted adversary emulation and bounded security scanning for authorized, isolated NTShield labs.**

NTShield Red Team เป็น Control Plane สำหรับทำ Red-vs-Blue / Purple Team validation โดยแยกบทบาทชัดเจน:

- FastAPI และ Policy Engine เป็นผู้ตัดสิน scope, approval, budget, kill switch และ audit
- Safe Scanner เชื่อมต่อเฉพาะ IP ภายใน CIDR ที่กำหนด ไม่รับ hostname และไม่ follow redirect
- Safe Action Catalog ทำได้เฉพาะ scenario ที่บันทึกไว้ ไม่มี arbitrary shell หรือ user-supplied command
- LLM ใช้สรุปผลและจัดลำดับแก้ไขเท่านั้น ไม่ได้รับสิทธิ์สร้าง executor หรือ payload
- ผลสแกนถูกเก็บเป็น JSON และผูกด้วย SHA-256 evidence digest
- Audit log เป็น append-only HMAC hash chain เพื่อตรวจความต่อเนื่องย้อนหลัง

> ใช้เฉพาะระบบที่ได้รับอนุญาตอย่างชัดเจนและอยู่ใน isolated lab เท่านั้น ระบบปฏิเสธ public IP โดยออกแบบ

## สิ่งที่เพิ่มใน v0.2.0

- Scan profiles 5 ระดับ ตั้งแต่ Quick Discovery ถึง Full TCP Surface 1–65535
- TCP connect scanner แบบ pure Python ไม่เรียก shell, Nmap หรือ subprocess
- HTTP/TLS metadata, security headers, cookie flags, certificate metadata และ safe path checks
- Controlled validation สำหรับ CORS, HTTP methods และ benign WAF canary โดยไม่ส่ง exploit payload
- Custom port list พร้อม per-level limit
- Approval, authorization reference และ Level 5 acknowledgement
- Runtime kill-switch file ที่หยุดงานระหว่างสแกนได้
- Per-target cooldown และ global parallel-job limit
- Risk scoring, finding deduplication และ remediation
- Operator Console แบบ self-contained ที่ `/console/`
- Local JSON result store และ API สำหรับ scan history
- HMAC hash-chain audit verification
- CI, hardened non-root Docker image และ unit tests
- Safe synthetic scenarios เพิ่มจาก 5 เป็น 12 รายการ

## ระดับการสแกน

| Level | Profile | พอร์ตเริ่มต้น | Checks หลัก | การอนุมัติ |
|---:|---|---:|---|---|
| 1 | Quick Discovery | 27 common ports | TCP connect, service hint, exposure review | ไม่ต้องใช้ approval |
| 2 | Standard Surface | TCP 1–256 + high-value ports | passive banner, HTTP headers, TLS metadata | ไม่ต้องใช้ approval |
| 3 | Deep Configuration | TCP 1–1024 + high-value ports | cookies, certificate, safe paths, management exposure | ต้องใช้ approval |
| 4 | Controlled Validation | TCP 1–10000 + high-value ports | CORS preflight, HTTP methods, benign WAF canary | approval + authorization reference |
| 5 | Full TCP Surface | TCP 1–65535 | Full surface + controlled validation | ปิดโดยค่าเริ่มต้น, approval + reference + acknowledgement |

ทุกระดับมี concurrency, timeout, duration และ request budget ของตัวเอง และยังถูกครอบด้วย global cap จาก environment variables อีกชั้นหนึ่ง

### สิ่งที่ระบบไม่ทำ

- ไม่สแกน public IP
- ไม่รับ CIDR หรือ hostname จาก scan request; หนึ่ง request ต่อหนึ่ง IP
- ไม่ส่ง credential และไม่ทำ brute force
- ไม่ execute exploit, shell, script หรือ user-defined payload
- ไม่ follow HTTP redirect ไปยังปลายทางอื่น
- ไม่ submit form หรือใช้ state-changing HTTP methods
- ไม่ทำ persistence, evasion, destructive action หรือ data exfiltration
- ไม่ตีความว่า “พอร์ตเปิด” เท่ากับ “ยืนยันช่องโหว่แล้ว”

## Architecture

```text
Operator Console / API Client / OpenClaw
                 |
                 v
        FastAPI Control Plane
                 |
       +---------+----------+
       |                    |
       v                    v
Campaign Orchestrator   Scan Orchestrator
(LangGraph)             (bounded async jobs)
       |                    |
       v                    v
Deny-by-default Policy Engine
       |
       +-> env must be lab
       +-> private IP + explicit CIDR allowlist
       +-> scan-level ceiling
       +-> approval / authorization reference
       +-> Level 5 feature flag + acknowledgement
       +-> runtime kill switch
       +-> cooldown + parallel job cap
       |
       +---------+----------+
                 |
       +---------+----------+
       |                    |
       v                    v
Safe Action Catalog     Safe TCP/HTTP/TLS Scanner
       |                    |
       +---------+----------+
                 |
       Evidence digest + JSON result store
                 |
       HMAC chained audit log
                 |
       Optional Local LLM summarizer
```

รายละเอียดเพิ่มอยู่ใน [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/SCAN_LEVELS.md](docs/SCAN_LEVELS.md) และ [docs/SAFETY.md](docs/SAFETY.md)

## เริ่มใช้งานด้วย Docker Compose

```bash
cp .env.example .env
# แก้ API key, approval secret, audit signing key และ allowed CIDRs ก่อน

docker compose up -d --build
```

Compose network `lab` มี route ออกผ่าน host เพื่อเข้าถึง private lab CIDR ที่ allowlist ไว้ ส่วน Policy Engine ยังปฏิเสธ public IP และ IP นอก scope. สำหรับ appliance จริงควรผูก interface นี้กับ VLAN/VRF สำหรับทดสอบโดยเฉพาะ ไม่ควรใช้ production default route แบบรวมทุกอย่างไว้แล้วหวังว่ามนุษย์จะไม่พลาด

ระบบยอมให้เปิดหน้า health และทำ dry-run ด้วยค่า placeholder แต่จะปฏิเสธ active scan จนกว่าจะเปลี่ยน API key, approval secret และ audit signing key ใน `.env`

เปิด Operator Console:

```text
http://127.0.0.1:8080/console/
```

เปิด AI summarizer บน A100:

```bash
docker compose --profile ai up -d --build
```

ตรวจ health:

```bash
curl -s http://127.0.0.1:8080/health | jq
```

## API ที่สำคัญ

| Method | Endpoint | หน้าที่ |
|---|---|---|
| GET | `/health` | สถานะ API, environment, kill switch และ scan ceiling |
| GET | `/v1/safety` | ค่า safety boundary ที่มีผลจริง |
| GET | `/v1/scenarios` | รายการ synthetic/adversary-emulation scenarios |
| POST | `/v1/campaigns/run` | รัน catalogued scenario |
| GET | `/v1/scan-profiles` | รายละเอียด scan level 1–5 |
| POST | `/v1/scans/plan` | ตรวจ policy และ budget โดยไม่เริ่มงาน |
| POST | `/v1/scans/run` | รัน dry-run หรือ active bounded scan |
| GET | `/v1/scans` | ดู scan history |
| GET | `/v1/scans/{scan_id}` | อ่านผลสแกนและ evidence digest |
| GET | `/v1/audit/verify` | ตรวจ HMAC audit chain |

ทุก endpoint ใต้ `/v1` ต้องส่ง:

```text
X-API-Key: <NTSHIELD_API_KEY>
```

## Preview Level 1

```bash
curl -s http://127.0.0.1:8080/v1/scans/plan \
  -H "X-API-Key: replace-with-your-api-key" \
  -H "Content-Type: application/json" \
  -d '{
    "tenant_id": "demo-tenant",
    "operator_id": "redteam-operator",
    "target_ip": "10.77.10.20",
    "level": 1,
    "dry_run": true
  }' | jq
```

## รัน Level 2

Level 1–2 ไม่ต้องใช้ approval แต่ target ยังต้องอยู่ใน allowlisted lab CIDR:

```bash
curl -s http://127.0.0.1:8080/v1/scans/run \
  -H "X-API-Key: replace-with-your-api-key" \
  -H "Content-Type: application/json" \
  -d '{
    "tenant_id": "demo-tenant",
    "operator_id": "redteam-operator",
    "target_ip": "10.77.10.20",
    "level": 2,
    "dry_run": false,
    "purpose": "Monthly attack-surface baseline"
  }' | jq
```

## รัน Level 3

```bash
curl -s http://127.0.0.1:8080/v1/scans/run \
  -H "X-API-Key: replace-with-your-api-key" \
  -H "Content-Type: application/json" \
  -d '{
    "tenant_id": "demo-tenant",
    "operator_id": "redteam-operator",
    "target_ip": "10.77.10.20",
    "level": 3,
    "dry_run": false,
    "approval_code": "replace-with-approval-secret",
    "purpose": "Approved deep configuration review"
  }' | jq
```

## รัน Level 4

Level 4 ต้องมี approval และเลขอ้างอิงการอนุมัติ/change ticket:

```bash
curl -s http://127.0.0.1:8080/v1/scans/run \
  -H "X-API-Key: replace-with-your-api-key" \
  -H "Content-Type: application/json" \
  -d '{
    "tenant_id": "demo-tenant",
    "operator_id": "redteam-operator",
    "target_ip": "10.77.10.20",
    "level": 4,
    "dry_run": false,
    "approval_code": "replace-with-approval-secret",
    "authorization_ref": "CHG-2026-00123",
    "purpose": "Controlled HTTP and network validation"
  }' | jq
```

## เปิดและรัน Level 5

Level 5 ปิดไว้โดยค่าเริ่มต้น. ต้องแก้ `.env` แล้ว restart API:

```dotenv
NTSHIELD_MAX_SCAN_LEVEL=5
NTSHIELD_ENABLE_LEVEL5=true
```

Request ต้องมี acknowledgement ที่ตรงทุกตัวอักษร:

```bash
curl -s http://127.0.0.1:8080/v1/scans/run \
  -H "X-API-Key: replace-with-your-api-key" \
  -H "Content-Type: application/json" \
  -d '{
    "tenant_id": "demo-tenant",
    "operator_id": "lead-redteam",
    "target_ip": "10.77.10.20",
    "level": 5,
    "dry_run": false,
    "approval_code": "replace-with-approval-secret",
    "authorization_ref": "ROE-2026-Q3-004",
    "level5_acknowledgement": "AUTHORIZED_LAB_FULL_SCAN",
    "purpose": "Authorized full TCP surface review"
  }' | jq
```

Level 5 เป็น full TCP-connect surface scan เท่านั้น ไม่ใช่ exploitation mode

## Custom ports

สามารถระบุพอร์ตเองได้ แต่จำนวนต้องไม่เกิน budget ของ profile:

```json
{
  "tenant_id": "demo-tenant",
  "target_ip": "10.77.10.20",
  "level": 2,
  "dry_run": true,
  "ports": [22, 80, 443, 8000, 8080, 8443]
}
```

Policy response จะคืน effective limits เช่น port count, concurrency, duration และ request budget

## Runtime kill switch

เปิด kill switch โดยไม่ต้องแก้ environment หรือ restart:

```bash
docker compose exec api touch /data/KILL_SWITCH
```

Scanner จะตรวจ file นี้ทั้งก่อนเริ่มและระหว่าง worker loops. งานที่กำลังทำจะจบด้วยสถานะ `aborted` หรือ `partial`

ปิด kill switch:

```bash
docker compose exec api rm -f /data/KILL_SWITCH
```

ตรวจสถานะ:

```bash
curl -s http://127.0.0.1:8080/health | jq .kill_switch
```

## Audit integrity

แต่ละ scan result จะสร้าง audit record ที่มี:

- scan ID, tenant, operator และ authorization reference
- target IP และ scan level
- policy decision และ execution status
- risk score, open-port count และ finding count
- SHA-256 digest ของ plan, policy, execution และ summary
- previous chain hash และ HMAC chain hash

ตรวจ chain:

```bash
curl -s http://127.0.0.1:8080/v1/audit/verify \
  -H "X-API-Key: replace-with-your-api-key" | jq
```

Audit signing key ต้องเก็บแยกจาก data volume ใน production. Hash chain ทำให้ตรวจการแก้ไขได้ แต่ไม่แทน immutable/WORM storage

## AI บน A100 80 GB

ค่าเริ่มต้นใช้:

| Layer | Choice |
|---|---|
| Model serving | vLLM OpenAI-compatible API |
| Red Director | `Qwen/Qwen3.5-27B` BF16 |
| Context | 32k |
| Function | สรุป evidence, จัดลำดับ remediation และบอกข้อจำกัด |

LLM ไม่ได้กำหนด target, port, executor, policy หรือ approval. หาก model service ใช้งานไม่ได้ API จะคืน deterministic fallback summary และ scan ยังทำงานต่อได้

รัน model โดยตรง:

```bash
python -m venv .venv
source .venv/bin/activate
pip install --pre vllm --extra-index-url https://wheels.vllm.ai/nightly
./deploy/vllm-a100.sh
```

## OpenClaw integration

```bash
openclaw skills install ./integrations/openclaw --as ntshield-redteam
```

OpenClaw เป็น operator gateway ไม่ใช่ security boundary. ต้องใช้ sandbox mode, ไม่มี elevated tools, ไม่ mount Docker socket และไม่เก็บ production credentials

## Development

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
pytest -q
ruff check .
```

CI ทำ compile, unit tests และ Ruff บน Python 3.11 และ 3.12

## ข้อจำกัดที่ตั้งใจไว้

- เวอร์ชันนี้เป็น TCP connect scanner; ยังไม่มี UDP, ICMP discovery หรือ authenticated configuration audit
- TLS metadata ไม่ทำ trust validation เพราะ target เป็น IP และระบบไม่ได้รับ hostname/SNI จากผู้ใช้
- HTTP checks ไม่อ่าน response body และไม่ crawl link เพื่อคุม data exposure กับ request budget
- Result store เป็น JSON สำหรับ single-node lab; production multi-worker ควรเปลี่ยนเป็น database/object storage
- Cooldown เป็น process-local; deployment หลาย replica ควรใช้ Redis หรือ distributed lease
- Open port และ missing header เป็น evidence สำหรับ triage ไม่ใช่ข้อสรุป exploitability

## Roadmap ที่ปลอดภัย

- Signed Rules of Engagement และ time-window enforcement
- mTLS operator/API authentication และ RBAC
- PostgreSQL/ClickHouse evidence backend
- Distributed rate limiter และ queued/cancellable scan jobs
- Safe authenticated configuration checks ผ่าน dedicated read-only credentials
- NTShield incident API integration และ Purple Team detection coverage matrix
- Caldera/Atomic adapters เฉพาะ allowlisted abilities พร้อม isolated runner และ dual approval
