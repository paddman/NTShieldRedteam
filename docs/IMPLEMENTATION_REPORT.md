# NTShield Red Team v0.2.0 Implementation Report

## Scope delivered

This release extends the original control-plane MVP with a bounded active scanner and operator workflow while preserving the deny-by-default lab boundary.

### Scan engine

- Five fixed scan levels from 27 common TCP ports to TCP 1–65535.
- Per-profile connection concurrency, connect timeout, job deadline and HTTP/TLS request budget.
- Custom ports with per-level maximums and deterministic port-set digest.
- Pure Python `asyncio` TCP connect discovery. No shell, subprocess, Nmap invocation or uploaded command.
- Passive greeting reads only on protocols that speak first.
- Bounded HTTP `HEAD`, `OPTIONS` and one streamed benign `GET` canary.
- TLS version, cipher, certificate dates, subject/issuer, self-signed state and SHA-256 fingerprint metadata.
- Runtime kill-switch checks during discovery and enrichment.

### Findings and evidence

- Service exposure, web hardening, cookie, TLS, safe-path, CORS and advertised-method findings.
- Confidence, severity, evidence, tags and remediation per finding.
- Stable finding IDs, deduplication and bounded 0–100 risk score.
- SHA-256 digest covering plan, policy, execution evidence and summary.
- Atomic JSON result store.
- Append-only HMAC-SHA256 audit hash chain with verification endpoint.

### Policy and operations

- Private IP and explicit CIDR allowlist.
- Scan-level ceiling and feature flags.
- Human approval for Level 3–5 active scans.
- Authorization/change reference for Level 4–5.
- Exact Level 5 authorized-lab acknowledgement.
- Active execution denied while example/default secrets remain configured.
- Per-target cooldown and process-wide parallel-job semaphore.
- Self-contained electric-blue Operator Console.
- Optional local LLM summary with deterministic fallback when the model client/service is unavailable.

## Verification completed

- `python -m compileall -q .`: passed.
- `pytest -q`: **39 tests passed**.
- JavaScript syntax via `node --check`: passed.
- Bash syntax via `bash -n`: passed.
- Docker Compose, scenario and GitHub Actions YAML parsing: passed.
- FastAPI OpenAPI generation: passed, 10 paths, version 0.2.0.
- Python wheel build and isolated package-data install using local build tools: passed.
- Reconstructed v0.1.0 source files were verified against every Git blob SHA on repository `main` before generating the patch.

## Environment limitations during verification

- A Docker daemon was not available, so an actual image build and container runtime smoke test were not executed here.
- Ruff was not installed locally. CI installs the declared development dependencies and runs `ruff check .` on Python 3.11 and 3.12.
- No live Level 4/5 network was scanned. Tests use dry-run behavior and a local ephemeral TCP listener only.

## Security interpretation

The scanner inventories reachable services and identifies deterministic configuration signals. It does not prove exploitability. Findings should be validated against system ownership, intended exposure and configuration evidence before remediation or escalation.
