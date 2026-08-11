# Changelog

## 0.2.0 - 2026-08-11

### Added

- L0 passive, L1 quick, L2 standard, L3 deep and L4 exhaustive scan profiles
- asynchronous bounded TCP connect scanner
- sensitive-service exposure analysis
- limited passive banner collection
- HTTP security-header inspection
- TLS protocol and certificate-lifetime inspection
- HTTP method and fixed safe-path checks for L3/L4
- reverse-DNS context
- normalized findings with severity, confidence, evidence and remediation
- coverage and bounded risk scoring
- explicit live-authorization acknowledgement and authorization references
- global active-scan admission limit
- per-profile concurrency, follow-up and operation budgets
- exhaustive-profile deployment feature gate
- append-only JSONL audit records
- scan profile, module, plan and run API endpoints
- hardened non-root Docker image and optional vLLM Compose profile
- GitHub Actions test/lint workflow
- scan-level, architecture and OpenClaw documentation

### Preserved

- fixed adversary-emulation campaign catalog
- deny-by-default private CIDR policy
- approval code for elevated actions
- global kill switch
- LLM as a constrained summarizer only

### Explicitly not included

- public target scanning
- arbitrary shell or script execution
- exploit payloads
- brute force or credential spraying
- persistence or destructive actions
- unrestricted URL/path probing
