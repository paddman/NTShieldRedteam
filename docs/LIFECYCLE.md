# CALDERA lifecycle and MITRE coverage

PR 3 adds an explicit lifecycle sync step for queued CALDERA campaigns. It does not create an
unbounded background worker. Operators or the NTShield scheduler call a bounded endpoint when they
want a fresh state.

## Flow

```text
queued operation
  -> poll GET /api/v2/operations/{id}
  -> running / paused / cleanup
  -> finished | out_of_time
  -> import sanitized final report
  -> read operation links
  -> verify cleanup
  -> resolve ability metadata
  -> calculate MITRE coverage
  -> store immutable evidence snapshots
```

`cleanup` is treated as transitional. CALDERA sets this state while cleanup links are still running,
then changes the operation to `finished`, or `out_of_time` when cleanup cannot complete in time.

## Sync API

```bash
curl -s -X POST http://127.0.0.1:8080/v1/campaigns/cmp_xxx/caldera/sync \
  -H "X-API-Key: change-me" \
  -H "X-Tenant-ID: demo-tenant" \
  -H "Content-Type: application/json" \
  -d '{"wait_for_terminal":true,"timeout_seconds":120}'
```

The requested timeout is capped by `NTSHIELD_CALDERA_POLL_MAX_TIMEOUT_SECONDS`. A normal call can
also poll once with `wait_for_terminal=false`.

## Final report redaction

The importer keeps ability IDs, ATT&CK metadata, timestamps, platform, executor, result status and
skip reasons. It removes command text, plaintext commands, agent output, usernames, filesystem
locations and fact values before hashing and storing the report.

## Cleanup result

- `pending`: operation is not terminal.
- `passed`: every cleanup link has a finish timestamp and status `0`.
- `failed`: operation timed out, or a cleanup link failed/remained unfinished.
- `not_required`: operation finished and CALDERA declared no cleanup links.

## Coverage calculation

Coverage is calculated per MITRE technique, using read-only CALDERA ability metadata.

- **planned**: ability is in the adversary ordering, executed steps or skipped list.
- **attempted**: at least one step has a non-negative CALDERA status.
- **covered**: at least one step completed with CALDERA status `0`.
- **skipped**: planned ability was skipped and never executed successfully.

`coverage_percent = covered techniques / planned techniques`. Skipped or merely configured
abilities are not reported as successful coverage.
