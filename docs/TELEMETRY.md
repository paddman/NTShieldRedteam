# NTShield telemetry callback

The control plane produces one normalized event after every campaign execution, including blocked
and failed attempts. This matters because a policy denial is security telemetry too, despite humans'
strange habit of logging only disasters after they happen.

## Outbound delivery

Set an allowlisted private callback URL and a shared HMAC secret:

```env
NTSHIELD_TELEMETRY_CALLBACK_URL=http://ntshield:8090/v1/redteam/events
NTSHIELD_TELEMETRY_HMAC_SECRET=replace-me
NTSHIELD_TELEMETRY_ALLOWED_HOSTS=["ntshield"]
```

Headers:

- `Content-Type: application/json`
- `X-NTShield-Event-ID: evt_...`
- `X-NTShield-Signature: sha256=<hex hmac>`

The signature is HMAC-SHA256 over the exact HTTP body. Callback delivery status is stored with the
event. A failed delivery does not erase the local event.

## Inbound detection callback

NTShield can return detections or incidents to:

```text
POST /v1/telemetry/callback
X-NTShield-Signature: sha256=<hex hmac>
```

Example event:

```json
{
  "event_id": "evt_detection_001",
  "tenant_id": "demo-tenant",
  "campaign_id": "cmp_123456789abc",
  "source": "ntshield-xdr",
  "event_type": "incident.detected",
  "severity": "high",
  "observed_at": "2026-08-06T12:00:00Z",
  "target_ip": "10.77.10.20",
  "correlation_id": "inc_123",
  "payload": {"incident_id": "inc_123", "mitre": ["T1087"]}
}
```

`event_id` is idempotent. The callback is rejected when its campaign does not exist or its tenant does
not match the campaign.
