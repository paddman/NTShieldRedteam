# Database migrations

For a persistent lab database, apply SQL migrations with a database owner account before starting
API replicas:

```bash
psql "$NTSHIELD_DATABASE_DSN" -v ON_ERROR_STOP=1 \
  -f migrations/0002_caldera_telemetry_audit.sql
```

`NTSHIELD_DATABASE_AUTO_CREATE=true` is convenient for a disposable demo, but SQLAlchemy
`create_all()` does not install the PostgreSQL immutability triggers. Persistent environments should
apply the migration and then set `NTSHIELD_DATABASE_AUTO_CREATE=false`.
