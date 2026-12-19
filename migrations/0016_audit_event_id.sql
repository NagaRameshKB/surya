-- Exactly-once kill-switch audit records (issue #42, docs/design/horizontal-scale.md,
-- section 7). The halt-audit spool delivers at least once, so audit.Recorder.RecordOnce looks
-- for an earlier record with the same payload event_id before it appends. This index keeps
-- that lookup cheap; it changes no row (the ledger stays append-only).
SET LOCAL ROLE surya_owner;

CREATE INDEX audit_records_event_id ON surya.audit_records
  (tenant_id, (payload::jsonb ->> 'event_id'))
  WHERE payload::jsonb ? 'event_id';
