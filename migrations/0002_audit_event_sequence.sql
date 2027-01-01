ALTER TABLE audit_events
    ADD COLUMN sequence bigint GENERATED ALWAYS AS IDENTITY;
CREATE UNIQUE INDEX audit_events_sequence_idx ON audit_events (sequence);
