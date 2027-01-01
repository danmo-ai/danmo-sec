ALTER TABLE scans
    ADD COLUMN execution_owner text,
    ADD COLUMN execution_fencing_token bigint NOT NULL DEFAULT 0
        CHECK (execution_fencing_token >= 0),
    ADD COLUMN execution_lease_expires_at timestamptz;

CREATE INDEX scans_execution_lease_idx
    ON scans (execution_lease_expires_at, id)
    WHERE status IN ('queued', 'running', 'waiting_approval', 'cancelling');
