ALTER TABLE findings
    ADD COLUMN revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    ADD COLUMN assignee text,
    ADD COLUMN resolution_note text,
    ADD COLUMN risk_expires_at timestamptz,
    ADD COLUMN updated_at timestamptz;
UPDATE findings SET updated_at = last_seen_at;
ALTER TABLE findings ALTER COLUMN updated_at SET NOT NULL;

CREATE TABLE finding_remediations (
    id text PRIMARY KEY,
    organization_id text NOT NULL,
    project_id text NOT NULL,
    finding_id text NOT NULL REFERENCES findings(id),
    kind text NOT NULL,
    external_ref text NOT NULL,
    url text,
    status text NOT NULL,
    data jsonb NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    UNIQUE (finding_id, kind, external_ref)
);
CREATE INDEX finding_remediations_finding_idx
    ON finding_remediations (organization_id, project_id, finding_id, created_at DESC);

CREATE TABLE finding_retests (
    id text PRIMARY KEY,
    organization_id text NOT NULL,
    project_id text NOT NULL,
    finding_id text NOT NULL REFERENCES findings(id),
    occurrence_id text NOT NULL,
    scan_id text NOT NULL UNIQUE REFERENCES scans(id),
    status text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    evidence text,
    data jsonb NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    completed_at timestamptz,
    UNIQUE (finding_id, scan_id)
);
CREATE INDEX finding_retests_finding_idx
    ON finding_retests (organization_id, project_id, finding_id, created_at DESC);