BEGIN;

CREATE TABLE projects (
    id text PRIMARY KEY,
    organization_id text NOT NULL,
    name text NOT NULL,
    data jsonb NOT NULL,
    created_at timestamptz NOT NULL,
    UNIQUE (organization_id, name),
    UNIQUE (organization_id, id)
);
CREATE INDEX projects_organization_idx ON projects (organization_id, created_at DESC);

CREATE TABLE repositories (
    id text PRIMARY KEY,
    organization_id text NOT NULL,
    project_id text NOT NULL,
    relative_path text NOT NULL,
    data jsonb NOT NULL,
    created_at timestamptz NOT NULL,
    UNIQUE (organization_id, project_id, relative_path),
    UNIQUE (organization_id, id, project_id),
    FOREIGN KEY (organization_id, project_id) REFERENCES projects (organization_id, id)
);
CREATE INDEX repositories_project_idx ON repositories (organization_id, project_id);

CREATE TABLE engagements (
    id text PRIMARY KEY,
    organization_id text NOT NULL,
    project_id text NOT NULL,
    repository_id text NOT NULL,
    environment text NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    data jsonb NOT NULL,
    created_at timestamptz NOT NULL,
    FOREIGN KEY (organization_id, repository_id, project_id)
        REFERENCES repositories (organization_id, id, project_id)
);
CREATE INDEX engagements_project_idx ON engagements (organization_id, project_id, created_at DESC);
ALTER TABLE engagements
    ADD UNIQUE (organization_id, id, project_id, repository_id);

CREATE TABLE scans (
    id text PRIMARY KEY,
    organization_id text NOT NULL,
    project_id text NOT NULL,
    engagement_id text NOT NULL,
    repository_id text NOT NULL,
    status text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    scope_hash text NOT NULL,
    idempotency_key text NOT NULL,
    data jsonb NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    UNIQUE (organization_id, idempotency_key),
    FOREIGN KEY (organization_id, engagement_id, project_id, repository_id)
        REFERENCES engagements (organization_id, id, project_id, repository_id)
);

CREATE INDEX scans_project_idx ON scans (organization_id, project_id, created_at DESC);
CREATE INDEX scans_engagement_idx ON scans (organization_id, engagement_id, created_at DESC);
CREATE INDEX scans_active_idx ON scans (organization_id, status, updated_at)
    WHERE status IN ('queued', 'running', 'waiting_approval', 'cancelling');

CREATE TABLE findings (
    id text PRIMARY KEY,
    organization_id text NOT NULL,
    project_id text NOT NULL,
    fingerprint text NOT NULL,
    rule_id text NOT NULL,
    severity text NOT NULL,
    confidence text NOT NULL,
    evidence_level text NOT NULL,
    status text NOT NULL,
    data jsonb NOT NULL,
    first_seen_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    UNIQUE (organization_id, project_id, fingerprint),
    FOREIGN KEY (organization_id, project_id) REFERENCES projects (organization_id, id),
    CHECK (confidence IN ('high', 'medium')),
    CHECK (evidence_level IN ('code_confirmed', 'exploit_validated'))
);
CREATE INDEX findings_project_idx ON findings (organization_id, project_id, last_seen_at DESC);

CREATE TABLE audit_events (
    id text PRIMARY KEY,
    organization_id text NOT NULL,
    actor text NOT NULL,
    action text NOT NULL,
    resource_type text NOT NULL,
    resource_id text NOT NULL,
    data jsonb NOT NULL,
    created_at timestamptz NOT NULL
);
CREATE INDEX audit_events_organization_idx
    ON audit_events (organization_id, created_at DESC, id DESC);

COMMIT;
