import type * as ApiTypes from "./generated/types.gen";

export type Project = ApiTypes.Project;
export type ProjectView = ApiTypes.ProjectView;
export type Repository = ApiTypes.Repository;
export type Engagement = ApiTypes.Engagement;
export type ScanRun = ApiTypes.ScanRun;
export interface FindingOccurrence { id: string; createdAt?: string; }
export type Finding = Omit<ApiTypes.Finding, "occurrences"> & {
  revision: number;
  occurrences: FindingOccurrence[];
  assignee?: string | null;
  riskExpiresAt?: string | null;
};
export type FindingTriageStatus = "open" | "triaged" | "fix_ready" | "false_positive" | "accepted_risk";
export interface FindingTriageInput {
  status: FindingTriageStatus;
  assignee: string;
  note: string;
  riskExpiresAt: string | null;
  revision: number;
}
export type FindingRemediationKind = "work_session" | "branch" | "pull_request" | "commit";
export type FindingRemediationStatus = "ready" | "in_progress" | "merged";
export interface FindingRemediation {
  id: string;
  organizationId: string;
  projectId: string;
  findingId: string;
  kind: FindingRemediationKind;
  externalRef: string;
  url: string | null;
  status: FindingRemediationStatus;
  createdAt: string;
  updatedAt: string;
}
export interface FindingRemediationInput {
  kind: FindingRemediationKind;
  externalRef: string;
  url: string | null;
  status: FindingRemediationStatus;
}
export type FindingRetestStatus = "pending" | "running" | "not_observed" | "still_present" | "failed" | "cancelled" | "confirmed_resolved";
export interface FindingRetest {
  id: string;
  organizationId: string;
  projectId: string;
  findingId: string;
  occurrenceId: string | null;
  scanId: string;
  status: FindingRetestStatus;
  revision: number;
  evidence: string;
  createdAt: string;
  updatedAt: string;
  completedAt: string | null;
}
export interface FindingRetestAccepted { scan: ScanRun; retest: FindingRetest; }
export type AuditEvent = ApiTypes.AuditEvent;

export type IntelligenceSource = "osv" | "cve_list" | "cisa_kev" | "nvd" | "epss" | "github_advisory";
export type SyncMode = "incremental" | "full";
export type SourceRunStatus = "idle" | "running" | "ready" | "stale" | "failed";
export interface SourceStatus {
  source: IntelligenceSource;
  status: SourceRunStatus;
  cursor: string | null;
  lastAttemptAt: string | null;
  lastSuccessAt: string | null;
  sourceModifiedAt: string | null;
  recordsSynced: number;
  lastError: string | null;
}
export interface SyncAccepted { runId: string; source: IntelligenceSource; status: string; }
export interface AdvisorySummary {
  id: string;
  primaryId: string;
  aliases: string[];
  summary: string;
  publishedAt: string | null;
  modifiedAt: string | null;
  withdrawnAt: string | null;
  updatedAt: string;
  sources: IntelligenceSource[];
  knownExploited: boolean;
  epssScore: number | null;
}
export interface SourceAttribution {
  source: IntelligenceSource;
  sourceId: string;
  sourceModifiedAt: string | null;
  payloadHash: string;
  license: string | null;
  syncedAt: string;
}
export type RangeEvent = { introduced: string } | { fixed: string } | { lastAffected: string } | { limit: string };
export interface VersionRange {
  kind: "semver" | "ecosystem" | "comparator";
  events?: RangeEvent[];
  expression: string | null;
}
export interface AffectedPackage {
  ecosystem: string;
  packageName: string;
  purl: string | null;
  ranges: VersionRange[];
  versions: string[];
}
export interface ExploitationSignal {
  kind: string;
  active: boolean;
  score: number | null;
  percentile: number | null;
  observedAt: string | null;
  modelVersion: string | null;
  data: unknown;
}
export interface AdvisoryDetail extends AdvisorySummary {
  details: string;
  attributions: SourceAttribution[];
  affected: AffectedPackage[];
  signals: ExploitationSignal[];
}
export interface DependencyInput {
  ecosystem: string;
  name: string;
  version: string;
  purl: string | null;
  sourceFile: string;
}
export interface DependencySnapshot {
  id: string;
  organizationId: string;
  projectId: string;
  repositoryRevision: string;
  dependencies: DependencyInput[];
  createdAt: string;
}
export type ExposureStatus = "open" | "resolved" | "unknown";
export interface Exposure {
  id: string;
  organizationId: string;
  projectId: string;
  advisoryId: string;
  primaryId: string;
  ecosystem: string;
  packageName: string;
  version: string;
  sourceFile: string;
  status: ExposureStatus;
  snapshotId: string;
  knownExploited: boolean;
  epssScore: number | null;
  firstSeenAt: string;
  lastSeenAt: string;
  resolvedAt: string | null;
}
export interface InventoryResult {
  snapshot: DependencySnapshot;
  exposures: Exposure[];
  unknownMatches: number;
}

export interface Page<T> { items: T[]; nextCursor: string | null; }
export interface AuthConfig {
  serverUrl: string;
  accessToken: string;
  organizationId: string;
  subject: string;
  roles: string;
}
export interface CursorQuery { limit?: number; cursor?: string; }

export class ApiError extends Error {
  constructor(message: string, readonly status: number, readonly code = "request_failed") {
    super(message);
    this.name = "ApiError";
  }
}

export class ApiClient {
  constructor(private readonly auth: AuthConfig) {}

  private async request<T>(path: string, options: { method?: string; body?: unknown; idempotencyKey?: string } = {}): Promise<T> {
    const headers = new Headers();
    if (this.auth.accessToken) headers.set("Authorization", `Bearer ${this.auth.accessToken}`);
    else {
      headers.set("x-organization-id", this.auth.organizationId);
      headers.set("x-subject", this.auth.subject);
      headers.set("x-roles", this.auth.roles);
    }
    if (options.body !== undefined) headers.set("Content-Type", "application/json");
    if (options.idempotencyKey) headers.set("Idempotency-Key", options.idempotencyKey);
    const response = await fetch(`${this.auth.serverUrl}${path}`, {
      method: options.method ?? "GET", headers,
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
    });
    const text = await response.text();
    let value: unknown = null;
    if (text) {
      try { value = JSON.parse(text); }
      catch { throw new ApiError("服务器返回了无效 JSON", response.status, "invalid_response"); }
    }
    if (!response.ok) {
      const problem = value as { detail?: string; code?: string } | null;
      throw new ApiError(problem?.detail ?? `请求失败（${response.status}）`, response.status, problem?.code);
    }
    return value as T;
  }

  listProjects(query: CursorQuery = {}) { return this.request<Page<ProjectView>>(`/v1/projects${pageQuery(query)}`); }
  createProject(input: { name: string; repositoryName: string; repositoryPath: string }) {
    return this.request<{ project: Project; repository: Repository }>("/v1/projects", { method: "POST", body: input });
  }
  createEngagement(projectId: string, input: { repositoryId: string; expiresInSeconds?: number; environment?: string }) {
    return this.request<Engagement>(`/v1/projects/${projectId}/engagements`, { method: "POST", body: input });
  }
  listScans(query: CursorQuery = {}) { return this.request<Page<ScanRun>>(`/v1/scans${pageQuery(query)}`); }
  createScan(input: { engagementId: string; goal: string; idempotencyKey: string }) {
    return this.request<ScanRun>(`/v1/engagements/${input.engagementId}/scans`, {
      method: "POST", body: { goal: input.goal }, idempotencyKey: input.idempotencyKey,
    });
  }
  cancelScan(scanId: string) { return this.request<ScanRun>(`/v1/scans/${scanId}/cancel`, { method: "POST" }); }
  listFindings(projectId: string, query: CursorQuery = {}) {
    return this.request<Page<Finding>>(`/v1/projects/${projectId}/findings${pageQuery(query)}`);
  }
  triageFinding(id: string, input: FindingTriageInput) {
    return this.request<Finding>(`/v1/findings/${encodeURIComponent(id)}/triage`, { method: "POST", body: input });
  }
  listFindingRemediations(id: string) {
    return this.request<FindingRemediation[]>(`/v1/findings/${encodeURIComponent(id)}/remediations`);
  }
  createFindingRemediation(id: string, input: FindingRemediationInput) {
    return this.request<FindingRemediation>(`/v1/findings/${encodeURIComponent(id)}/remediations`, { method: "POST", body: input });
  }
  listFindingRetests(id: string, query: CursorQuery = {}) {
    return this.request<Page<FindingRetest>>(`/v1/findings/${encodeURIComponent(id)}/retests${pageQuery(query)}`);
  }
  createFindingRetest(id: string, input: { occurrenceId: string | null; idempotencyKey: string }) {
    return this.request<FindingRetestAccepted>(`/v1/findings/${encodeURIComponent(id)}/retests`, {
      method: "POST", body: { occurrenceId: input.occurrenceId }, idempotencyKey: input.idempotencyKey,
    });
  }
  resolveFindingRetest(id: string, input: { revision: number; evidence: string }) {
    return this.request<Finding>(`/v1/retests/${encodeURIComponent(id)}/resolve`, { method: "POST", body: input });
  }
  listAudit(query: CursorQuery = {}) { return this.request<Page<AuditEvent>>(`/v1/audit-events${pageQuery(query)}`); }
  sarif(projectId: string) { return this.request<Record<string, unknown>>(`/v1/projects/${projectId}/findings.sarif`); }
  listIntelligenceSources() { return this.request<{ items: SourceStatus[] }>("/v1/intelligence/sources"); }
  syncIntelligenceSource(source: IntelligenceSource, mode: SyncMode = "incremental") {
    return this.request<SyncAccepted>(`/v1/intelligence/sources/${source}/sync?mode=${mode}`, { method: "POST" });
  }
  listAdvisories(query: CursorQuery = {}) { return this.request<Page<AdvisorySummary>>(`/v1/advisories${pageQuery(query)}`); }
  getAdvisory(id: string) { return this.request<AdvisoryDetail>(`/v1/advisories/${encodeURIComponent(id)}`); }
  refreshInventory(projectId: string) {
    return this.request<InventoryResult>(`/v1/projects/${encodeURIComponent(projectId)}/inventory`, { method: "POST" });
  }
  listExposures(projectId: string, query: CursorQuery = {}) {
    return this.request<Page<Exposure>>(`/v1/projects/${encodeURIComponent(projectId)}/exposures${pageQuery(query)}`);
  }
}

function pageQuery(query: CursorQuery): string {
  const params = new URLSearchParams();
  params.set("limit", String(query.limit ?? 50));
  if (query.cursor) params.set("cursor", query.cursor);
  return `?${params.toString()}`;
}

export function downloadJson(name: string, value: unknown): void {
  const url = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], { type: "application/json" }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = name;
  anchor.click();
  URL.revokeObjectURL(url);
}
