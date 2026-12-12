export type Role = 'owner' | 'admin' | 'member' | 'viewer';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type FindingType = 'dependency' | 'secret';

export type FindingStatus =
  | 'open'
  | 'in_progress'
  | 'resolved'
  | 'false_positive'
  | 'ignored';

export type ScanStatus = 'queued' | 'running' | 'completed' | 'failed' | 'canceled';

export type FreshnessStatus = 'fresh' | 'stale' | 'missing';

export type SourceType = 'git_url' | 'archive_upload';

export interface User {
  id: string;
  email: string;
  full_name: string;
  created_at: string;
}

export interface OrganizationSummary {
  id: string;
  name: string;
  slug: string;
  role: Role;
  created_at?: string;
}

export interface AuthSessionResponse {
  access_token: string;
  token_type: 'Bearer';
  expires_in: number;
  user: User;
}

export interface MeResponse {
  user: User;
  organizations: OrganizationSummary[];
}

export interface Member {
  user_id: string;
  email: string;
  full_name: string;
  role: Role;
  joined_at: string;
}

export interface Invitation {
  id: string;
  organization_id: string;
  email: string;
  role: Role;
  status: 'pending' | 'accepted' | 'revoked' | 'expired';
  invite_token?: string; // Returned strictly once on POST create
  expires_at: string;
  created_at: string;
}

export interface OpenFindingsSummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface Project {
  id: string;
  organization_id: string;
  name: string;
  slug: string;
  source_type: SourceType;
  repository_url: string | null;
  default_branch: string;
  has_repository_token: boolean;
  open_findings_summary?: OpenFindingsSummary;
  last_scan_at?: string | null;
  created_at: string;
  updated_at: string;
}

export interface Scan {
  id: string;
  organization_id: string;
  project_id: string;
  project_name?: string;
  trigger_type: 'manual' | 'archive_upload';
  status: ScanStatus;
  branch: string | null;
  commit_sha: string | null;
  advisory_dataset_version: number | null;
  findings_total_count: number;
  findings_new_count: number;
  findings_resolved_count: number;
  error_code?: string | null;
  error_message?: string | null;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
}

export interface SecretFindingMetadata {
  redacted_preview: '[REDACTED]';
  redacted_snippet: string;
}

export interface DependencyFindingMetadata {
  ecosystem: 'go' | 'npm' | 'pypi';
  package_name: string;
  installed_version: string;
  fixed_versions: string[];
  cvss_score?: number | null;
  cvss_vector?: string | null;
  advisory_url?: string | null;
  aliases?: string[];
  severity_source?: 'cvss' | 'label' | 'fallback';
}

export type FindingMetadata = SecretFindingMetadata | DependencyFindingMetadata;

export interface Finding {
  id: string;
  organization_id: string;
  project_id: string;
  project_name?: string;
  first_seen_scan_id: string | null;
  last_seen_scan_id: string | null;
  finding_type: FindingType;
  severity: Severity;
  status: FindingStatus;
  status_reason: string | null;
  rule_id: string;
  title: string;
  description?: string;
  file_path: string;
  line_start: number | null;
  line_end: number | null;
  metadata: FindingMetadata;
  assigned_to: string | null;
  first_seen_at: string;
  last_seen_at: string;
  resolved_at: string | null;
  disposition?: 'new' | 'existing' | 'reopened';
}

export type FindingEventType =
  | 'created'
  | 'reopened'
  | 'auto_resolved'
  | 'status_changed'
  | 'assigned'
  | 'comment_added';

export interface FindingEvent {
  id: string;
  organization_id: string;
  finding_id: string;
  actor_user_id: string | null;
  actor_name?: string | null;
  scan_id: string | null;
  event_type: FindingEventType;
  payload: Record<string, unknown>;
  created_at: string;
}

export interface AdvisoryIntelligence {
  freshness_status: FreshnessStatus;
  active_version: number;
  source_mode: 'online' | 'offline';
  last_synced_at: string | null;
  advisory_count: number;
  stale_after_hours: number;
}

export interface AdvisorySyncRun {
  id: string;
  dataset_version: number;
  source_mode: 'online' | 'offline';
  status: 'running' | 'succeeded' | 'failed' | 'rolled_back';
  advisory_count: number;
  ecosystem_counts: Record<string, number>;
  started_at: string;
  completed_at: string | null;
}

export interface DashboardSummary {
  scope: {
    organization_id: string;
    project_id: string | null;
    days: number;
  };
  open_findings_total: number;
  open_by_severity: OpenFindingsSummary;
  open_by_type: {
    dependency: number;
    secret: number;
  };
  recent_scans: Array<{
    id: string;
    project_id: string;
    project_name: string;
    status: ScanStatus;
    findings_new_count: number;
    findings_resolved_count: number;
    completed_at: string | null;
  }>;
  top_affected_projects: Array<{
    project_id: string;
    project_name: string;
    branch?: string;
    critical_count: number;
    high_count: number;
    open_total: number;
    last_scan_at?: string | null;
  }>;
  advisory_intelligence: AdvisoryIntelligence;
  trend: Array<{
    date: string;
    opened_count: number;
    resolved_count: number;
  }>;
}

export interface PaginationMeta {
  page: number;
  per_page: number;
  total_items: number;
  total_pages: number;
}

export interface PaginatedResponse<T> {
  data: T[];
  pagination: PaginationMeta;
}

export interface ApiErrorDetail {
  field: string;
  issue: string;
}

export interface ApiErrorBody {
  error: {
    code: string;
    message: string;
    request_id?: string;
    details?: ApiErrorDetail[];
  };
}
