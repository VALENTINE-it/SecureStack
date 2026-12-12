import {
  buildMockDashboardSummary,
  createInitialMockState,
  DEMO_ORG_ID,
  setMockOrgRole,
  type MockState,
} from './mockData';
import type {
  AdvisorySyncRun,
  ApiErrorBody,
  AuthSessionResponse,
  DashboardSummary,
  Finding,
  FindingEvent,
  FindingStatus,
  Invitation,
  Member,
  MeResponse,
  PaginatedResponse,
  Project,
  Role,
  Scan,
  SourceType,
} from '../types/api';

export class ApiClientError extends Error {
  status: number;
  code: string;
  details?: Array<{ field: string; issue: string }>;

  constructor(
    status: number,
    code: string,
    message: string,
    details?: Array<{ field: string; issue: string }>,
  ) {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function isLiveApiMode(): boolean {
  return import.meta.env.VITE_API_MODE === 'live';
}

// Access JWT is kept strictly in JS memory — NEVER localStorage or sessionStorage.
let inMemoryAccessToken: string | null = null;
let inFlightRefreshPromise: Promise<string | null> | null = null;
let onSessionInvalidated: (() => void) | null = null;

export function setInMemoryAccessToken(token: string | null): void {
  inMemoryAccessToken = token;
}

export function getInMemoryAccessToken(): string | null {
  return inMemoryAccessToken;
}

export function setOnSessionInvalidated(cb: (() => void) | null): void {
  onSessionInvalidated = cb;
}

/**
 * Single-flight refresh mutex: deduplicates concurrent 401 TOKEN_EXPIRED
 * refreshes into one POST /api/v1/auth/refresh network request so parallel API
 * calls do not trigger refresh-token reuse revocation on the backend.
 */
export async function refreshTokenSingleFlight(
  fetcher: typeof fetch = fetch,
): Promise<string | null> {
  if (inFlightRefreshPromise) {
    return inFlightRefreshPromise;
  }

  inFlightRefreshPromise = (async () => {
    try {
      const res = await fetcher('/api/v1/auth/refresh', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
      });
      if (!res.ok) {
        inMemoryAccessToken = null;
        onSessionInvalidated?.();
        return null;
      }
      const data = (await res.json()) as { access_token: string };
      inMemoryAccessToken = data.access_token;
      return data.access_token;
    } catch {
      inMemoryAccessToken = null;
      onSessionInvalidated?.();
      return null;
    } finally {
      inFlightRefreshPromise = null;
    }
  })();

  return inFlightRefreshPromise;
}

export async function apiRequest<T>(
  path: string,
  options: RequestInit & { skipAuthRefresh?: boolean } = {},
  fetcher: typeof fetch = fetch,
): Promise<T> {
  const { skipAuthRefresh, headers, body, ...rest } = options;
  const reqHeaders = new Headers(headers);
  if (!(body instanceof FormData) && !reqHeaders.has('Content-Type')) {
    reqHeaders.set('Content-Type', 'application/json');
  }
  if (inMemoryAccessToken) {
    reqHeaders.set('Authorization', `Bearer ${inMemoryAccessToken}`);
  }

  let res = await fetcher(path, {
    ...rest,
    body,
    credentials: 'include',
    headers: reqHeaders,
  });

  if (res.status === 401 && !skipAuthRefresh) {
    const newToken = await refreshTokenSingleFlight(fetcher);
    if (newToken) {
      const retryHeaders = new Headers(headers);
      if (!(body instanceof FormData) && !retryHeaders.has('Content-Type')) {
        retryHeaders.set('Content-Type', 'application/json');
      }
      retryHeaders.set('Authorization', `Bearer ${newToken}`);
      res = await fetcher(path, {
        ...rest,
        body,
        credentials: 'include',
        headers: retryHeaders,
      });
    }
  }

  if (!res.ok) {
    let errBody: ApiErrorBody | null = null;
    try {
      errBody = (await res.json()) as ApiErrorBody;
    } catch {
      errBody = null;
    }
    throw new ApiClientError(
      res.status,
      errBody?.error?.code ?? 'HTTP_ERROR',
      errBody?.error?.message ?? `Request failed (${res.status})`,
      errBody?.error?.details,
    );
  }

  if (res.status === 204) {
    return undefined as T;
  }
  return (await res.json()) as T;
}

// Stateful in-memory mock store for standalone frontend preview & testing
let mockState: MockState = createInitialMockState();

export function resetMockState(): void {
  mockState = createInitialMockState();
}

export function setMockActiveRole(orgId: string, role: Role): void {
  mockState = setMockOrgRole(mockState, orgId, role);
}

function paginate<T>(items: T[], page = 1, perPage = 25): PaginatedResponse<T> {
  const start = (page - 1) * perPage;
  const sliced = items.slice(start, start + perPage);
  return {
    data: sliced,
    pagination: {
      page,
      per_page: perPage,
      total_items: items.length,
      total_pages: Math.max(1, Math.ceil(items.length / perPage)),
    },
  };
}

export const api = {
  async login(email: string, password: string): Promise<AuthSessionResponse> {
    if (isLiveApiMode()) {
      const data = await apiRequest<AuthSessionResponse>('/api/v1/auth/login', {
        method: 'POST',
        skipAuthRefresh: true,
        body: JSON.stringify({ email, password }),
      });
      setInMemoryAccessToken(data.access_token);
      return data;
    }
    if (!email.includes('@') || password.length < 12) {
      throw new ApiClientError(401, 'INVALID_CREDENTIALS', 'Invalid email or password.');
    }
    const token = `mock_jwt_${Date.now()}`;
    setInMemoryAccessToken(token);
    return {
      access_token: token,
      token_type: 'Bearer',
      expires_in: 900,
      user: mockState.user,
    };
  },

  async register(
    email: string,
    password: string,
    fullName: string,
  ): Promise<AuthSessionResponse> {
    if (isLiveApiMode()) {
      const data = await apiRequest<AuthSessionResponse>('/api/v1/auth/register', {
        method: 'POST',
        skipAuthRefresh: true,
        body: JSON.stringify({ email, password, full_name: fullName }),
      });
      setInMemoryAccessToken(data.access_token);
      return data;
    }
    if (password.length < 12 || password.length > 128) {
      throw new ApiClientError(
        422,
        'VALIDATION_ERROR',
        'Password must be between 12 and 128 characters.',
        [{ field: 'password', issue: 'length' }],
      );
    }
    const token = `mock_jwt_${Date.now()}`;
    setInMemoryAccessToken(token);
    mockState = {
      ...mockState,
      user: { ...mockState.user, email, full_name: fullName },
    };
    return {
      access_token: token,
      token_type: 'Bearer',
      expires_in: 900,
      user: mockState.user,
    };
  },

  async logout(): Promise<void> {
    if (isLiveApiMode()) {
      await apiRequest<void>('/api/v1/auth/logout', {
        method: 'POST',
        skipAuthRefresh: true,
      });
    }
    setInMemoryAccessToken(null);
  },

  async confirmPasswordReset(token: string, newPassword: string): Promise<void> {
    if (isLiveApiMode()) {
      await apiRequest<void>('/api/v1/auth/password-reset/confirm', {
        method: 'POST',
        skipAuthRefresh: true,
        body: JSON.stringify({ token, new_password: newPassword }),
      });
      return;
    }
    if (!token || token.length < 8) {
      throw new ApiClientError(404, 'NOT_FOUND', 'Reset token is invalid, expired, or revoked.');
    }
    if (newPassword.length < 12 || newPassword.length > 128) {
      throw new ApiClientError(
        422,
        'VALIDATION_ERROR',
        'Password must be between 12 and 128 characters.',
      );
    }
  },

  async getMe(): Promise<MeResponse> {
    if (isLiveApiMode()) {
      return apiRequest<MeResponse>('/api/v1/auth/me');
    }
    return {
      user: mockState.user,
      organizations: mockState.organizations,
    };
  },

  async acceptInvitation(token: string): Promise<{ organization_id: string; role: Role }> {
    if (isLiveApiMode()) {
      return apiRequest<{ organization_id: string; role: Role }>(
        `/api/v1/invitations/${encodeURIComponent(token)}/accept`,
        { method: 'POST' },
      );
    }
    if (!token || token.length < 6) {
      throw new ApiClientError(404, 'NOT_FOUND', 'Invitation not found, expired, or revoked.');
    }
    return { organization_id: DEMO_ORG_ID, role: 'member' };
  },

  async getDashboardSummary(
    orgId: string,
    params: { days?: number; projectId?: string | null } = {},
  ): Promise<DashboardSummary> {
    const days = params.days ?? 30;
    const projectId = params.projectId ?? null;
    if (isLiveApiMode()) {
      const qs = new URLSearchParams({ days: String(days) });
      if (projectId) qs.set('project_id', projectId);
      return apiRequest<DashboardSummary>(
        `/api/v1/orgs/${orgId}/dashboard/summary?${qs.toString()}`,
      );
    }
    return buildMockDashboardSummary(mockState, orgId, days, projectId);
  },

  async listSyncRuns(): Promise<AdvisorySyncRun[]> {
    return mockState.syncRuns;
  },

  async listProjects(
    orgId: string,
    search = '',
  ): Promise<PaginatedResponse<Project>> {
    if (isLiveApiMode()) {
      const qs = new URLSearchParams({ per_page: '100' });
      if (search.trim()) qs.set('search', search.trim());
      return apiRequest<PaginatedResponse<Project>>(
        `/api/v1/orgs/${orgId}/projects?${qs.toString()}`,
      );
    }
    const q = search.trim().toLowerCase();
    const list = mockState.projects.filter(
      (p) =>
        p.organization_id === orgId &&
        (!q || p.name.toLowerCase().includes(q) || p.slug.toLowerCase().includes(q)),
    );
    return paginate(list);
  },

  async getProject(orgId: string, projectId: string): Promise<Project> {
    if (isLiveApiMode()) {
      return apiRequest<Project>(`/api/v1/orgs/${orgId}/projects/${projectId}`);
    }
    const found = mockState.projects.find(
      (p) => p.organization_id === orgId && p.id === projectId,
    );
    if (!found) throw new ApiClientError(404, 'NOT_FOUND', 'Project not found.');
    return found;
  },

  async createProject(
    orgId: string,
    input: {
      name: string;
      slug: string;
      source_type: SourceType;
      repository_url?: string;
      default_branch?: string;
      repository_token?: string;
    },
  ): Promise<Project> {
    if (isLiveApiMode()) {
      return apiRequest<Project>(`/api/v1/orgs/${orgId}/projects`, {
        method: 'POST',
        body: JSON.stringify(input),
      });
    }
    if (input.source_type === 'git_url') {
      if (!input.repository_url?.startsWith('https://')) {
        throw new ApiClientError(
          422,
          'VALIDATION_ERROR',
          'Repository URL must use https:// (port 443, non-IP hostname).',
        );
      }
    }
    const now = new Date().toISOString();
    const created: Project = {
      id: `proj-${Date.now()}`,
      organization_id: orgId,
      name: input.name.trim(),
      slug: input.slug.trim(),
      source_type: input.source_type,
      repository_url: input.source_type === 'git_url' ? input.repository_url ?? null : null,
      default_branch: input.default_branch?.trim() || 'main',
      has_repository_token: Boolean(input.repository_token?.trim()),
      open_findings_summary: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      last_scan_at: null,
      created_at: now,
      updated_at: now,
    };
    mockState = { ...mockState, projects: [created, ...mockState.projects] };
    return created;
  },

  async deleteProject(orgId: string, projectId: string): Promise<void> {
    if (isLiveApiMode()) {
      await apiRequest<void>(`/api/v1/orgs/${orgId}/projects/${projectId}`, {
        method: 'DELETE',
      });
      return;
    }
    mockState = {
      ...mockState,
      projects: mockState.projects.filter(
        (p) => !(p.organization_id === orgId && p.id === projectId),
      ),
      findings: mockState.findings.filter(
        (f) => !(f.organization_id === orgId && f.project_id === projectId),
      ),
      scans: mockState.scans.filter(
        (s) => !(s.organization_id === orgId && s.project_id === projectId),
      ),
    };
  },

  async listScans(
    orgId: string,
    params: { projectId?: string; status?: string } = {},
  ): Promise<PaginatedResponse<Scan>> {
    if (isLiveApiMode()) {
      const qs = new URLSearchParams({ per_page: '100' });
      if (params.projectId) qs.set('project_id', params.projectId);
      if (params.status) qs.set('status', params.status);
      return apiRequest<PaginatedResponse<Scan>>(
        `/api/v1/orgs/${orgId}/scans?${qs.toString()}`,
      );
    }
    const list = mockState.scans.filter(
      (s) =>
        s.organization_id === orgId &&
        (!params.projectId || s.project_id === params.projectId) &&
        (!params.status || s.status === params.status),
    );
    return paginate(list);
  },

  async getScan(orgId: string, scanId: string): Promise<Scan> {
    if (isLiveApiMode()) {
      return apiRequest<Scan>(`/api/v1/orgs/${orgId}/scans/${scanId}`);
    }
    const found = mockState.scans.find(
      (s) => s.organization_id === orgId && s.id === scanId,
    );
    if (!found) throw new ApiClientError(404, 'NOT_FOUND', 'Scan not found.');
    return found;
  },

  async triggerGitScan(
    orgId: string,
    projectId: string,
    branch?: string,
  ): Promise<Scan> {
    if (isLiveApiMode()) {
      return apiRequest<Scan>(
        `/api/v1/orgs/${orgId}/projects/${projectId}/scans`,
        {
          method: 'POST',
          body: JSON.stringify(branch ? { branch } : {}),
        },
      );
    }
    const project = mockState.projects.find((p) => p.id === projectId);
    if (!project) throw new ApiClientError(404, 'NOT_FOUND', 'Project not found.');
    const created: Scan = {
      id: `scan-${Date.now()}`,
      organization_id: orgId,
      project_id: projectId,
      project_name: project.name,
      trigger_type: 'manual',
      status: 'queued',
      branch: branch || project.default_branch,
      commit_sha: null,
      advisory_dataset_version: null,
      findings_total_count: 0,
      findings_new_count: 0,
      findings_resolved_count: 0,
      created_at: new Date().toISOString(),
      started_at: null,
      completed_at: null,
    };
    mockState = { ...mockState, scans: [created, ...mockState.scans] };
    return created;
  },

  async uploadArchiveScan(
    orgId: string,
    projectId: string,
    file: File,
  ): Promise<Scan> {
    if (isLiveApiMode()) {
      const form = new FormData();
      form.append('archive', file);
      return apiRequest<Scan>(
        `/api/v1/orgs/${orgId}/projects/${projectId}/scans/upload`,
        {
          method: 'POST',
          body: form,
        },
      );
    }
    if (file.size > 50 * 1024 * 1024) {
      throw new ApiClientError(413, 'PAYLOAD_TOO_LARGE', 'Archive exceeds 50 MB limit.');
    }
    const project = mockState.projects.find((p) => p.id === projectId);
    if (!project) throw new ApiClientError(404, 'NOT_FOUND', 'Project not found.');
    const created: Scan = {
      id: `scan-${Date.now()}`,
      organization_id: orgId,
      project_id: projectId,
      project_name: project.name,
      trigger_type: 'archive_upload',
      status: 'queued',
      branch: null,
      commit_sha: null,
      advisory_dataset_version: null,
      findings_total_count: 0,
      findings_new_count: 0,
      findings_resolved_count: 0,
      created_at: new Date().toISOString(),
      started_at: null,
      completed_at: null,
    };
    mockState = { ...mockState, scans: [created, ...mockState.scans] };
    return created;
  },

  async cancelScan(orgId: string, scanId: string): Promise<Scan> {
    if (isLiveApiMode()) {
      return apiRequest<Scan>(`/api/v1/orgs/${orgId}/scans/${scanId}/cancel`, {
        method: 'POST',
      });
    }
    let updated: Scan | null = null;
    mockState = {
      ...mockState,
      scans: mockState.scans.map((s) => {
        if (s.organization_id === orgId && s.id === scanId) {
          if (s.status !== 'queued' && s.status !== 'running') {
            throw new ApiClientError(409, 'CONFLICT', 'Scan is already in terminal state.');
          }
          updated = { ...s, status: 'canceled', completed_at: new Date().toISOString() };
          return updated;
        }
        return s;
      }),
    };
    if (!updated) throw new ApiClientError(404, 'NOT_FOUND', 'Scan not found.');
    return updated;
  },

  async listFindings(
    orgId: string,
    params: {
      projectId?: string;
      findingType?: string;
      severity?: string;
      status?: string;
      search?: string;
    } = {},
  ): Promise<PaginatedResponse<Finding>> {
    if (isLiveApiMode()) {
      const qs = new URLSearchParams({ per_page: '100' });
      if (params.projectId) qs.set('project_id', params.projectId);
      if (params.findingType) qs.set('finding_type', params.findingType);
      if (params.severity) qs.set('severity', params.severity);
      if (params.status) qs.set('status', params.status);
      if (params.search?.trim()) qs.set('search', params.search.trim());
      return apiRequest<PaginatedResponse<Finding>>(
        `/api/v1/orgs/${orgId}/findings?${qs.toString()}`,
      );
    }
    const q = params.search?.trim().toLowerCase() ?? '';
    const list = mockState.findings.filter(
      (f) =>
        f.organization_id === orgId &&
        (!params.projectId || f.project_id === params.projectId) &&
        (!params.findingType || f.finding_type === params.findingType) &&
        (!params.severity || f.severity === params.severity) &&
        (!params.status || f.status === params.status) &&
        (!q ||
          f.title.toLowerCase().includes(q) ||
          f.file_path.toLowerCase().includes(q) ||
          f.rule_id.toLowerCase().includes(q)),
    );
    return paginate(list);
  },

  async getFinding(orgId: string, findingId: string): Promise<Finding> {
    if (isLiveApiMode()) {
      return apiRequest<Finding>(`/api/v1/orgs/${orgId}/findings/${findingId}`);
    }
    const found = mockState.findings.find(
      (f) => f.organization_id === orgId && f.id === findingId,
    );
    if (!found) throw new ApiClientError(404, 'NOT_FOUND', 'Finding not found.');
    return found;
  },

  async updateFinding(
    orgId: string,
    findingId: string,
    patch: {
      status?: FindingStatus;
      status_reason?: string | null;
      assigned_to?: string | null;
    },
  ): Promise<Finding> {
    if (isLiveApiMode()) {
      return apiRequest<Finding>(`/api/v1/orgs/${orgId}/findings/${findingId}`, {
        method: 'PATCH',
        body: JSON.stringify(patch),
      });
    }
    if (
      (patch.status === 'false_positive' || patch.status === 'ignored') &&
      (!patch.status_reason || !patch.status_reason.trim())
    ) {
      throw new ApiClientError(
        422,
        'VALIDATION_ERROR',
        'status_reason is required when setting status to false_positive or ignored',
        [{ field: 'status_reason', issue: 'required' }],
      );
    }

    let updated: Finding | null = null;
    const eventsToAdd: FindingEvent[] = [];

    mockState = {
      ...mockState,
      findings: mockState.findings.map((f) => {
        if (f.organization_id === orgId && f.id === findingId) {
          const nextStatus = patch.status ?? f.status;
          const nextReason =
            patch.status_reason !== undefined ? patch.status_reason : f.status_reason;
          const nextAssignee =
            patch.assigned_to !== undefined ? patch.assigned_to : f.assigned_to;

          if (patch.status && patch.status !== f.status) {
            eventsToAdd.push({
              id: `evt-${Date.now()}-status`,
              organization_id: orgId,
              finding_id: findingId,
              actor_user_id: mockState.user.id,
              actor_name: mockState.user.full_name,
              scan_id: null,
              event_type: 'status_changed',
              payload: {
                from_status: f.status,
                to_status: patch.status,
                reason: nextReason,
              },
              created_at: new Date().toISOString(),
            });
          }
          if (patch.assigned_to !== undefined && patch.assigned_to !== f.assigned_to) {
            eventsToAdd.push({
              id: `evt-${Date.now()}-assign`,
              organization_id: orgId,
              finding_id: findingId,
              actor_user_id: mockState.user.id,
              actor_name: mockState.user.full_name,
              scan_id: null,
              event_type: 'assigned',
              payload: { assigned_to: patch.assigned_to },
              created_at: new Date().toISOString(),
            });
          }

          updated = {
            ...f,
            status: nextStatus,
            status_reason: nextReason,
            assigned_to: nextAssignee,
            resolved_at:
              nextStatus === 'resolved' ? new Date().toISOString() : null,
          };
          return updated;
        }
        return f;
      }),
    };

    if (!updated) throw new ApiClientError(404, 'NOT_FOUND', 'Finding not found.');
    if (eventsToAdd.length > 0) {
      const existing = mockState.findingEvents[findingId] ?? [];
      mockState = {
        ...mockState,
        findingEvents: {
          ...mockState.findingEvents,
          [findingId]: [...existing, ...eventsToAdd],
        },
      };
    }
    return updated;
  },

  async listFindingEvents(
    orgId: string,
    findingId: string,
  ): Promise<PaginatedResponse<FindingEvent>> {
    if (isLiveApiMode()) {
      return apiRequest<PaginatedResponse<FindingEvent>>(
        `/api/v1/orgs/${orgId}/findings/${findingId}/events?per_page=100`,
      );
    }
    return paginate(mockState.findingEvents[findingId] ?? []);
  },

  async addFindingComment(
    orgId: string,
    findingId: string,
    comment: string,
  ): Promise<FindingEvent> {
    if (isLiveApiMode()) {
      return apiRequest<FindingEvent>(
        `/api/v1/orgs/${orgId}/findings/${findingId}/comments`,
        {
          method: 'POST',
          body: JSON.stringify({ comment }),
        },
      );
    }
    if (!comment.trim()) {
      throw new ApiClientError(422, 'VALIDATION_ERROR', 'Comment cannot be empty.');
    }
    const evt: FindingEvent = {
      id: `evt-${Date.now()}`,
      organization_id: orgId,
      finding_id: findingId,
      actor_user_id: mockState.user.id,
      actor_name: mockState.user.full_name,
      scan_id: null,
      event_type: 'comment_added',
      payload: { comment: comment.trim() },
      created_at: new Date().toISOString(),
    };
    const existing = mockState.findingEvents[findingId] ?? [];
    mockState = {
      ...mockState,
      findingEvents: {
        ...mockState.findingEvents,
        [findingId]: [...existing, evt],
      },
    };
    return evt;
  },

  async listMembers(orgId: string): Promise<PaginatedResponse<Member>> {
    if (isLiveApiMode()) {
      return apiRequest<PaginatedResponse<Member>>(
        `/api/v1/orgs/${orgId}/members?per_page=100`,
      );
    }
    return paginate(mockState.members);
  },

  async updateMemberRole(
    orgId: string,
    userId: string,
    role: Role,
  ): Promise<Member> {
    if (isLiveApiMode()) {
      return apiRequest<Member>(`/api/v1/orgs/${orgId}/members/${userId}`, {
        method: 'PATCH',
        body: JSON.stringify({ role }),
      });
    }
    const ownersCount = mockState.members.filter((m) => m.role === 'owner').length;
    const target = mockState.members.find((m) => m.user_id === userId);
    if (!target) throw new ApiClientError(404, 'NOT_FOUND', 'Member not found.');
    if (target.role === 'owner' && role !== 'owner' && ownersCount <= 1) {
      throw new ApiClientError(
        409,
        'CONFLICT',
        'Organization must retain at least one owner.',
      );
    }
    const next: Member = { ...target, role };
    mockState = {
      ...mockState,
      members: mockState.members.map((m) => (m.user_id === userId ? next : m)),
    };
    return next;
  },

  async removeMember(orgId: string, userId: string): Promise<void> {
    if (isLiveApiMode()) {
      await apiRequest<void>(`/api/v1/orgs/${orgId}/members/${userId}`, {
        method: 'DELETE',
      });
      return;
    }
    const ownersCount = mockState.members.filter((m) => m.role === 'owner').length;
    const target = mockState.members.find((m) => m.user_id === userId);
    if (!target) throw new ApiClientError(404, 'NOT_FOUND', 'Member not found.');
    if (target.role === 'owner' && ownersCount <= 1) {
      throw new ApiClientError(409, 'CONFLICT', 'Cannot remove the last owner.');
    }
    mockState = {
      ...mockState,
      members: mockState.members.filter((m) => m.user_id !== userId),
    };
  },

  async listInvitations(orgId: string): Promise<PaginatedResponse<Invitation>> {
    if (isLiveApiMode()) {
      return apiRequest<PaginatedResponse<Invitation>>(
        `/api/v1/orgs/${orgId}/invitations?per_page=100`,
      );
    }
    return paginate(mockState.invitations.filter((i) => i.organization_id === orgId));
  },

  async createInvitation(
    orgId: string,
    email: string,
    role: Role,
  ): Promise<Invitation> {
    if (isLiveApiMode()) {
      return apiRequest<Invitation>(`/api/v1/orgs/${orgId}/invitations`, {
        method: 'POST',
        body: JSON.stringify({ email, role }),
      });
    }
    const token = `ss_inv_${Math.random().toString(36).slice(2, 12)}${Date.now().toString(36)}`;
    const inv: Invitation = {
      id: `inv-${Date.now()}`,
      organization_id: orgId,
      email: email.trim().toLowerCase(),
      role,
      status: 'pending',
      invite_token: token,
      expires_at: new Date(Date.now() + 7 * 86_400_000).toISOString(),
      created_at: new Date().toISOString(),
    };
    mockState = { ...mockState, invitations: [inv, ...mockState.invitations] };
    return inv;
  },

  async revokeInvitation(orgId: string, invitationId: string): Promise<void> {
    if (isLiveApiMode()) {
      await apiRequest<void>(
        `/api/v1/orgs/${orgId}/invitations/${invitationId}`,
        { method: 'DELETE' },
      );
      return;
    }
    mockState = {
      ...mockState,
      invitations: mockState.invitations.map((i) =>
        i.id === invitationId ? { ...i, status: 'revoked' } : i,
      ),
    };
  },
};
