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

};
