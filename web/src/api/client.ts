import type {
  ApiErrorBody,
  AuthSessionResponse,
  DashboardSummary,
  Finding,
  FindingEvent,
  FindingStatus,
  Invitation,
  Member,
  MeResponse,
  OrganizationSummary,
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

export const api = {
  async login(email: string, password: string): Promise<AuthSessionResponse> {
    const data = await apiRequest<AuthSessionResponse>('/api/v1/auth/login', {
      method: 'POST',
      skipAuthRefresh: true,
      body: JSON.stringify({ email, password }),
    });
    setInMemoryAccessToken(data.access_token);
    return data;
  },

  async register(
    email: string,
    password: string,
    fullName: string,
  ): Promise<AuthSessionResponse> {
    const data = await apiRequest<AuthSessionResponse>('/api/v1/auth/register', {
      method: 'POST',
      skipAuthRefresh: true,
      body: JSON.stringify({ email, password, full_name: fullName }),
    });
    setInMemoryAccessToken(data.access_token);
    return data;
  },

  async logout(): Promise<void> {
    try {
      await apiRequest<void>('/api/v1/auth/logout', {
        method: 'POST',
        skipAuthRefresh: true,
      });
    } finally {
      setInMemoryAccessToken(null);
    }
  },

  async confirmPasswordReset(token: string, newPassword: string): Promise<void> {
    await apiRequest<void>('/api/v1/auth/password-reset/confirm', {
      method: 'POST',
      skipAuthRefresh: true,
      body: JSON.stringify({ token, new_password: newPassword }),
    });
  },

  async getMe(): Promise<MeResponse> {
    return apiRequest<MeResponse>('/api/v1/auth/me');
  },

  async createOrganization(
    name: string,
    slug: string,
  ): Promise<OrganizationSummary> {
    return apiRequest<OrganizationSummary>('/api/v1/orgs', {
      method: 'POST',
      body: JSON.stringify({ name, slug }),
    });
  },

  async acceptInvitation(
    token: string,
  ): Promise<{ organization_id: string; role: Role }> {
    return apiRequest<{ organization_id: string; role: Role }>(
      `/api/v1/invitations/${encodeURIComponent(token)}/accept`,
      { method: 'POST' },
    );
  },

  async getDashboardSummary(
    orgId: string,
    params: { days?: number; projectId?: string | null } = {},
  ): Promise<DashboardSummary> {
    const days = params.days ?? 30;
    const projectId = params.projectId ?? null;
    const qs = new URLSearchParams({ days: String(days) });
    if (projectId) qs.set('project_id', projectId);
    return apiRequest<DashboardSummary>(
      `/api/v1/orgs/${orgId}/dashboard/summary?${qs.toString()}`,
    );
  },

  async listProjects(
    orgId: string,
    search = '',
  ): Promise<PaginatedResponse<Project>> {
    const qs = new URLSearchParams({ per_page: '100' });
    if (search.trim()) qs.set('search', search.trim());
    return apiRequest<PaginatedResponse<Project>>(
      `/api/v1/orgs/${orgId}/projects?${qs.toString()}`,
    );
  },

  async getProject(orgId: string, projectId: string): Promise<Project> {
    return apiRequest<Project>(`/api/v1/orgs/${orgId}/projects/${projectId}`);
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
    return apiRequest<Project>(`/api/v1/orgs/${orgId}/projects`, {
      method: 'POST',
      body: JSON.stringify(input),
    });
  },

  async deleteProject(orgId: string, projectId: string): Promise<void> {
    await apiRequest<void>(`/api/v1/orgs/${orgId}/projects/${projectId}`, {
      method: 'DELETE',
    });
  },

  async listScans(
    orgId: string,
    params: { projectId?: string; status?: string } = {},
  ): Promise<PaginatedResponse<Scan>> {
    const qs = new URLSearchParams({ per_page: '100' });
    if (params.projectId) qs.set('project_id', params.projectId);
    if (params.status) qs.set('status', params.status);
    return apiRequest<PaginatedResponse<Scan>>(
      `/api/v1/orgs/${orgId}/scans?${qs.toString()}`,
    );
  },

  async getScan(orgId: string, scanId: string): Promise<Scan> {
    return apiRequest<Scan>(`/api/v1/orgs/${orgId}/scans/${scanId}`);
  },

  async triggerGitScan(
    orgId: string,
    projectId: string,
    branch?: string,
  ): Promise<Scan> {
    return apiRequest<Scan>(
      `/api/v1/orgs/${orgId}/projects/${projectId}/scans`,
      {
        method: 'POST',
        body: JSON.stringify(branch ? { branch } : {}),
      },
    );
  },

  async uploadArchiveScan(
    orgId: string,
    projectId: string,
    file: File,
  ): Promise<Scan> {
    const form = new FormData();
    form.append('archive', file);
    return apiRequest<Scan>(
      `/api/v1/orgs/${orgId}/projects/${projectId}/scans/upload`,
      {
        method: 'POST',
        body: form,
      },
    );
  },

  async cancelScan(orgId: string, scanId: string): Promise<Scan> {
    return apiRequest<Scan>(`/api/v1/orgs/${orgId}/scans/${scanId}/cancel`, {
      method: 'POST',
    });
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
    const qs = new URLSearchParams({ per_page: '100' });
    if (params.projectId) qs.set('project_id', params.projectId);
    if (params.findingType) qs.set('finding_type', params.findingType);
    if (params.severity) qs.set('severity', params.severity);
    if (params.status) qs.set('status', params.status);
    if (params.search?.trim()) qs.set('search', params.search.trim());
    return apiRequest<PaginatedResponse<Finding>>(
      `/api/v1/orgs/${orgId}/findings?${qs.toString()}`,
    );
  },

  async getFinding(orgId: string, findingId: string): Promise<Finding> {
    return apiRequest<Finding>(`/api/v1/orgs/${orgId}/findings/${findingId}`);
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
    return apiRequest<Finding>(`/api/v1/orgs/${orgId}/findings/${findingId}`, {
      method: 'PATCH',
      body: JSON.stringify(patch),
    });
  },

  async listFindingEvents(
    orgId: string,
    findingId: string,
  ): Promise<PaginatedResponse<FindingEvent>> {
    return apiRequest<PaginatedResponse<FindingEvent>>(
      `/api/v1/orgs/${orgId}/findings/${findingId}/events?per_page=100`,
    );
  },

  async addFindingComment(
    orgId: string,
    findingId: string,
    comment: string,
  ): Promise<FindingEvent> {
    return apiRequest<FindingEvent>(
      `/api/v1/orgs/${orgId}/findings/${findingId}/comments`,
      {
        method: 'POST',
        body: JSON.stringify({ comment }),
      },
    );
  },

  async listMembers(orgId: string): Promise<PaginatedResponse<Member>> {
    return apiRequest<PaginatedResponse<Member>>(
      `/api/v1/orgs/${orgId}/members?per_page=100`,
    );
  },

  async updateMemberRole(
    orgId: string,
    userId: string,
    role: Role,
  ): Promise<Member> {
    return apiRequest<Member>(`/api/v1/orgs/${orgId}/members/${userId}`, {
      method: 'PATCH',
      body: JSON.stringify({ role }),
    });
  },

  async removeMember(orgId: string, userId: string): Promise<void> {
    await apiRequest<void>(`/api/v1/orgs/${orgId}/members/${userId}`, {
      method: 'DELETE',
    });
  },

  async listInvitations(orgId: string): Promise<PaginatedResponse<Invitation>> {
    return apiRequest<PaginatedResponse<Invitation>>(
      `/api/v1/orgs/${orgId}/invitations?per_page=100`,
    );
  },

  async createInvitation(
    orgId: string,
    email: string,
    role: Role,
  ): Promise<Invitation> {
    return apiRequest<Invitation>(`/api/v1/orgs/${orgId}/invitations`, {
      method: 'POST',
      body: JSON.stringify({ email, role }),
    });
  },

  async revokeInvitation(orgId: string, invitationId: string): Promise<void> {
    await apiRequest<void>(
      `/api/v1/orgs/${orgId}/invitations/${invitationId}`,
      { method: 'DELETE' },
    );
  },
};
