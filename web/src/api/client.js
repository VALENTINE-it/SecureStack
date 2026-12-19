export class ApiClientError extends Error {
    status;
    code;
    details;
    constructor(status, code, message, details) {
        super(message);
        this.name = 'ApiClientError';
        this.status = status;
        this.code = code;
        this.details = details;
    }
}
// Access JWT is kept strictly in JS memory — NEVER localStorage or sessionStorage.
let inMemoryAccessToken = null;
let inFlightRefreshPromise = null;
let onSessionInvalidated = null;
export function setInMemoryAccessToken(token) {
    inMemoryAccessToken = token;
}
export function getInMemoryAccessToken() {
    return inMemoryAccessToken;
}
export function setOnSessionInvalidated(cb) {
    onSessionInvalidated = cb;
}
/**
 * Single-flight refresh mutex: deduplicates concurrent 401 TOKEN_EXPIRED
 * refreshes into one POST /api/v1/auth/refresh network request so parallel API
 * calls do not trigger refresh-token reuse revocation on the backend.
 */
export async function refreshTokenSingleFlight(fetcher = fetch) {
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
            const data = (await res.json());
            inMemoryAccessToken = data.access_token;
            return data.access_token;
        }
        catch {
            inMemoryAccessToken = null;
            onSessionInvalidated?.();
            return null;
        }
        finally {
            inFlightRefreshPromise = null;
        }
    })();
    return inFlightRefreshPromise;
}
export async function apiRequest(path, options = {}, fetcher = fetch) {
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
        let errBody = null;
        try {
            errBody = (await res.json());
        }
        catch {
            errBody = null;
        }
        throw new ApiClientError(res.status, errBody?.error?.code ?? 'HTTP_ERROR', errBody?.error?.message ?? `Request failed (${res.status})`, errBody?.error?.details);
    }
    if (res.status === 204) {
        return undefined;
    }
    return (await res.json());
}
export const api = {
    async login(email, password) {
        const data = await apiRequest('/api/v1/auth/login', {
            method: 'POST',
            skipAuthRefresh: true,
            body: JSON.stringify({ email, password }),
        });
        setInMemoryAccessToken(data.access_token);
        return data;
    },
    async register(email, password, fullName) {
        const data = await apiRequest('/api/v1/auth/register', {
            method: 'POST',
            skipAuthRefresh: true,
            body: JSON.stringify({ email, password, full_name: fullName }),
        });
        setInMemoryAccessToken(data.access_token);
        return data;
    },
    async logout() {
        try {
            await apiRequest('/api/v1/auth/logout', {
                method: 'POST',
                skipAuthRefresh: true,
            });
        }
        finally {
            setInMemoryAccessToken(null);
        }
    },
    async confirmPasswordReset(token, newPassword) {
        await apiRequest('/api/v1/auth/password-reset/confirm', {
            method: 'POST',
            skipAuthRefresh: true,
            body: JSON.stringify({ token, new_password: newPassword }),
        });
    },
    async getMe() {
        return apiRequest('/api/v1/auth/me');
    },
    async createOrganization(name, slug) {
        return apiRequest('/api/v1/orgs', {
            method: 'POST',
            body: JSON.stringify({ name, slug }),
        });
    },
    async acceptInvitation(token) {
        return apiRequest(`/api/v1/invitations/${encodeURIComponent(token)}/accept`, { method: 'POST' });
    },
    async getDashboardSummary(orgId, params = {}) {
        const days = params.days ?? 30;
        const projectId = params.projectId ?? null;
        const qs = new URLSearchParams({ days: String(days) });
        if (projectId)
            qs.set('project_id', projectId);
        return apiRequest(`/api/v1/orgs/${orgId}/dashboard/summary?${qs.toString()}`);
    },
    async listProjects(orgId, search = '') {
        const qs = new URLSearchParams({ per_page: '100' });
        if (search.trim())
            qs.set('search', search.trim());
        return apiRequest(`/api/v1/orgs/${orgId}/projects?${qs.toString()}`);
    },
    async getProject(orgId, projectId) {
        return apiRequest(`/api/v1/orgs/${orgId}/projects/${projectId}`);
    },
    async createProject(orgId, input) {
        return apiRequest(`/api/v1/orgs/${orgId}/projects`, {
            method: 'POST',
            body: JSON.stringify(input),
        });
    },
    async deleteProject(orgId, projectId) {
        await apiRequest(`/api/v1/orgs/${orgId}/projects/${projectId}`, {
            method: 'DELETE',
        });
    },
    async listScans(orgId, params = {}) {
        const qs = new URLSearchParams({ per_page: '100' });
        if (params.projectId)
            qs.set('project_id', params.projectId);
        if (params.status)
            qs.set('status', params.status);
        return apiRequest(`/api/v1/orgs/${orgId}/scans?${qs.toString()}`);
    },
    async getScan(orgId, scanId) {
        return apiRequest(`/api/v1/orgs/${orgId}/scans/${scanId}`);
    },
    async triggerGitScan(orgId, projectId, branch) {
        return apiRequest(`/api/v1/orgs/${orgId}/projects/${projectId}/scans`, {
            method: 'POST',
            body: JSON.stringify(branch ? { branch } : {}),
        });
    },
    async uploadArchiveScan(orgId, projectId, file) {
        const form = new FormData();
        form.append('archive', file);
        return apiRequest(`/api/v1/orgs/${orgId}/projects/${projectId}/scans/upload`, {
            method: 'POST',
            body: form,
        });
    },
    async cancelScan(orgId, scanId) {
        return apiRequest(`/api/v1/orgs/${orgId}/scans/${scanId}/cancel`, {
            method: 'POST',
        });
    },
    async listFindings(orgId, params = {}) {
        const qs = new URLSearchParams({ per_page: '100' });
        if (params.projectId)
            qs.set('project_id', params.projectId);
        if (params.findingType)
            qs.set('finding_type', params.findingType);
        if (params.severity)
            qs.set('severity', params.severity);
        if (params.status)
            qs.set('status', params.status);
        if (params.search?.trim())
            qs.set('search', params.search.trim());
        return apiRequest(`/api/v1/orgs/${orgId}/findings?${qs.toString()}`);
    },
    async getFinding(orgId, findingId) {
        return apiRequest(`/api/v1/orgs/${orgId}/findings/${findingId}`);
    },
    async updateFinding(orgId, findingId, patch) {
        return apiRequest(`/api/v1/orgs/${orgId}/findings/${findingId}`, {
            method: 'PATCH',
            body: JSON.stringify(patch),
        });
    },
    async listFindingEvents(orgId, findingId) {
        return apiRequest(`/api/v1/orgs/${orgId}/findings/${findingId}/events?per_page=100`);
    },
    async addFindingComment(orgId, findingId, comment) {
        return apiRequest(`/api/v1/orgs/${orgId}/findings/${findingId}/comments`, {
            method: 'POST',
            body: JSON.stringify({ comment }),
        });
    },
    async listMembers(orgId) {
        return apiRequest(`/api/v1/orgs/${orgId}/members?per_page=100`);
    },
    async updateMemberRole(orgId, userId, role) {
        return apiRequest(`/api/v1/orgs/${orgId}/members/${userId}`, {
            method: 'PATCH',
            body: JSON.stringify({ role }),
        });
    },
    async removeMember(orgId, userId) {
        await apiRequest(`/api/v1/orgs/${orgId}/members/${userId}`, {
            method: 'DELETE',
        });
    },
    async listInvitations(orgId) {
        return apiRequest(`/api/v1/orgs/${orgId}/invitations?per_page=100`);
    },
    async createInvitation(orgId, email, role) {
        return apiRequest(`/api/v1/orgs/${orgId}/invitations`, {
            method: 'POST',
            body: JSON.stringify({ email, role }),
        });
    },
    async revokeInvitation(orgId, invitationId) {
        await apiRequest(`/api/v1/orgs/${orgId}/invitations/${invitationId}`, { method: 'DELETE' });
    },
    async listDASTTargets(orgId, projectId) {
        return apiRequest(`/api/v1/orgs/${orgId}/projects/${projectId}/dast-targets`);
    },
    async createDASTTarget(orgId, projectId, input) {
        return apiRequest(`/api/v1/orgs/${orgId}/projects/${projectId}/dast-targets`, {
            method: 'POST',
            body: JSON.stringify(input),
        });
    },
    async verifyDASTTarget(orgId, projectId, targetId) {
        return apiRequest(`/api/v1/orgs/${orgId}/projects/${projectId}/dast-targets/${targetId}/verify`, {
            method: 'POST',
        });
    },
    async deleteDASTTarget(orgId, projectId, targetId) {
        await apiRequest(`/api/v1/orgs/${orgId}/projects/${projectId}/dast-targets/${targetId}`, {
            method: 'DELETE',
        });
    },
    async triggerDASTScan(orgId, projectId, targetId) {
        return apiRequest(`/api/v1/orgs/${orgId}/projects/${projectId}/dast-targets/${targetId}/scans`, {
            method: 'POST',
        });
    },
    async getVulnerabilityCatalog() {
        return apiRequest('/api/v1/catalog/vulnerabilities');
    },
};
