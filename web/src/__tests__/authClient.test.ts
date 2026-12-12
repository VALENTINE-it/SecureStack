import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  apiRequest,
  getInMemoryAccessToken,
  setInMemoryAccessToken,
} from '../api/client';

describe('API client single-flight refresh & memory token safety', () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    setInMemoryAccessToken('expired_token');
  });

  it('deduplicates concurrent 401 refreshes into one POST /api/v1/auth/refresh call', async () => {
    let refreshCount = 0;

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input.toString();

      if (url === '/api/v1/auth/refresh') {
        refreshCount += 1;
        await new Promise((r) => setTimeout(r, 15));
        return new Response(
          JSON.stringify({ access_token: 'fresh_jwt_token', expires_in: 900 }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }

      const authHeader =
        init?.headers instanceof Headers
          ? init.headers.get('Authorization')
          : undefined;

      if (authHeader === 'Bearer expired_token') {
        return new Response(
          JSON.stringify({
            error: { code: 'TOKEN_EXPIRED', message: 'Expired' },
          }),
          { status: 401, headers: { 'Content-Type': 'application/json' } },
        );
      }

      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    const results = await Promise.all(
      Array.from({ length: 5 }, (_, idx) =>
        apiRequest<{ ok: boolean }>(
          `/api/v1/orgs/demo/item-${idx}`,
          {},
          mockFetch as unknown as typeof fetch,
        ),
      ),
    );

    expect(results).toHaveLength(5);
    expect(results.every((r) => r.ok)).toBe(true);
    expect(refreshCount).toBe(1);
    expect(getInMemoryAccessToken()).toBe('fresh_jwt_token');
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });
});
