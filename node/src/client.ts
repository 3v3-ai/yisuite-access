// An app calling Eve as a registered service client.
import { USER_AGENT } from './tokens';

export class EveUnavailable extends Error {}

export interface EveClientLike {
  accessFor(userId: number, orgId?: number | null): Promise<any | null>;
  redeem(code: string): Promise<{ token: string } | null>;
  /** Counts of what the library allowed and refused (optional: older clients don't report). */
  reportDecisions?(rows: DecisionCount[]): Promise<void>;
  /** Eve's access check for one company (allowed, role, read_only, ent, can_buy). */
  check?(userId: number, tenant: string): Promise<any | null>;
}

export interface UsageEvent { event_id: string; limit: string; quantity: number; occurred_at?: string }

export interface DecisionCount { org_id: number; feature: string; outcome: string; count: number }

export class EveClient implements EveClientLike {
  constructor(private base: string, private secret: string, private timeoutMs = 8000,
              private fetchImpl: typeof fetch = fetch) { this.base = base.replace(/\/$/, ''); }

  private async req(method: string, path: string, body?: unknown) {
    if (!this.secret) throw new EveUnavailable('no service-client secret configured');
    try {
      return await this.fetchImpl(this.base + path, {
        method, signal: AbortSignal.timeout(this.timeoutMs),
        headers: { Authorization: `Bearer ${this.secret}`, 'Content-Type': 'application/json', 'User-Agent': USER_AGENT },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
    } catch (e: any) { throw new EveUnavailable(`Eve unreachable: ${e?.message || e}`); }
  }

  async accessFor(userId: number, orgId?: number | null) {
    const r = await this.req('GET', `/api/access/users/${Math.trunc(userId)}${orgId ? `?org_id=${orgId}` : ''}`);
    if (r.status === 404) return null;
    if (r.status >= 400) throw new EveUnavailable(`Eve answered ${r.status}`);
    return r.json();
  }

  async reportDecisions(rows: DecisionCount[]) {
    if (!rows.length) return;
    const r = await this.req('POST', '/api/access/feature-decisions', { decisions: rows });
    if (r.status >= 400) throw new EveUnavailable(`Eve answered ${r.status}`);
  }

  async check(userId: number, tenant: string) {
    const r = await this.req('GET', `/api/internal/iam/access?user_id=${Math.trunc(userId)}&tenant=${encodeURIComponent(tenant)}`);
    if (r.status >= 400) throw new EveUnavailable(`Eve answered ${r.status}`);
    return r.json();
  }

  /** Publish the app's features, bundles, limits and roles (scope catalog:write). Unchanged = no-op. */
  async publishCatalog(manifest: unknown) {
    const r = await this.req('PUT', '/api/access/catalog', manifest);
    if (r.status >= 400) throw new EveUnavailable(`Eve answered ${r.status}: ${(await r.text()).slice(0, 200)}`);
    return r.json();
  }

  /** Usage against limits (scope usage:write); event_id makes a resend safe. */
  async reportUsage(tenant: string, events: UsageEvent[]) {
    const r = await this.req('POST', '/api/access/usage', { tenant, events });
    if (r.status >= 400) throw new EveUnavailable(`Eve answered ${r.status}: ${(await r.text()).slice(0, 200)}`);
    return r.json();
  }

  async redeem(code: string) {
    const r = await this.req('POST', '/api/handoff/redeem', { code });
    if (r.status === 400 || r.status === 401) return null;
    if (r.status >= 400) throw new EveUnavailable(`Eve answered ${r.status}`);
    return (await r.json()) as { token: string };
  }
}
