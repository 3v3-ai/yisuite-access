// Express adapter: default-deny gate, the decision, events, hand-off.
//
//   const access = new YisuiteAccess({ appSlug: 'yimport', eveUrl, clientSecret, webhookSecret, model, public: ['/health'] });
//   app.use(access.routes());                     // /_yisuite/handoff, /_yisuite/events, /_yisuite/logout
//   app.use(access.gate());                       // every other route needs a signed-in person
//   app.get('/jobs', access.require({ feature: 'jobs.list', company: true }), handler);   // the token's company
//   app.get('/jobs/:co', access.require({ feature: 'jobs.list', workspace: req => req.params.co }), handler);  // must be it
//   app.post('/export', access.requireFeature('docs.bulk', { writes: true }), handler);
//
// Eve's answer is cached per person and org, and asked again when the token's
// access version moves or Eve says organizations changed (grant.changed { org_ids }). When Eve
// can't be reached, reads use the last answer; writes are refused (503 ACCESS_CHECK_UNAVAILABLE).
// Switch first: a route that needs a company works on the token's company (tid); a request
// naming another is refused with COMPANY_NOT_CHOSEN. Only 3v3 staff may name any company.
// A route is never open by default: it is listed in `public`, or it needs a person.
import crypto from 'crypto';
import express, { NextFunction, Request, RequestHandler, Response, Router } from 'express';
import { EveClient, EveClientLike, EveUnavailable } from './client';
import { AppModel, decide, Decision, FeatureState, featureState, Person, WorkspaceAccess } from './decision';
import { Dedupe, signatureOk } from './events';
import * as R from './reasons';
import { refusalBody, Refusal } from './reasons';
import { DEFAULT_ISSUER, lapsedSinceFromDocument, personFromClaims, remoteVerifier, Verifier } from './tokens';

export const COOKIE = 'ys_token';

export interface Options {
  appSlug: string; eveUrl: string; model: AppModel; clientSecret?: string; webhookSecret?: string;
  issuer?: string; loginUrl?: string; subscribeUrl?: string; verifier?: Verifier; client?: EveClientLike;
  public?: (string | RegExp)[]; docTtlMs?: number; staleOkMs?: number; secureCookie?: boolean;
  /** Report allowed / refused counts to Eve every minute (default: on when Eve is a real client). */
  reportDecisions?: boolean;
}

declare global { namespace Express { interface Request { ysPerson?: Person | null; ysDecision?: Decision } } }

const readCookie = (req: Request, name: string): string | undefined => {
  for (const part of (req.headers.cookie || '').split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return decodeURIComponent(v.join('='));
  }
  return undefined;
};

/** One company of the access document, by id (public_id) or key (Yi.ncome's database name). */
const rawWorkspace = (doc: any, key: string | null | undefined): any | null => {
  const asked = String(key ?? '').toLowerCase();
  if (!asked) return null;
  return (doc?.workspaces ?? []).find((w: any) =>
    String(w.key).toLowerCase() === asked || (w.id != null && String(w.id).toLowerCase() === asked)) ?? null;
};

const toAccess = (doc: any, w: any | null): WorkspaceAccess | null => {
  if (!w) return null;
  // Eve sent feature sets but none for this company: no features there, never the role's.
  const sets = doc?.feature_sets && typeof doc.feature_sets === 'object' ? doc.feature_sets : null;
  return { key: w.key, level: w.level ?? 'viewer', status: w.status, app_role: w.app_role, data_window: w.data_window,
           features: sets ? (sets[w.feature_set] ?? []) : null };
};

/**
 * The company a route works on. Switch first: the token's (tid); `asked`, what the request
 * names, must be that same company. 3v3 staff may name any company in their document.
 */
export function pickWorkspace(person: Person, doc: any, asked: string | null | undefined)
  : { ws: WorkspaceAccess | null; refusal?: Refusal } {
  if (person.platform_role === 'platform-admin') return { ws: toAccess(doc, rawWorkspace(doc, asked || person.tid)) };
  if (!person.tid) {
    if (!(doc?.workspaces ?? []).length) {
      return { ws: null, refusal: { code: R.NO_COMPANY, status: 403, message: "You don't have a company yet. Set one up at https://3v3.ai.",
                                    nextAction: 'Set up a company at https://3v3.ai.' } };
    }
    return { ws: null, refusal: { code: R.COMPANY_NOT_CHOSEN, status: 403, message: 'Choose a company in Yi.Suite to start.',
                                  nextAction: 'Choose a company in Yi.Suite.' } };
  }
  const mine = rawWorkspace(doc, person.tid);
  const a = String(asked ?? '').toLowerCase();
  if (a && (!mine || (a !== String(mine.key).toLowerCase() && a !== String(mine.id).toLowerCase()))) {
    const name = rawWorkspace(doc, asked)?.name || 'that company';
    return { ws: null, refusal: { code: R.COMPANY_NOT_CHOSEN, status: 403, message: `Switch to ${name} in Yi.Suite to work on it.`,
                                  nextAction: 'Switch company in Yi.Suite.' } };
  }
  return { ws: toAccess(doc, mine) };
}

export class YisuiteAccess {
  private verifier: Verifier;
  private client: EveClientLike;
  private dedupe = new Dedupe();
  private docs = new Map<string, { at: number; doc: any }>();
  private docTtl: number; private staleOk: number;
  private tally = new Map<string, number>();
  /** user.deactivated: their tokens still verify for up to 15 minutes; refused meanwhile. */
  private deactivated = new Map<number, number>();

  constructor(private o: Options) {
    this.verifier = o.verifier ?? remoteVerifier(o.appSlug, `${o.eveUrl.replace(/\/$/, '')}/.well-known/jwks.json`, o.issuer ?? DEFAULT_ISSUER);
    this.client = o.client ?? new EveClient(o.eveUrl, o.clientSecret ?? '');
    this.docTtl = o.docTtlMs ?? 30_000; this.staleOk = o.staleOkMs ?? 600_000;
    if (o.reportDecisions ?? !o.client) setInterval(() => { void this.flushDecisions(); }, 60_000).unref?.();
  }

  /** Count one decision for the minute's report (orgs only: no people). */
  private count(p: Person | null, keys: string[], d: Decision) {
    if (!p?.org_id || !keys.length) return;
    const k = `${p.org_id}|${keys[0]}|${d.allowed ? 'allowed' : d.code}`;
    this.tally.set(k, (this.tally.get(k) ?? 0) + 1);
  }

  /** Send the counts so far to Eve; kept for the next try when Eve can't be reached. */
  async flushDecisions(): Promise<void> {
    if (!this.tally.size || !this.client.reportDecisions) return;
    const batch = [...this.tally].map(([k, count]) => {
      const [org, feature, outcome] = k.split('|');
      return { org_id: Number(org), feature, outcome, count };
    });
    this.tally.clear();
    try { await this.client.reportDecisions(batch); } catch {
      for (const r of batch) {
        const k = `${r.org_id}|${r.feature}|${r.outcome}`;
        this.tally.set(k, (this.tally.get(k) ?? 0) + r.count);
      }
    }
  }

  private isPublic(path: string) {
    return (this.o.public ?? []).some(p => (typeof p === 'string' ? p === path : p.test(path)));
  }

  /** The verified person for this request (cached on req), or null. */
  async person(req: Request): Promise<Person | null> {
    if (req.ysPerson !== undefined) return req.ysPerson;
    const h = req.headers.authorization || '';
    const token = h.startsWith('Bearer ') ? h.slice(7).trim() : readCookie(req, COOKIE);
    let person: Person | null = null;
    if (token) {
      try { person = personFromClaims(await this.verifier.verify(token) as any); } catch { person = null; }
      const off = person ? this.deactivated.get(person.user_id) : undefined;
      if (off !== undefined && Date.now() - off < 20 * 60_000) person = null;
    }
    req.ysPerson = person;
    return person;
  }

  /** Eve's answer for the person; `write`: a stale answer is not enough (Eve unreachable means no). */
  private async document(p: Person, write = false) {
    const key = `${p.user_id}:${p.org_id ?? ''}:${p.acc_ver ?? ''}`;
    const hit = this.docs.get(key);
    const now = Date.now();
    if (hit && now - hit.at < this.docTtl) return hit.doc;
    try {
      const doc = await this.client.accessFor(p.user_id, p.org_id);
      this.docs.set(key, { at: now, doc });
      return doc;
    } catch (e) {
      if (e instanceof EveUnavailable && !write && hit && now - hit.at < this.staleOk) return hit.doc;   // stale beats locked out, for reading
      throw e;
    }
  }

  async decideFor(req: Request, featureKeys: string[], workspaceKey?: string | null, workspaceRequired = true,
                  writes?: boolean): Promise<Decision> {
    const person = await this.person(req);
    const method = writes ? 'POST' : req.method;
    if (!person) return decide(null, null, featureKeys, method, req.path, this.o.model);
    let doc: any; let ws: WorkspaceAccess | null = null;
    try {
      doc = (await this.document(person, writes ?? this.o.model.isWrite(req.method, req.path))) ?? {};
    } catch {
      const refusal = { code: R.ACCESS_CHECK_UNAVAILABLE, status: 503,
                        message: "Couldn't check your access, please try again in a minute.", nextAction: 'Try again in a minute.' };
      return { allowed: false, code: refusal.code, role: null, level: null, refusal };
    }
    if (workspaceRequired) {
      const picked = pickWorkspace(person, doc, workspaceKey);
      if (picked.refusal) {
        const d: Decision = { allowed: false, code: picked.refusal.code, role: null, level: null, refusal: picked.refusal };
        this.count(person, featureKeys, d);
        return d;
      }
      ws = picked.ws;
    } else {
      ws = toAccess(doc, rawWorkspace(doc, workspaceKey));
    }
    let d = decide({ ...person, plan_lapsed_since: lapsedSinceFromDocument(doc) }, ws, featureKeys, method, req.path,
                   this.o.model, { workspaceRequired, subscribeUrl: this.o.subscribeUrl });
    if (d.code === R.PLAN_FEATURE && ws && d.refusal) {
      d = { ...d, refusal: { ...d.refusal, extra: { ...(d.refusal.extra ?? {}), can_buy: await this.canBuy(person.user_id, ws.key) } } };
    }
    this.count(person, featureKeys, d);
    return d;
  }

  /** May this person pay for the company (its payer's Owner)? Decides Buy vs "Ask your Owner"; false if unknown. */
  async canBuy(userId: number, workspaceKey: string): Promise<boolean> {
    try { return !!(await this.client.check?.(userId, workspaceKey))?.can_buy; } catch { return false; }
  }

  private refuse(req: Request, res: Response, r: Refusal) {
    if (r.status === 401 && req.method === 'GET' && (req.headers.accept || '').includes('text/html')) {
      return res.redirect(this.o.loginUrl ?? 'https://www.3v3.ai/login');
    }
    return res.status(r.status).json(refusalBody(r));
  }

  /** Default-deny: every route not listed as public needs a verified person. */
  gate(): RequestHandler {
    return async (req, res, next) => {
      if (req.method === 'OPTIONS' || this.isPublic(req.path)) return next();
      if (await this.person(req)) return next();
      return this.refuse(req, res, { code: R.NO_CALLER, status: 401, message: 'Sign in to continue.', nextAction: 'Sign in.' });
    };
  }

  /**
   * `company: true`: the route works on a company, the token's (switch first). `workspace`: what
   * the request names; it must be the token's company (only 3v3 staff may name another).
   */
  require(opts: { feature: string | string[]; workspace?: (req: Request) => string | null | undefined; writes?: boolean;
                  company?: boolean })
    : RequestHandler {
    const keys = Array.isArray(opts.feature) ? opts.feature : [opts.feature];
    return async (req, res, next) => {
      const d = await this.decideFor(req, keys, opts.workspace ? opts.workspace(req) : null,
                                     !!opts.company || !!opts.workspace, opts.writes);
      if (!d.allowed) return this.refuse(req, res, d.refusal!);
      req.ysDecision = d;
      next();
    };
  }

  /**
   * Guard a route by one feature. `writes`: the route creates or changes data, so
   * a feature the company lost (read-only) refuses it, and so does Eve being down.
   */
  requireFeature(feature: string, opts: { writes?: boolean; workspace?: (req: Request) => string | null | undefined;
                                         company?: boolean } = {})
    : RequestHandler {
    return this.require({ feature, ...opts });
  }

  /** The company's state for `feature` (on, grace, read_only, off) for this request's person. */
  async featureState(req: Request, feature: string): Promise<FeatureState> {
    const p = await this.person(req);
    return p?.ent ? featureState(p.ent, feature, this.o.model) : 'off';
  }

  routes(): Router {
    const r = express.Router();
    r.post('/_yisuite/handoff', express.json(), async (req: Request, res: Response) => {
      const code = String(req.body?.code ?? '').trim();
      if (!code) return res.status(400).json({ success: false, error: 'code is required' });
      try {
        const out = await this.client.redeem(code);
        if (!out?.token) {
          return res.status(401).json({ success: false, error_code: 'HANDOFF_REFUSED',
            error: 'The sign-in link was already used or has expired. Open the app again from 3v3.' });
        }
        res.cookie(COOKIE, out.token, { httpOnly: true, sameSite: 'lax', secure: this.o.secureCookie ?? true, maxAge: 15 * 60_000 });
        return res.json({ success: true });
      } catch (e: any) {
        return res.status(503).json({ success: false, error_code: 'EVE_UNAVAILABLE', error: String(e?.message || e) });
      }
    });
    r.post('/_yisuite/events', express.raw({ type: '*/*', limit: '1mb' }), (req: Request, res: Response) => {
      const body: Buffer = Buffer.isBuffer(req.body) ? req.body : Buffer.from('');
      if (!signatureOk(this.o.webhookSecret ?? '', body, req.headers['x-yisuite-signature'] as string | undefined)) {
        return res.status(401).json({ success: false, error: 'Unauthorized' });
      }
      let data: any = {};
      try { data = JSON.parse(body.toString('utf8')); } catch { /* an empty or odd body is still acknowledged once */ }
      if (!this.dedupe.firstTime((req.headers['x-yisuite-event-id'] as string | undefined) ?? data.id)) {
        return res.json({ success: true, duplicate: true });
      }
      if ((data.topic ?? data.type) === 'user.deactivated') {
        const uid = data.payload?.user_id;
        if (Number.isInteger(uid)) {
          this.deactivated.set(uid, Date.now());
          for (const k of [...this.docs.keys()]) if (k.split(':')[0] === String(uid)) this.docs.delete(k);
        }
        return res.json({ success: true });
      }
      // Access belongs to organizations: an event naming them (payload.org_ids) drops just
      // their answers; one naming none, everyone's.
      const raw: unknown[] = Array.isArray(data.payload?.org_ids) ? data.payload.org_ids : [];
      const orgs = new Set(raw.filter((o): o is number => typeof o === 'number' && Number.isInteger(o) && o > 0).map(String));
      if (orgs.size) {
        for (const k of [...this.docs.keys()]) if (orgs.has(k.split(':')[1])) this.docs.delete(k);
      } else {
        this.docs.clear();
      }
      return res.json({ success: true });
    });
    r.post('/_yisuite/logout', (_req: Request, res: Response) => { res.clearCookie(COOKIE); res.json({ success: true }); });
    return r;
  }
}
