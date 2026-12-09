// Eve's answer as the library reads it: the person's feature set decides, a missing level is
// viewer, and a plan refusal says whether this person may buy (Buy vs "Ask your Owner").
import express from 'express';
import http from 'http';
import { AddressInfo } from 'net';
import { readFileSync } from 'fs';
import { resolve } from 'path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { TableModel, YisuiteAccess } from '../src';

const model = new TableModel(JSON.parse(readFileSync(resolve(__dirname, '../../contracts/decision_cases.json'), 'utf8')).model);
const verifier = { async verify(t: string) {
  return { sub: t, email: `u${t}@x`, org: { id: 5, type: 'client', role: 'owner' }, plan: { key: 'standard', status: 'active' }, plat: null, tid: 'acme' } as any;
} };
// The token text picks Eve's answer.
const docs: Record<string, any> = {
  1: { workspaces: [{ key: 'acme', level: 'owner', feature_set: 'fs1' }], feature_sets: { fs1: ['tickets.list'] } },
  2: { workspaces: [{ key: 'acme', level: 'owner', feature_set: 'fs1' }], feature_sets: { fs1: ['*'] } },
  3: { workspaces: [{ key: 'acme', level: 'owner' }], feature_sets: {} },
  4: { workspaces: [{ key: 'acme', level: 'owner' }] },
  5: { workspaces: [{ key: 'acme', feature_set: 'fs1' }], feature_sets: { fs1: ['*'] } },
};
const checked: Array<[number, string]> = [];
const client = {
  async accessFor(uid: number) { return docs[String(uid)] ?? null; },
  async redeem() { return null; },
  async check(uid: number, tenant: string) { checked.push([uid, tenant]); return { allowed: true, can_buy: uid === 2 }; },
};

let server: http.Server; let base = '';
beforeAll(async () => {
  const access = new YisuiteAccess({ appSlug: 'yimport', eveUrl: 'https://eve.test', model, webhookSecret: 'wh', verifier, client,
                                     secureCookie: false });
  const app = express();
  app.use(access.routes()); app.use(access.gate());
  const ws = () => 'acme';
  app.get('/t', access.require({ feature: 'tickets.list', workspace: ws }), (_q, r) => { r.send('list'); });
  app.post('/t', access.require({ feature: 'tickets.create', workspace: ws }), (_q, r) => { r.send('created'); });
  app.get('/a', access.require({ feature: 'ai.assistant', workspace: ws }), (_q, r) => { r.send('ai'); });
  server = http.createServer(app);
  await new Promise<void>(r => server.listen(0, r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => new Promise<void>(r => server.close(() => r())));

const call = async (method: string, path: string, uid: number) => {
  const r = await fetch(base + path, { method, headers: { Authorization: `Bearer ${uid}` } });
  return { status: r.status, body: r.headers.get('content-type')?.includes('json') ? await r.json() : await r.text() };
};

describe("Eve's feature sets", () => {
  it('the set decides, not the role', async () => {
    expect((await call('GET', '/t', 1)).status).toBe(200);
    expect((await call('POST', '/t', 1)).body.error_code).toBe('FEATURE_ACCESS_DENIED');
  });
  it("'*' is every key; no set for the company is none", async () => {
    expect((await call('POST', '/t', 2)).status).toBe(200);
    expect((await call('GET', '/t', 3)).body.error_code).toBe('FEATURE_ACCESS_DENIED');
  });
  it('an older Eve without sets falls back to the role', async () => {
    expect((await call('POST', '/t', 4)).status).toBe(200);
  });
  it('a missing level is viewer', async () => {
    expect((await call('POST', '/t', 5)).body.error_code).toBe('WORKSPACE_READ_ONLY');
  });
  it('a plan refusal says whether this person may buy', async () => {
    const yes = await call('GET', '/a', 2);
    expect(yes.body.error_code).toBe('PLAN_FEATURE');
    expect(yes.body.can_buy).toBe(true);
    expect((await call('GET', '/a', 1)).body.can_buy).toBe(false);
    expect(checked).toContainEqual([2, 'acme']);
  });
});
