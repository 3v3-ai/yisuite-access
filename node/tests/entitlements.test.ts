import { readFileSync } from 'fs';
import { resolve } from 'path';
import { describe, expect, it } from 'vitest';
import { entFromClaims, featureState, orgAllows, orgLimit, personFromClaims, quotaRefusal, TableModel } from '../src';

const model = new TableModel(JSON.parse(readFileSync(resolve(__dirname, '../../contracts/decision_cases.json'), 'utf8')).model);
const ENT = { b: ['core'], add: ['ai.assistant'], rm: ['tickets.view'], lim: { tickets_per_month: 100, seats: null }, cat: 'h', st: 'live' };

describe('entitlement helpers (same answers as the Python reference)', () => {
  it('orgAllows: bundles, added and removed keys, platform keys', () => {
    expect(orgAllows(ENT, 'tickets.list', model)).toBe(true);
    expect(orgAllows(ENT, 'tickets.view', model)).toBe(false);
    expect(orgAllows(ENT, 'ai.assistant', model)).toBe(true);
    expect(orgAllows(ENT, 'banking.import', model)).toBe(false);
    expect(orgAllows(ENT, 'admin.tenants', model)).toBe(true);
  });
  it('orgLimit and quotaRefusal', () => {
    expect(orgLimit(ENT, 'tickets_per_month')).toBe(100);
    expect(orgLimit(ENT, 'seats')).toBeNull();
    expect(orgLimit(null, 'x')).toBeNull();
    expect(quotaRefusal(ENT, 'tickets_per_month', 99)).toBeNull();
    const r = quotaRefusal(ENT, 'tickets_per_month', 100, 1, 'https://3v3.ai/billing')!;
    expect(r).toMatchObject({ code: 'QUOTA_EXCEEDED', status: 402, extra: { allowed: 100, used: 100 } });
  });
  it('featureState: on, grace, read-only, off; a strict app counts an unknown limit as 0', () => {
    const lost = { ...ENT, gr: ['banking.import'], ro: ['ai.other'], sx: 1 };
    expect(featureState(lost, 'tickets.list', model)).toBe('on');
    expect(featureState(lost, 'banking.import', model)).toBe('grace');
    expect(featureState(lost, 'ai.other', model)).toBe('read_only');
    expect(featureState(lost, 'mystery.key', model)).toBe('off');
    expect(orgLimit(lost, 'not_known')).toBe(0);
    expect(orgLimit(ENT, 'not_known')).toBeNull();
  });
  it('entFromClaims reads the audience app and the version', () => {
    const c: any = { sub: '1', aud: 'yiflow', entv: 1, ent: { yiflow: ENT } };
    expect(entFromClaims(c)).toEqual(ENT);
    expect(entFromClaims({ ...c, aud: ['yiflow'] })).toEqual(ENT);
    expect(entFromClaims({ ...c, entv: 2 })).toBeNull();
    expect(personFromClaims(c).ent).toEqual(ENT);
  });
});

describe('check-manifest', () => {
  it('lists a manifest feature no route guards', async () => {
    const { mkdtempSync, writeFileSync } = await import('fs');
    const { join } = await import('path');
    const { tmpdir } = await import('os');
    const { unguarded } = await import('../src');
    const dir = mkdtempSync(join(tmpdir(), 'ysa-'));
    writeFileSync(join(dir, 'a.ts'), `app.get('/x', access.requireFeature('docs.read'), h);`);
    writeFileSync(join(dir, 'b.py'), `@access.require(feature='docs.scan')`);
    const manifest = { features: [{ key: 'docs.read' }, { key: 'docs.scan' }, { key: 'docs.bulk' }, { key: 'admin.x', kind: 'platform' }] };
    expect(unguarded(manifest, [dir])).toEqual(['docs.bulk']);
  });
});
