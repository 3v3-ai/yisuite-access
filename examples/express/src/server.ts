// The pattern every Yisuite app copies: publish the manifest to Eve, guard each
// route by its feature, mark the routes that write, count usage against the
// company's limit, and send people to Eve's Billing page for anything locked.
import express from 'express';
import { readFileSync } from 'fs';
import { join } from 'path';
import { quotaRefusal, refusalBody, TableModel, YisuiteAccess } from '@yisuite/access';

const EVE = process.env.EVE_URL ?? 'https://api.3v3.ai';
const manifest = JSON.parse(readFileSync(join(__dirname, '..', 'manifest.json'), 'utf8'));

// Which bundle each feature is in comes from the manifest (Eve may move them: its catalogue wins).
const model = new TableModel({
  plans: {},
  owners: manifest.features.map((f: any) => [f.key, f.bundle]),
  roles: { Owner: ['*'] },
  default_roles: { owner: 'Owner' },
  read_markers: [],
  export_markers: ['/export'],
});

const access = new YisuiteAccess({
  appSlug: 'example', eveUrl: EVE, model, clientSecret: process.env.EVE_CLIENT_SECRET,
  webhookSecret: process.env.EVE_WEBHOOK_SECRET, subscribeUrl: 'https://www.3v3.ai/billing', public: ['/health'],
});

async function publishManifest() {
  await fetch(`${EVE}/api/access/catalog`, {
    method: 'PUT', body: JSON.stringify(manifest),
    headers: { Authorization: `Bearer ${process.env.EVE_CLIENT_SECRET}`, 'Content-Type': 'application/json' },
  });
}

const app = express();
app.use(express.json());
app.use(access.routes());          // /_yisuite/handoff, /_yisuite/events (grant.changed { org_ids }), /_yisuite/logout
app.use(access.gate());            // nothing is open unless listed in `public`
app.get('/health', (_req, res) => { res.send('ok'); });

const company = (req: express.Request) => String(req.query.company ?? '');

// Reading: still allowed when the feature is read-only (lost, data kept).
app.get('/documents', access.requireFeature('docs.read', { workspace: company }), (_req, res) => { res.json([]); });

// Writing: refused when the feature is read-only, or when Eve can't be reached.
app.post('/documents/scan', access.requireFeature('docs.scan', { workspace: company, writes: true }), async (req, res) => {
  const used = 0;                                   // the app's own count for this company this month
  const over = quotaRefusal(req.ysPerson?.ent, 'docs_per_month', used, 1, 'https://www.3v3.ai/billing');
  if (over) return res.status(over.status).json(refusalBody(over));
  // ... scan, then report the use to Eve once, with its own id (charge by feature, Q14).
  res.status(201).json({ ok: true });
});

app.post('/documents/export', access.requireFeature('docs.bulk_export', { workspace: company, writes: true }),
  (_req, res) => { res.json({ ok: true }); });

if (require.main === module) {
  void publishManifest();
  app.listen(Number(process.env.PORT ?? 4000));
}
export default app;
