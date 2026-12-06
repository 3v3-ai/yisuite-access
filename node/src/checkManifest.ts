// yisuite-access-check-manifest <manifest.json> <src dir>...
//
// Fails (exit 1) when a feature in the app's manifest is guarded nowhere in its
// code, so a feature can't be announced to Eve and then never locked. A guard
// is requireFeature('key') / require({ feature: 'key' }) in Node, or
// require_feature('key') / require(feature='key') in Python. Platform keys
// (judged by role alone) are skipped. App teams run it in their CI.
import { readdirSync, readFileSync, statSync } from 'fs';
import { join } from 'path';

const SOURCE = /\.(ts|tsx|js|mjs|cjs|py)$/;
const SKIP = new Set(['node_modules', 'dist', 'build', '.git', '__pycache__', '.venv', 'venv']);

function* files(dir: string): Generator<string> {
  for (const name of readdirSync(dir)) {
    if (SKIP.has(name)) continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) yield* files(p);
    else if (SOURCE.test(name)) yield p;
  }
}

/** The manifest's feature keys that no source file guards. */
export function unguarded(manifest: { features?: Array<{ key: string; kind?: string }> }, dirs: string[]): string[] {
  const keys = (manifest.features ?? []).filter(f => f.kind !== 'platform').map(f => f.key);
  const guarded = new Set<string>();
  const guard = /(?:requireFeature|require_feature)\(\s*['"]([^'"]+)['"]|feature\s*[:=]\s*\[?\s*['"]([^'"]+)['"]/g;
  for (const dir of dirs) {
    for (const f of files(dir)) {
      for (const m of readFileSync(f, 'utf8').matchAll(guard)) guarded.add(m[1] ?? m[2]);
    }
  }
  return keys.filter(k => !guarded.has(k));
}

if (require.main === module) {
  const [manifestPath, ...dirs] = process.argv.slice(2);
  if (!manifestPath || !dirs.length) {
    console.error('usage: yisuite-access-check-manifest <manifest.json> <src dir>...');
    process.exit(2);
  }
  const missing = unguarded(JSON.parse(readFileSync(manifestPath, 'utf8')), dirs);
  if (missing.length) {
    console.error(`Not guarded anywhere (add requireFeature for each):\n  ${missing.join('\n  ')}`);
    process.exit(1);
  }
  console.log('Every feature in the manifest is guarded.');
}
