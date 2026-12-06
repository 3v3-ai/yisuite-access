# Changelog

## 0.2.0 (2026-12-06)
- Eve's `feature_sets` decide: `find_workspace` reads the workspace's `feature_set` from
  `GET /api/access/users/:id` and step 6 checks those exact keys (`*` = all); a workspace with
  sets present but none for it holds no keys. Older answers without `feature_sets` keep the
  role's keys.
- A company is named by its `id` (Eve public_id = the token's `tid`) or its `key`.
- A workspace with no `level` is `viewer` (read-only), never more.
- A `PLAN_FEATURE` refusal carries `can_buy` (from `EveClient.check`, Eve's iam/access) so the
  app can show "Upgrade to Yi.Suite" or "Ask your Owner".
- `EveClient.check`, `report_decisions`; feature states, `requireFeature` (Node),
  `yisuite-access-check-manifest` (Node), decision reports.
- The token's `ver` is read as the access version, so a changed answer drops the cache.
- Contract: 2,860 decision cases (was 2,080; the old ones unchanged).

## 0.1.1 (2026-11-17)
- `token_conformance`: an app's verify may return its own user dict (`{'ent': ...}`, no `aud`);
  the `ent` is read from it instead of being re-parsed as claims (which always gave None).
  Apps no longer need to wrap the result in an object with `.ent`.

## 0.1.0 (2026-11-17)
- One token verifier, folded from the six app copies (dark-factory, invoice_extraction,
  yinvoice_free, project_mm_invoice, Yi.Flow, yingdom): `EnvVerifier`, `EveClaims`
  (user_id, email, name, org_id, org_role, tid, ent), `bearer`, `looks_like_rs256`,
  `EVE_TOKEN_MODE` off|both|v2, own User-Agent on the JWKS fetch.
- `EveClient`: `publish_catalog`, `notify`, `report_usage`, `read_usage`, `health_event`;
  timeouts, retries, idempotency keys, no-op without a secret. `report_workspace` removed.
- `token_conformance`: pytest suite apps run in CI.
- Flask and FastAPI adapters, decision model, decision conformance unchanged.
