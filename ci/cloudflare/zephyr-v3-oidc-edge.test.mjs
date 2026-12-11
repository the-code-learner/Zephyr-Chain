import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, createHash, webcrypto } from 'node:crypto';
import { handle } from './zephyr-v3-oidc-edge.mjs';
if (!globalThis.crypto) globalThis.crypto = webcrypto;
const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = publicKey.export({ format: 'jwk' });
const fetchBefore = globalThis.fetch;
globalThis.fetch = async (url) => {
  assert.equal(url, 'https://token.actions.githubusercontent.com/.well-known/jwks');
  return new Response(JSON.stringify({ keys: [{ ...jwk, kid: 'test-key', use: 'sig', alg: 'RS256' }] }), { status: 200 });
};
after(() => { globalThis.fetch = fetchBefore; });
const sha = 'a'.repeat(40), now = Math.floor(Date.now() / 1000);
const claims = { iss: 'https://token.actions.githubusercontent.com', aud: 'zephyr-v3-cloudflare-edge-receipt-v1',
  repository: 'the-code-learner/Zephyr-Chain', repository_id: '1014484821', repository_owner_id: '142033899',
  repository_visibility: 'public', runner_environment: 'github-hosted',
  sha, run_id: '12345678', run_attempt: '1', ref: 'refs/heads/main',
  workflow_ref: 'the-code-learner/Zephyr-Chain/.github/workflows/v3-cloudflare-edge-wan.yml@refs/heads/main',
  sub: 'repo:the-code-learner/Zephyr-Chain:ref:refs/heads/main', event_name: 'push', iat: now, nbf: now - 1, exp: now + 600 };
const b64url = v => Buffer.from(typeof v === 'string' ? v : JSON.stringify(v)).toString('base64url');
function jwt(c = claims, key = privateKey) {
  const unsigned = b64url({ alg: 'RS256', kid: 'test-key' }) + '.' + b64url(c);
  return unsigned + '.' + sign('RSA-SHA256', Buffer.from(unsigned), key).toString('base64url');
}
const receipt = { slot: 0, commit_sha: sha, github_run_id: '12345678', github_attempt: '1',
  linux_boot_id: '12345678-1234-1234-1234-123456789abc', prevote_zpq3_b64: 'A'.repeat(5000),
  host_witness_zpq3_b64: 'B'.repeat(5000), production: false };
const endpoint = 'https://example.workers.dev/_zephyr/v3/edge/v1/receipt';
function post(value = receipt, token = jwt()) { return new Request(endpoint, { method: 'POST', headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' }, body: JSON.stringify(value) }); }
test('unauthenticated requests fail closed and public health makes no finality claim', async () => {
  const noAuth = await handle(new Request(endpoint, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' }));
  assert.equal(noAuth.status, 401);
  const health = await handle(new Request('https://example.workers.dev/_zephyr/v3/edge/v1/health'));
  assert.equal(health.status, 200);
  const p = await health.json(); assert.equal(p.fly_enabled, false); assert.equal(p.mainnet_authorized, false);
});
test('only scoped signed GitHub OIDC returns hash of public ML-DSA receipt without verifying finality', async () => {
  const response = await handle(post()); assert.equal(response.status, 200);
  const p = await response.json();
  assert.equal(p.receipt_sha256_hex, createHash('sha256').update(JSON.stringify(receipt)).digest('hex'));
  assert.equal(p.verified_ml_dsa_by_worker, false); assert.equal(p.mainnet_authorized, false);
});
test('different repo, workflow, audience, SHA, invalid signature and expired JWT are rejected', async () => {
  for (const bad of [ { repository_id: '9999' }, { workflow_ref: 'the-code-learner/Zephyr-Chain/.github/workflows/ci.yml@refs/heads/main' },
      { aud: 'any-other-audience' }, { sha: 'b'.repeat(40) }, { exp: now - 2 } ]) {
    const result = await handle(post(receipt, jwt({ ...claims, ...bad })));
    assert.equal(result.status, bad.sha ? 400 : 401, JSON.stringify(bad));
  }
  const wrongKey = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
  assert.equal((await handle(post(receipt, jwt(claims, wrongKey)))).status, 401);
});
test('GitHub immutable repository subject and PR merge ref remain bound to workflow identity', async () => {
  const ref = 'refs/pull/456/merge';
  const c = { ...claims, event_name: 'pull_request', ref,
    workflow_ref: 'the-code-learner/Zephyr-Chain/.github/workflows/v3-cloudflare-edge-wan.yml@' + ref,
    sub: 'repo:the-code-learner@142033899/Zephyr-Chain@1014484821:pull_request' };
  const response = await handle(post(receipt, jwt(c)));
  assert.equal(response.status, 200);
  assert.equal((await response.json()).executed_bft_finality_verified, false);
});
test('malformed and oversized public receipts fail closed', async () => {
  assert.equal((await handle(post({ ...receipt, slot: 9 }))).status, 400);
  assert.equal((await handle(post({ ...receipt, production: true }))).status, 400);
  assert.equal((await handle(post({ ...receipt, extraneous: 'x' }))).status, 400);
  assert.equal((await handle(post({ ...receipt, prevote_zpq3_b64: 'a'.repeat(40000) }))).status, 400);
});
test('no Fly-control, V2, root or other routes', async () => {
  const r = await handle(new Request('https://example.workers.dev/_zephyr/v2/mixed/v1/start'));
  assert.equal(r.status, 404);
});
