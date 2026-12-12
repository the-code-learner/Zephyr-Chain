import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign, webcrypto } from 'node:crypto';
import { handle } from './zephyr-v3-live-polka-relay.mjs';
if (!globalThis.crypto) globalThis.crypto = webcrypto;
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'v3-live-test-key', use: 'sig', alg: 'RS256' };
const originalFetch = globalThis.fetch;
globalThis.fetch = async (url) => {
  assert.equal(url, 'https://token.actions.githubusercontent.com/.well-known/jwks');
  return new Response(JSON.stringify({ keys: [jwk] }), { status: 200 });
};
after(() => { globalThis.fetch = originalFetch; });
const sha = 'a'.repeat(40), now = Math.floor(Date.now() / 1000);
const claims = {
  iss: 'https://token.actions.githubusercontent.com', aud: 'zephyr-v3-cloudflare-live-polka-v1',
  repository: 'the-code-learner/Zephyr-Chain', repository_id: '1014484821',
  repository_owner_id: '142033899', repository_visibility: 'public', runner_environment: 'github-hosted',
  sha, run_id: '987654321', run_attempt: '1', ref: 'refs/heads/main',
  workflow_ref: 'the-code-learner/Zephyr-Chain/.github/workflows/v3-cloudflare-live-polka.yml@refs/heads/main',
  sub: 'repo:the-code-learner/Zephyr-Chain:ref:refs/heads/main',
  event_name: 'push', iat: now, nbf: now - 1, exp: now + 600
};
const b64url = v => Buffer.from(typeof v === 'string' ? v : JSON.stringify(v)).toString('base64url');
function jwt(c = claims, signingKey = privateKey) {
  const part = b64url({ alg: 'RS256', kid: 'v3-live-test-key' }) + '.' + b64url(c);
  return part + '.' + sign('RSA-SHA256', Buffer.from(part), signingKey).toString('base64url');
}
class FakeD1 {
  constructor() { this.data = new Map(); }
  prepare(sql) {
    return {
      bind: (...args) => ({
        run: async () => {
          if (sql.startsWith('DELETE ')) {
            for (const [k,v] of this.data) if (v.expires < args[0]) this.data.delete(k);
          } else if (sql.startsWith('INSERT OR IGNORE ')) {
            const k = args.slice(0,5).join('|');
            if (!this.data.has(k)) this.data.set(k, { payload: args[5], digest: args[6], expires: args[7] });
          } else throw Error('unexpected SQL run');
        },
        first: async () => {
          if (!sql.startsWith('SELECT ')) throw Error('unexpected SQL select');
          const val = this.data.get(args.slice(0,5).join('|'));
          if (!val || val.expires < args[5]) return null;
          return sql.startsWith('SELECT digest_hex ') ?
            { digest_hex: val.digest } : { digest_hex: val.digest, payload_b64: val.payload };
        }
      })
    };
  }
}
const env = { RELAY: new FakeD1() };
const base = 'https://example.workers.dev/_zephyr/v3/live/v1/message';
const receipt = slot => ({
  slot, commit_sha: sha, github_run_id: claims.run_id, github_attempt: claims.run_attempt,
  linux_boot_id: '12345678-0000-4000-8000-' + String(slot + 1).padStart(12, '0'),
  prevote_zpq3_b64: 'A'.repeat(5000), host_witness_zpq3_b64: 'B'.repeat(5000),
  production: false
});
const msg = (phase, slot, payload, scope = claims) => ({
  commit_sha: scope.sha, github_run_id: String(scope.run_id),
  github_attempt: String(scope.run_attempt), phase, slot,
  payload_b64: Buffer.from(payload).toString('base64'), production: false
});
function reqPost(body, token = jwt()) {
  return new Request(base, { method: 'POST',
    headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' },
    body: JSON.stringify(body) });
}
function reqGet(phase, slot, token = jwt()) {
  return new Request(base + '?phase=' + phase + '&slot=' + slot,
    { method: 'GET', headers: { authorization: 'Bearer ' + token } });
}
function binary(magic = 'ZPQ3') { return Buffer.concat([Buffer.from(magic), Buffer.alloc(3290, 0x11)]); }

test('public health is non-authoritative; no V2, Fly, CORTEX, or mainnet routes', async () => {
  const h = await handle(new Request('https://example.workers.dev/_zephyr/v3/live/v1/health'), env);
  assert.equal(h.status, 200);
  const claims = await h.json();
  assert.equal(claims.mainnet_authorized, false);
  assert.equal(claims.verified_ml_dsa_by_worker, false);
  assert.equal(claims.direct_peer_hybrid_tls_verified, false);
  assert.equal(claims.durable_public_message_storage, true);
  assert.equal((await handle(new Request('https://example.workers.dev/_zephyr/v2/admin'),env)).status,404);
  assert.equal((await handle(new Request('https://example.workers.dev/'),env)).status,404);
  assert.equal((await handle(reqGet('prevote',0),{})).status,503);
});
test('signed GitHub OIDC scopes every message to EXACT source/run/attempt and workflow', async () => {
  assert.equal((await handle(reqPost(msg('prevote',0,JSON.stringify(receipt(0))), ''),env)).status,401);
  for (const c of [
    { repository: 'foreign/chain' }, { repository_id: '1014484822' },
    { run_id: '987654322' }, { aud: 'untrusted-audience' },
    { workflow_ref: claims.workflow_ref.replace('v3-cloudflare-live-polka','ci') },
    { runner_environment: 'self-hosted' }, { exp: now - 5 },
    { sha: 'b'.repeat(40) }, { repository_visibility: 'private' }
  ]) {
    const bad = await handle(reqPost(msg('prevote',0,JSON.stringify(receipt(0))),jwt({...claims,...c})),env);
    assert.equal(bad.status, c.sha || c.run_id ? 400 : 401, JSON.stringify(c));
  }
  const evil = generateKeyPairSync('rsa', {modulusLength:2048}).privateKey;
  assert.equal((await handle(reqPost(msg('prevote',0,JSON.stringify(receipt(0))),jwt(claims,evil)),env)).status,401);
});
test('immutable public-only D1 PREVOTE, replay idempotency, same slot changed payload forbidden', async () => {
  const data = JSON.stringify(receipt(0));
  const packet = msg('prevote',0,data);
  const first = await handle(reqPost(packet),env);
  assert.equal(first.status,200);
  const ack = await first.json();
  assert.equal(ack.state,'ZEPHYR_V3_LIVE_PUBLIC_MESSAGE_STORED');
  assert.equal(ack.payload_sha256_hex,createHash('sha256').update(data).digest('hex'));
  assert.equal(ack.verified_ml_dsa_by_worker,false);
  assert.equal(ack.mainnet_authorized,false);
  assert.equal((await handle(reqPost(packet),env)).status,200);
  const different = {...receipt(0),linux_boot_id:'deadbeef-0000-4000-8000-000000000001'};
  assert.equal((await handle(reqPost(msg('prevote',0,JSON.stringify(different))),env)).status,409);
  const received = await handle(reqGet('prevote',0),env);
  assert.equal(received.status,200);
  const out = await received.json();
  assert.equal(Buffer.from(out.payload_b64,'base64').toString('utf8'),data);
  assert.equal(out.payload_sha256_hex,ack.payload_sha256_hex);
});
test('real phase channels carry publicly verifiable but UNTRUSTED ZPC3 / ZPQ3 bytes', async () => {
  const polka = msg('polka',4,binary('ZPC3'));
  const commits = msg('precommit',2,binary('ZPQ3'));
  const witnesses = msg('witness',3,binary('ZPQ3'));
  for (const p of [polka,commits,witnesses]) {
    const ack = await handle(reqPost(p),env);
    assert.equal(ack.status,200);
    const got = await handle(reqGet(p.phase,p.slot),env);
    assert.equal(got.status,200);
    const body = await got.json();
    assert.equal(body.payload_b64,p.payload_b64);
    assert.equal(body.executed_bft_finality_verified,false);
    assert.equal(body.globally_nonrollbackable_signing_custody,false);
  }
  assert.equal((await handle(reqPost(msg('polka',0,binary('ZPC3'))),env)).status,400);
  assert.equal((await handle(reqPost(msg('precommit',4,binary('ZPQ3'))),env)).status,400);
  assert.equal((await handle(reqPost(msg('witness',1,binary('ZPC3'))),env)).status,400);
  assert.equal((await handle(reqPost(msg('polka',4,binary('ZPQ3'))),env)).status,400);
});
test('wrong-run attempt isolation and no publication before authorized signer', async () => {
  assert.equal((await handle(reqGet('prevote',3),env)).status,404);
  const other = { ...claims, run_attempt: '2' };
  const out = await handle(reqGet('prevote',0,jwt(other)),env);
  assert.equal(out.status,404);
  assert.equal((await handle(reqPost(msg('prevote',1,JSON.stringify(receipt(1))),jwt(other)),env)).status,400);
  assert.equal((await handle(reqGet('prevote',0,jwt({...claims,sha:'b'.repeat(40)})),env)).status,404);
});
test('strict malformed/body/overlarge/base64/generic JSON and query refusal', async () => {
  const p = msg('prevote',1,JSON.stringify(receipt(1)));
  for (const v of [
    {...p,production:true},{...p,extraneous:'secret'},
    {...p,payload_b64:'not+base64!'}, {...p,payload_b64: 'A'.repeat(44001)},
    {...p,phase:'genesis'}, {...p,slot:-1}, {...p,commit_sha:'b'.repeat(40)}
  ]) assert.equal((await handle(reqPost(v),env)).status,400);
  assert.equal((await handle(reqGet('prevote',0)+'',env)).status,404);
  for (const suffix of ['?phase=prevote&slot=0&other=1','?phase=prevote&phase=prevote&slot=0',
    '?phase=prevote&slot=-1','?phase=polka&slot=0','?phase=precommit&slot=4'])
    assert.equal((await handle(new Request(base+suffix,{headers:{authorization:'Bearer '+jwt()}}),env)).status,400);
  assert.equal((await handle(new Request(base+'?phase=prevote&slot=0'),env)).status,401);
  assert.equal((await handle(new Request(base,{method:'DELETE'}),env)).status,404);
});
test('PR-synthetic SHA ref is recognized only for same immutable workflow and GitHub claims', async () => {
  const ref = 'refs/pull/456/merge';
  const c = { ...claims, ref, event_name:'pull_request',workflow_ref:claims.workflow_ref.replace('refs/heads/main',ref),
    sub:'repo:the-code-learner@142033899/Zephyr-Chain@1014484821:pull_request',
    run_id:'12345',sha:'c'.repeat(40)};
  const r = {...receipt(1),commit_sha:c.sha,github_run_id:c.run_id};
  const p = await handle(reqPost(msg('prevote',1,JSON.stringify(r),c),jwt(c)),env);
  assert.equal(p.status,200);
  assert.equal((await handle(reqGet('prevote',1,jwt(c)),env)).status,200);
  assert.equal((await handle(reqGet('prevote',1,jwt({...c,ref:'refs/pull/456/head'})),env)).status,401);
});
