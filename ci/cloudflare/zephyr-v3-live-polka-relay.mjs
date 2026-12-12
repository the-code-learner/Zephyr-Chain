// Isolated V3-only public-message mailbox for a LIVE source-only GH VM lab.
// Cloudflare D1 stores immutable PUBLIC ML-DSA evidence, never private seeds,
// state roots, wallets, consensus authority, signing secrets or Fly control.
// Security property: untrusted relay CANNOT forge valid ML-DSA votes or QC.
// The peer clients MUST verify all source/run-scoped FIPS204 evidence.
const ISSUER = 'https://token.actions.githubusercontent.com';
const JWKS_URL = ISSUER + '/.well-known/jwks';
const AUDIENCE = 'zephyr-v3-cloudflare-live-polka-v1';
const REPOSITORY = 'the-code-learner/Zephyr-Chain';
const REPO_ID = '1014484821';
const OWNER_ID = '142033899';
const WORKFLOW = REPOSITORY + '/.github/workflows/v3-cloudflare-live-polka.yml@';
const PATH = '/_zephyr/v3/live/v1/message';
const HEALTH = '/_zephyr/v3/live/v1/health';
const MAX_HTTP_BYTES = 50000;
const MAX_PAYLOAD_BYTES = 32768;
const RETENTION_SECONDS = 12 * 60 * 60;
const jsonHeaders = {
  'content-type': 'application/json; charset=utf-8',
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer'
};
function reply(status, state, rest = {}) {
  return new Response(JSON.stringify({
    state, protocol: 'zephyr-v3-untrusted-cloudflare-d1-public-message-source-lab',
    verified_ml_dsa_by_worker: false, mainnet_authorized: false,
    executed_bft_finality_verified: false, direct_peer_hybrid_tls_verified: false,
    independent_provider_operators_verified: false, globally_nonrollbackable_signing_custody: false,
    ...rest
  }), { status, headers: jsonHeaders });
}
function numericId(s) { return typeof s === 'string' && /^[1-9][0-9]{0,17}$/.test(s); }
function decode64url(value) {
  if (typeof value !== 'string' || value.length > 20000 || !/^[A-Za-z0-9_-]+$/.test(value)) throw Error('invalid JWT');
  const b64 = value.replace(/-/g, '+').replace(/_/g, '/');
  const raw = atob(b64 + '='.repeat((4 - b64.length % 4) % 4));
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}
function permittedClaims(c, now) {
  if (!c || c.iss !== ISSUER || c.aud !== AUDIENCE ||
      c.repository !== REPOSITORY || String(c.repository_id) !== REPO_ID ||
      String(c.repository_owner_id) !== OWNER_ID ||
      c.repository_visibility !== 'public' || c.runner_environment !== 'github-hosted' ||
      typeof c.sha !== 'string' || !/^[0-9a-f]{40}$/.test(c.sha) ||
      !numericId(String(c.run_id)) || !numericId(String(c.run_attempt)) ||
      !Number.isInteger(c.iat) || !Number.isInteger(c.nbf) || !Number.isInteger(c.exp) ||
      c.iat > now + 30 || now - c.iat > 300 || c.nbf > now + 30 ||
      c.exp <= now || c.exp > now + 900 || c.exp <= c.iat ||
      typeof c.ref !== 'string' || c.workflow_ref !== WORKFLOW + c.ref ||
      typeof c.sub !== 'string' ||
      !(c.sub.startsWith('repo:' + REPOSITORY + ':') ||
        c.sub.startsWith('repo:the-code-learner@142033899/Zephyr-Chain@1014484821:'))) return false;
  if (c.event_name === 'push' || c.event_name === 'workflow_dispatch') return c.ref === 'refs/heads/main';
  if (c.event_name === 'pull_request') return /^refs\/pull\/[1-9][0-9]*\/merge$/.test(c.ref);
  return false;
}
async function verifyGithubOIDC(value) {
  if (!/^Bearer [A-Za-z0-9._-]{300,14000}$/.test(value || '')) throw Error('authorization required');
  const parts = value.slice(7).split('.');
  if (parts.length !== 3 || parts.some(p => !p)) throw Error('bad jwt format');
  const h = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(decode64url(parts[0])));
  const c = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(decode64url(parts[1])));
  if (!h || h.alg !== 'RS256' || typeof h.kid !== 'string' || !/^[A-Za-z0-9._-]{1,160}$/.test(h.kid) ||
      !permittedClaims(c, Math.floor(Date.now() / 1000))) throw Error('untrusted github claims');
  let jwks;
  try {
    const response = await fetch(JWKS_URL, {
      method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(6000),
      headers: { accept: 'application/json' }
    });
    if (response.status !== 200 || response.redirected) throw Error('jwks HTTP');
    const raw = await response.text();
    if (!raw || raw.length > 65536) throw Error('jwks oversized');
    jwks = JSON.parse(raw).keys;
  } catch { throw Error('jwks unavailable'); }
  if (!Array.isArray(jwks) || jwks.length > 50) throw Error('invalid jwks');
  const jwk = jwks.find(k => k.kid === h.kid && k.kty === 'RSA' &&
    (!k.use || k.use === 'sig') && (!k.alg || k.alg === 'RS256'));
  if (!jwk || typeof jwk.n !== 'string' || typeof jwk.e !== 'string') throw Error('key mismatch');
  let verified;
  try {
    const key = await crypto.subtle.importKey('jwk', jwk,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    verified = await crypto.subtle.verify('RSASSA-PKCS1-v1_5',
      key, decode64url(parts[2]), new TextEncoder().encode(parts[0] + '.' + parts[1]));
  } catch { throw Error('signature error'); }
  if (!verified) throw Error('invalid signature');
  return c;
}
async function boundedJSON(request) {
  const size = request.headers.get('content-length');
  if (size !== null && (!/^[0-9]+$/.test(size) || Number(size) > MAX_HTTP_BYTES)) throw Error('oversize');
  if (!request.body) throw Error('missing body');
  const stream = request.body.getReader(), chunks = [];
  let length = 0;
  try {
    while (true) {
      const { done, value } = await stream.read();
      if (done) break;
      length += value.byteLength;
      if (length > MAX_HTTP_BYTES) throw Error('oversize');
      chunks.push(value);
    }
  } catch (e) { await stream.cancel().catch(() => {}); throw e; }
  if (!length) throw Error('empty');
  const combined = new Uint8Array(length);
  let offset = 0;
  for (const piece of chunks) { combined.set(piece, offset); offset += piece.length; }
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(combined));
}
function validPhaseSlot(phase, slot) {
  return ['prevote','precommit','witness'].includes(phase) ?
    Number.isInteger(slot) && slot >= 0 && slot < 4 :
    phase === 'polka' && slot === 4;
}
function decodePayload(value) {
  if (typeof value !== 'string' || value.length < 20 || value.length > 44000 ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) throw Error('payload b64');
  const raw = atob(value);
  if (!raw || raw.length > MAX_PAYLOAD_BYTES || btoa(raw) !== value) throw Error('payload noncanonical');
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}
function validPublicPayload(bytes, phase, slot, claims) {
  if (phase === 'prevote') {
    let v;
    try { v = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)); }
    catch { return false; }
    return v && !Array.isArray(v) && typeof v === 'object' &&
      Object.keys(v).length === 8 &&
      ['slot','commit_sha','github_run_id','github_attempt','linux_boot_id','prevote_zpq3_b64','host_witness_zpq3_b64','production'].every(k => Object.hasOwn(v, k)) &&
      v.slot === slot && v.commit_sha === claims.sha &&
      v.github_run_id === String(claims.run_id) &&
      v.github_attempt === String(claims.run_attempt) && v.production === false &&
      typeof v.linux_boot_id === 'string' &&
      /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(v.linux_boot_id) &&
      ['prevote_zpq3_b64','host_witness_zpq3_b64'].every(k =>
        typeof v[k] === 'string' && v[k].length > 4000 && v[k].length < 18000 &&
        /^[A-Za-z0-9+/]+={0,2}$/.test(v[k]));
  }
  if (bytes.length < 3000 || bytes.length > 32768) return false;
  const magic = new TextDecoder().decode(bytes.slice(0, 4));
  return magic === (phase === 'polka' ? 'ZPC3' : 'ZPQ3');
}
async function shaHex(bytes) {
  return [...new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))]
    .map(x => x.toString(16).padStart(2, '0')).join('');
}
function matchesClaims(request, c) {
  return request && !Array.isArray(request) && typeof request === 'object' &&
    Object.keys(request).length === 7 &&
    ['commit_sha','github_run_id','github_attempt','phase','slot','payload_b64','production'].every(k => Object.hasOwn(request, k)) &&
    request.commit_sha === c.sha && request.github_run_id === String(c.run_id) &&
    request.github_attempt === String(c.run_attempt) && request.production === false &&
    validPhaseSlot(request.phase, request.slot);
}
async function handle(request, env) {
  let u;
  try { u = new URL(request.url); }
  catch { return reply(404, 'ZEPHYR_V3_LIVE_ROUTE_NOT_FOUND'); }
  if (u.pathname === HEALTH && request.method === 'GET' && !u.search && !u.hash)
    return reply(200, 'ZEPHYR_V3_UNTRUSTED_SOURCE_ONLY_D1_RELAY', {
      source_only: true, durable_public_message_storage: true, fly_enabled: false
    });
  if (u.pathname !== PATH || u.hash || !['GET','POST'].includes(request.method))
    return reply(404, 'ZEPHYR_V3_LIVE_ROUTE_NOT_FOUND');
  if (!env?.RELAY || typeof env.RELAY.prepare !== 'function')
    return reply(503, 'ZEPHYR_V3_LIVE_STORAGE_UNAVAILABLE');
  let c;
  try { c = await verifyGithubOIDC(request.headers.get('authorization')); }
  catch { return reply(401, 'ZEPHYR_V3_SCOPED_GITHUB_OIDC_REQUIRED'); }
  if (request.method === 'POST') {
    if (u.search || request.headers.get('content-type')?.split(';')[0].trim() !== 'application/json')
      return reply(415, 'ZEPHYR_V3_LIVE_JSON_REQUIRED');
    let body, payload;
    try { body = await boundedJSON(request); if (!matchesClaims(body, c)) throw Error('wrong scope');
      payload = decodePayload(body.payload_b64);
      if (!validPublicPayload(payload, body.phase, body.slot, c)) throw Error('unsafe payload');
    } catch { return reply(400, 'ZEPHYR_V3_LIVE_PUBLIC_MESSAGE_REFUSED'); }
    const digest = await shaHex(payload), now = Math.floor(Date.now() / 1000);
    try {
      // Only public bytes: enforce insert-once, no equivocation or overwrite
      // at a given source/run/attempt/phase/slot. A malicious authorized
      // relay participant can cause DoS but cannot forge signed ML-DSA QCs.
      await env.RELAY.prepare('DELETE FROM live_public_messages WHERE expires_at < ?')
        .bind(now).run();
      await env.RELAY.prepare('INSERT OR IGNORE INTO live_public_messages (commit_sha,run_id,attempt,phase,slot,payload_b64,digest_hex,expires_at) VALUES (?,?,?,?,?,?,?,?)')
        .bind(c.sha, String(c.run_id), String(c.run_attempt), body.phase, body.slot,
          body.payload_b64, digest, now + RETENTION_SECONDS).run();
      const saved = await env.RELAY.prepare('SELECT digest_hex FROM live_public_messages WHERE commit_sha=? AND run_id=? AND attempt=? AND phase=? AND slot=? AND expires_at>=?')
        .bind(c.sha, String(c.run_id), String(c.run_attempt), body.phase, body.slot, now).first();
      if (!saved) return reply(503, 'ZEPHYR_V3_LIVE_DURABLE_WRITE_UNCONFIRMED');
      if (saved.digest_hex !== digest) return reply(409, 'ZEPHYR_V3_LIVE_IMMUTABLE_SLOT_CONFLICT');
    } catch { return reply(503, 'ZEPHYR_V3_LIVE_STORAGE_UNAVAILABLE'); }
    return reply(200, 'ZEPHYR_V3_LIVE_PUBLIC_MESSAGE_STORED', {
      commit_sha: c.sha, github_run_id: String(c.run_id), github_attempt: String(c.run_attempt),
      phase: body.phase, slot: body.slot, payload_sha256_hex: digest,
      durable_public_message_storage: true
    });
  }
  if (u.searchParams.size !== 2 || u.searchParams.getAll('phase').length !== 1 ||
      u.searchParams.getAll('slot').length !== 1 ||
      ![...u.searchParams.keys()].every(k => ['phase','slot'].includes(k)))
    return reply(400, 'ZEPHYR_V3_LIVE_QUERY_REFUSED');
  const phase = u.searchParams.get('phase'), slotRaw = u.searchParams.get('slot');
  if (!/^(?:[0-4])$/.test(slotRaw ?? '') || !validPhaseSlot(phase, Number(slotRaw)))
    return reply(400, 'ZEPHYR_V3_LIVE_QUERY_REFUSED');
  const slot = Number(slotRaw), now = Math.floor(Date.now() / 1000);
  let saved;
  try {
    saved = await env.RELAY.prepare('SELECT payload_b64,digest_hex FROM live_public_messages WHERE commit_sha=? AND run_id=? AND attempt=? AND phase=? AND slot=? AND expires_at>=?')
      .bind(c.sha, String(c.run_id), String(c.run_attempt), phase, slot, now).first();
  } catch { return reply(503, 'ZEPHYR_V3_LIVE_STORAGE_UNAVAILABLE'); }
  if (!saved) return reply(404, 'ZEPHYR_V3_LIVE_MESSAGE_NOT_YET_PUBLISHED');
  // No trust assertion about the bytes: the caller MUST verify its
  // own pinned source/roster/ML-DSA purposes and exact QC.
  return reply(200, 'ZEPHYR_V3_LIVE_UNTRUSTED_PUBLIC_MESSAGE', {
    commit_sha: c.sha, github_run_id: String(c.run_id), github_attempt: String(c.run_attempt),
    phase, slot, payload_b64: saved.payload_b64, payload_sha256_hex: saved.digest_hex,
    durable_public_message_storage: true
  });
}
export default { fetch: handle };
export { handle };
