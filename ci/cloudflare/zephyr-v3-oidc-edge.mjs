// Isolated V3 preproduction WAN receipt ingress. No Fly authority, persistence,
// consensus verification, signer key, network activation or mainnet endpoint.
const ISSUER = 'https://token.actions.githubusercontent.com';
const JWKS_URL = ISSUER + '/.well-known/jwks';
const AUDIENCE = 'zephyr-v3-cloudflare-edge-receipt-v1';
const REPOSITORY = 'the-code-learner/Zephyr-Chain';
const REPO_ID = '1014484821';
const OWNER_ID = '142033899';
const WORKFLOW = REPOSITORY + '/.github/workflows/v3-cloudflare-edge-wan.yml@';
const PATH = '/_zephyr/v3/edge/v1/receipt';
const MAX_RECEIPT_BYTES = 32768;
const jsonHeaders = { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' };
function reply(status, state, rest = {}) {
  return new Response(JSON.stringify({ state, protocol: 'zephyr-v3-source-lab', mainnet_authorized: false, executed_bft_finality_verified: false, ...rest }), { status, headers: jsonHeaders });
}
function decode64url(value) {
  if (typeof value !== 'string' || value.length > 20000 || !/^[A-Za-z0-9_-]+$/.test(value)) throw Error('bad jwt segment');
  const b64 = value.replace(/-/g, '+').replace(/_/g, '/');
  const binary = atob(b64 + '='.repeat((4 - b64.length % 4) % 4));
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}
function numericId(value) { return typeof value === 'string' && /^[1-9][0-9]{0,17}$/.test(value); }
function permittedClaims(c, now) {
  if (!c || c.iss !== ISSUER || c.aud !== AUDIENCE || c.repository !== REPOSITORY ||
      String(c.repository_id) !== REPO_ID || String(c.repository_owner_id) !== OWNER_ID ||
      c.repository_visibility !== 'public' || c.runner_environment !== 'github-hosted' ||
      typeof c.sha !== 'string' || !/^[0-9a-f]{40}$/.test(c.sha) ||
      !numericId(String(c.run_id)) || !numericId(String(c.run_attempt)) ||
      !Number.isInteger(c.iat) || !Number.isInteger(c.nbf) || !Number.isInteger(c.exp) ||
      c.iat > now + 30 || now - c.iat > 300 || c.nbf > now + 30 ||
      c.exp <= now || c.exp > now + 900 || c.exp <= c.iat || typeof c.ref !== 'string' ||
      c.workflow_ref !== WORKFLOW + c.ref || typeof c.sub !== 'string' ||
      !(c.sub.startsWith('repo:' + REPOSITORY + ':') ||
        c.sub.startsWith('repo:the-code-learner@142033899/Zephyr-Chain@1014484821:'))) return false;
  if (c.event_name === 'push' || c.event_name === 'workflow_dispatch') return c.ref === 'refs/heads/main';
  if (c.event_name === 'pull_request') return /^refs\/pull\/[1-9][0-9]*\/merge$/.test(c.ref);
  return false;
}
async function verifyGithubOIDC(value) {
  if (!/^Bearer [A-Za-z0-9._-]{300,14000}$/.test(value || '')) throw Error('authorization required');
  const jwt = value.slice(7);
  const parts = jwt.split('.');
  if (parts.length !== 3 || parts.some(p => !p)) throw Error('invalid jwt');
  const header = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(decode64url(parts[0])));
  const claims = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(decode64url(parts[1])));
  const now = Math.floor(Date.now() / 1000);
  if (!header || header.alg !== 'RS256' || typeof header.kid !== 'string' ||
      header.kid.length > 160 || !/^[A-Za-z0-9._-]+$/.test(header.kid) || !permittedClaims(claims, now)) throw Error('untrusted github claims');
  let response;
  try { response = await fetch(JWKS_URL, { method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(6000), headers: { Accept: 'application/json' } }); }
  catch { throw Error('github jwks network-runtime'); }
  if (response.status !== 200 || response.redirected) throw Error('github jwks unavailable');
  let keys;
  try { const raw = await response.text();
    if (!raw || raw.length > 65536) throw Error('jwks oversized');
    keys = JSON.parse(raw).keys; }
  catch { throw Error('github jwks invalid-json-runtime'); }
  if (!Array.isArray(keys) || keys.length > 50) throw Error('invalid github jwks');
  const jwk = keys.find(k => k.kid === header.kid && k.kty === 'RSA' && (!k.use || k.use === 'sig') && (!k.alg || k.alg === 'RS256'));
  if (!jwk || typeof jwk.n !== 'string' || typeof jwk.e !== 'string') throw Error('no trusted github key');
  let key;
  try { key = await crypto.subtle.importKey('jwk', jwk,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']); }
  catch { throw Error('github jwks key-import-runtime'); }
  const signedInput = new TextEncoder().encode(parts[0] + '.' + parts[1]);
  let authenticated;
  try { authenticated = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, decode64url(parts[2]), signedInput); }
  catch { throw Error('github signature-verify-runtime'); }
  if (!authenticated) throw Error('bad github signature');
  return claims;
}
async function boundedBody(request) {
  const len = request.headers.get('content-length');
  if (len !== null && (!/^[0-9]+$/.test(len) || Number(len) > MAX_RECEIPT_BYTES)) throw Error('receipt oversized');
  if (!request.body) throw Error('missing receipt');
  const reader = request.body.getReader();
  const chunks = []; let length = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > MAX_RECEIPT_BYTES) throw Error('receipt oversized');
      chunks.push(value);
    }
  } catch (e) { await reader.cancel().catch(() => {}); throw e; }
  if (length < 100) throw Error('receipt too small');
  const out = new Uint8Array(length); let off = 0;
  for (const piece of chunks) { out.set(piece, off); off += piece.byteLength; }
  return out;
}
function validReceipt(r, c) {
  return r && !Array.isArray(r) && typeof r === 'object' &&
    Object.keys(r).length === 8 &&
    ['slot','commit_sha','github_run_id','github_attempt','linux_boot_id','prevote_zpq3_b64','host_witness_zpq3_b64','production'].every(k => Object.hasOwn(r, k)) &&
    Number.isInteger(r.slot) && r.slot >= 0 && r.slot <= 3 &&
    r.commit_sha === c.sha && r.github_run_id === String(c.run_id) &&
    r.github_attempt === String(c.run_attempt) && r.production === false &&
    typeof r.linux_boot_id === 'string' && /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(r.linux_boot_id) &&
    ['prevote_zpq3_b64','host_witness_zpq3_b64'].every(k => typeof r[k] === 'string' && r[k].length > 4000 && r[k].length < 18000 && /^[A-Za-z0-9+/]+={0,2}$/.test(r[k]));
}
async function handle(request) {
  let path;
  try { const u = new URL(request.url); if (u.search || u.hash) return reply(404, 'ZEPHYR_V3_ROUTE_NOT_FOUND'); path = u.pathname; }
  catch { return reply(404, 'ZEPHYR_V3_ROUTE_NOT_FOUND'); }
  if (path === '/_zephyr/v3/edge/v1/health' && request.method === 'GET') return reply(200, 'ZEPHYR_V3_EDGE_LAB_ONLY', { ingress: 'github-oidc-rs256', verified_ml_dsa_by_worker: false, durable_relay: false, fly_enabled: false });
  if (path !== PATH || request.method !== 'POST') return reply(404, 'ZEPHYR_V3_ROUTE_NOT_FOUND');
  if (request.headers.get('content-type')?.split(';')[0].trim() !== 'application/json') return reply(415, 'ZEPHYR_V3_JSON_REQUIRED');
  let claims;
  try { claims = await verifyGithubOIDC(request.headers.get('authorization')); }
  catch (error) {
    // Preproduction-only coarse diagnostic, never return claims/JWT/key bytes.
    const msg = String(error?.message || '');
    const diagnostic_class = msg.includes('claims') ? 'CLAIMS' :
      msg.includes('network-runtime') ? 'JWKS_NETWORK' :
      msg.includes('invalid-json-runtime') ? 'JWKS_JSON' :
      msg.includes('key-import-runtime') ? 'JWKS_IMPORT' :
      msg.includes('no trusted github key') ? 'JWKS_NO_KEY' :
      msg.includes('github jwks unavailable') ? 'JWKS_HTTP' :
      msg.includes('invalid github jwks') ? 'JWKS_SCHEMA' :
      msg.includes('signature') ? 'SIGNATURE' : 'AUTH_OR_RUNTIME';
    return reply(401, 'ZEPHYR_V3_GITHUB_OIDC_REQUIRED', { diagnostic_class });
  }
  let bytes, evidence;
  try { bytes = await boundedBody(request); evidence = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)); }
  catch { return reply(400, 'ZEPHYR_V3_RECEIPT_REFUSED'); }
  if (!validReceipt(evidence, claims)) return reply(400, 'ZEPHYR_V3_RECEIPT_REFUSED');
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  return reply(200, 'ZEPHYR_V3_GITHUB_SIGNED_RECEIPT_TRANSPORTED', {
    commit_sha: claims.sha, github_run_id: String(claims.run_id), github_attempt: String(claims.run_attempt),
    slot: evidence.slot, receipt_sha256_hex: [...digest].map(b => b.toString(16).padStart(2, '0')).join(''),
    verified_ml_dsa_by_worker: false, direct_peer_hybrid_tls_verified: false,
    independent_provider_operators_verified: false, durable_relay: false, fly_enabled: false
  });
}
export default { fetch: handle };
export { handle };
